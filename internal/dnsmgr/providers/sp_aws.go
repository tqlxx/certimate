package providers

import (
	"context"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	r53types "github.com/aws/aws-sdk-go-v2/service/route53/types"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeAWS,
		dnsmgr.ProviderCapabilities{
			CanListZones: true,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForAWS{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			opts := []func(*awsconfig.LoadOptions) error{
				awsconfig.WithRegion("us-east-1"),
			}
			if creds.AccessKeyId != "" && creds.SecretAccessKey != "" && creds.AuthMethod != "imds" {
				opts = append(opts, awsconfig.WithCredentialsProvider(
					credentials.NewStaticCredentialsProvider(creds.AccessKeyId, creds.SecretAccessKey, ""),
				))
			}
			cfg, err := awsconfig.LoadDefaultConfig(context.Background(), opts...)
			if err != nil {
				return nil, err
			}
			return &awsDNSManager{client: route53.NewFromConfig(cfg)}, nil
		},
	)
}

type awsDNSManager struct {
	client *route53.Client
}

func (m *awsDNSManager) resolveZoneID(ctx context.Context, zoneId, domainName string) (string, error) {
	if zoneId != "" {
		return strings.TrimPrefix(zoneId, "/hostedzone/"), nil
	}
	res, err := m.ListZones(ctx, &dnsmgr.ListZonesRequest{})
	if err != nil {
		return "", err
	}
	target := dnsmgr.NormalizeDomain(domainName)
	for _, z := range res.Zones {
		if dnsmgr.NormalizeDomain(z.Name) == target {
			return z.Id, nil
		}
	}
	return "", fmt.Errorf("hosted zone '%s' not found in route53", domainName)
}

func (m *awsDNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	zones := make([]dnsmgr.DNSZone, 0)
	var marker *string
	for {
		resp, err := m.client.ListHostedZones(ctx, &route53.ListHostedZonesInput{
			Marker: marker,
		})
		if err != nil {
			return nil, err
		}
		for _, z := range resp.HostedZones {
			zones = append(zones, dnsmgr.DNSZone{
				Id:          strings.TrimPrefix(aws.ToString(z.Id), "/hostedzone/"),
				Name:        dnsmgr.NormalizeDomain(aws.ToString(z.Name)),
				RecordCount: int(aws.ToInt64(z.ResourceRecordSetCount)),
			})
		}
		if !resp.IsTruncated || resp.NextMarker == nil {
			break
		}
		marker = resp.NextMarker
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *awsDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	zoneID, err := m.resolveZoneID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0)
	var startName *string
	var startType r53types.RRType
	for {
		in := &route53.ListResourceRecordSetsInput{
			HostedZoneId:    aws.String(zoneID),
			StartRecordName: startName,
		}
		if startType != "" {
			in.StartRecordType = startType
		}
		resp, err := m.client.ListResourceRecordSets(ctx, in)
		if err != nil {
			return nil, err
		}
		for _, rrs := range resp.ResourceRecordSets {
			fullName := dnsmgr.NormalizeDomain(aws.ToString(rrs.Name))
			recType := string(rrs.Type)
			vals := make([]string, 0, len(rrs.ResourceRecords))
			for _, rr := range rrs.ResourceRecords {
				vals = append(vals, aws.ToString(rr.Value))
			}
			val := strings.Join(vals, "\n")
			if val == "" && rrs.AliasTarget != nil {
				val = "ALIAS:" + aws.ToString(rrs.AliasTarget.DNSName)
			}
			records = append(records, dnsmgr.DNSRecord{
				Id:       dnsmgr.MakeSyntheticRecordID(fullName, recType, ""),
				ZoneId:   zoneID,
				Domain:   req.Domain,
				Name:     dnsmgr.ToRelativeName(fullName, req.Domain),
				FullName: fullName,
				Type:     recType,
				Value:    val,
				TTL:      int(aws.ToInt64(rrs.TTL)),
			})
		}
		if !resp.IsTruncated {
			break
		}
		startName = resp.NextRecordName
		startType = resp.NextRecordType
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func buildR53Records(recType, value string) []r53types.ResourceRecord {
	lines := strings.Split(value, "\n")
	out := make([]r53types.ResourceRecord, 0, len(lines))
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		if strings.EqualFold(recType, "TXT") && !strings.HasPrefix(l, "\"") {
			l = `"` + l + `"`
		}
		out = append(out, r53types.ResourceRecord{Value: aws.String(l)})
	}
	if len(out) == 0 {
		out = append(out, r53types.ResourceRecord{Value: aws.String(value)})
	}
	return out
}

func (m *awsDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	zoneID, err := m.resolveZoneID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	ttl := int64(dnsmgr.DefaultTTL(req.TTL, 300))
	fqdn := dnsmgr.ToFQDN(req.Name, req.Domain)
	rrs := buildR53Records(req.Type, req.Value)
	_, err = m.client.ChangeResourceRecordSets(ctx, &route53.ChangeResourceRecordSetsInput{
		HostedZoneId: aws.String(zoneID),
		ChangeBatch: &r53types.ChangeBatch{
			Changes: []r53types.Change{
				{
					Action: r53types.ChangeActionUpsert,
					ResourceRecordSet: &r53types.ResourceRecordSet{
						Name:            aws.String(fqdn),
						Type:            r53types.RRType(req.Type),
						TTL:             aws.Int64(ttl),
						ResourceRecords: rrs,
					},
				},
			},
		},
	})
	if err != nil {
		return nil, err
	}
	fullName := dnsmgr.ToFullName(req.Name, req.Domain)
	return &dnsmgr.DNSRecord{
		Id:       dnsmgr.MakeSyntheticRecordID(fullName, req.Type, ""),
		ZoneId:   zoneID,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: fullName,
		Type:     req.Type,
		Value:    req.Value,
		TTL:      int(ttl),
	}, nil
}

func (m *awsDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	zoneID, err := m.resolveZoneID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	changes := make([]r53types.Change, 0, 2)
	oldFQDN := dnsmgr.ToFQDN(req.OldName, req.Domain)
	newFQDN := dnsmgr.ToFQDN(req.Name, req.Domain)
	if req.OldName != "" && req.OldType != "" && (oldFQDN != newFQDN || req.OldType != req.Type) && req.OldValue != "" {
		changes = append(changes, r53types.Change{
			Action: r53types.ChangeActionDelete,
			ResourceRecordSet: &r53types.ResourceRecordSet{
				Name:            aws.String(oldFQDN),
				Type:            r53types.RRType(req.OldType),
				TTL:             aws.Int64(int64(dnsmgr.DefaultTTL(req.OldTTL, 300))),
				ResourceRecords: buildR53Records(req.OldType, req.OldValue),
			},
		})
	}
	ttl := int64(dnsmgr.DefaultTTL(req.TTL, 300))
	changes = append(changes, r53types.Change{
		Action: r53types.ChangeActionUpsert,
		ResourceRecordSet: &r53types.ResourceRecordSet{
			Name:            aws.String(newFQDN),
			Type:            r53types.RRType(req.Type),
			TTL:             aws.Int64(ttl),
			ResourceRecords: buildR53Records(req.Type, req.Value),
		},
	})
	_, err = m.client.ChangeResourceRecordSets(ctx, &route53.ChangeResourceRecordSetsInput{
		HostedZoneId: aws.String(zoneID),
		ChangeBatch:  &r53types.ChangeBatch{Changes: changes},
	})
	if err != nil {
		return nil, err
	}
	fullName := dnsmgr.ToFullName(req.Name, req.Domain)
	return &dnsmgr.DNSRecord{
		Id:       dnsmgr.MakeSyntheticRecordID(fullName, req.Type, ""),
		ZoneId:   zoneID,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: fullName,
		Type:     req.Type,
		Value:    req.Value,
		TTL:      int(ttl),
	}, nil
}

func (m *awsDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	zoneID, err := m.resolveZoneID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return err
	}
	ttl := int64(dnsmgr.DefaultTTL(req.TTL, 300))
	fqdn := dnsmgr.ToFQDN(req.Name, req.Domain)
	_, err = m.client.ChangeResourceRecordSets(ctx, &route53.ChangeResourceRecordSetsInput{
		HostedZoneId: aws.String(zoneID),
		ChangeBatch: &r53types.ChangeBatch{
			Changes: []r53types.Change{
				{
					Action: r53types.ChangeActionDelete,
					ResourceRecordSet: &r53types.ResourceRecordSet{
						Name:            aws.String(fqdn),
						Type:            r53types.RRType(req.Type),
						TTL:             aws.Int64(ttl),
						ResourceRecords: buildR53Records(req.Type, req.Value),
					},
				},
			},
		},
	})
	return err
}
