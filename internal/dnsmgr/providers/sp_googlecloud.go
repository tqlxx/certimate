package providers

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	gdns "google.golang.org/api/dns/v1"
	"google.golang.org/api/option"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeGoogleCloud,
		dnsmgr.ProviderCapabilities{
			CanListZones: true,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForGoogleCloud{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			projectID := creds.ProjectId
			if projectID == "" {
				var parsed struct {
					ProjectID string `json:"project_id"`
				}
				_ = json.Unmarshal([]byte(creds.ServiceAccountKey), &parsed)
				projectID = parsed.ProjectID
			}
			svc, err := gdns.NewService(context.Background(), option.WithCredentialsJSON([]byte(creds.ServiceAccountKey)))
			if err != nil {
				return nil, err
			}
			return &googlecloudDNSManager{client: svc, projectID: projectID}, nil
		},
	)
}

type googlecloudDNSManager struct {
	client    *gdns.Service
	projectID string
}

func (m *googlecloudDNSManager) resolveZoneName(ctx context.Context, zoneId, domainName string) (string, error) {
	if zoneId != "" {
		return zoneId, nil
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
	return "", fmt.Errorf("managed zone for '%s' not found in google cloud dns", domainName)
}

func (m *googlecloudDNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	zones := make([]dnsmgr.DNSZone, 0)
	err := m.client.ManagedZones.List(m.projectID).Pages(ctx, func(resp *gdns.ManagedZonesListResponse) error {
		for _, z := range resp.ManagedZones {
			zones = append(zones, dnsmgr.DNSZone{
				Id:   z.Name,
				Name: dnsmgr.NormalizeDomain(z.DnsName),
			})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *googlecloudDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	zoneName, err := m.resolveZoneName(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0)
	err = m.client.ResourceRecordSets.List(m.projectID, zoneName).Pages(ctx, func(resp *gdns.ResourceRecordSetsListResponse) error {
		for _, rrs := range resp.Rrsets {
			fullName := dnsmgr.NormalizeDomain(rrs.Name)
			records = append(records, dnsmgr.DNSRecord{
				Id:       dnsmgr.MakeSyntheticRecordID(fullName, rrs.Type, ""),
				ZoneId:   zoneName,
				Domain:   req.Domain,
				Name:     dnsmgr.ToRelativeName(fullName, req.Domain),
				FullName: fullName,
				Type:     rrs.Type,
				Value:    strings.Join(rrs.Rrdatas, "\n"),
				TTL:      int(rrs.Ttl),
			})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func splitGCPValues(recType, val string) []string {
	lines := strings.Split(val, "\n")
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		if strings.EqualFold(recType, "TXT") && !strings.HasPrefix(l, "\"") {
			l = `"` + l + `"`
		}
		out = append(out, l)
	}
	if len(out) == 0 {
		return []string{val}
	}
	return out
}

func (m *googlecloudDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	zoneName, err := m.resolveZoneName(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	ttl := int64(dnsmgr.DefaultTTL(req.TTL, 300))
	fqdn := dnsmgr.ToFQDN(req.Name, req.Domain)
	vals := splitGCPValues(req.Type, req.Value)
	_, err = m.client.Changes.Create(m.projectID, zoneName, &gdns.Change{
		Additions: []*gdns.ResourceRecordSet{
			{
				Name:    fqdn,
				Type:    req.Type,
				Ttl:     ttl,
				Rrdatas: vals,
			},
		},
	}).Context(ctx).Do()
	if err != nil {
		return nil, err
	}
	fullName := dnsmgr.ToFullName(req.Name, req.Domain)
	return &dnsmgr.DNSRecord{
		Id:       dnsmgr.MakeSyntheticRecordID(fullName, req.Type, ""),
		ZoneId:   zoneName,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: fullName,
		Type:     req.Type,
		Value:    strings.Join(vals, "\n"),
		TTL:      int(ttl),
	}, nil
}

func (m *googlecloudDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	zoneName, err := m.resolveZoneName(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	ttl := int64(dnsmgr.DefaultTTL(req.TTL, 300))
	fqdn := dnsmgr.ToFQDN(req.Name, req.Domain)
	oldFQDN := dnsmgr.ToFQDN(req.OldName, req.Domain)
	vals := splitGCPValues(req.Type, req.Value)
	change := &gdns.Change{
		Additions: []*gdns.ResourceRecordSet{
			{
				Name:    fqdn,
				Type:    req.Type,
				Ttl:     ttl,
				Rrdatas: vals,
			},
		},
	}
	if req.OldValue != "" {
		change.Deletions = []*gdns.ResourceRecordSet{
			{
				Name:    oldFQDN,
				Type:    req.OldType,
				Ttl:     int64(dnsmgr.DefaultTTL(req.OldTTL, 300)),
				Rrdatas: splitGCPValues(req.OldType, req.OldValue),
			},
		}
	}
	if _, err := m.client.Changes.Create(m.projectID, zoneName, change).Context(ctx).Do(); err != nil {
		return nil, err
	}
	fullName := dnsmgr.ToFullName(req.Name, req.Domain)
	return &dnsmgr.DNSRecord{
		Id:       dnsmgr.MakeSyntheticRecordID(fullName, req.Type, ""),
		ZoneId:   zoneName,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: fullName,
		Type:     req.Type,
		Value:    strings.Join(vals, "\n"),
		TTL:      int(ttl),
	}, nil
}

func (m *googlecloudDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	zoneName, err := m.resolveZoneName(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return err
	}
	_, err = m.client.Changes.Create(m.projectID, zoneName, &gdns.Change{
		Deletions: []*gdns.ResourceRecordSet{
			{
				Name:    dnsmgr.ToFQDN(req.Name, req.Domain),
				Type:    req.Type,
				Ttl:     int64(dnsmgr.DefaultTTL(req.TTL, 300)),
				Rrdatas: splitGCPValues(req.Type, req.Value),
			},
		},
	}).Context(ctx).Do()
	return err
}
