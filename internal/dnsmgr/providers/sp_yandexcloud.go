package providers

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	ycdnsproto "github.com/yandex-cloud/go-genproto/yandex/cloud/dns/v1"
	ycdns "github.com/yandex-cloud/go-sdk/services/dns/v1"
	ycsdk "github.com/yandex-cloud/go-sdk/v2"
	"github.com/yandex-cloud/go-sdk/v2/credentials"
	"github.com/yandex-cloud/go-sdk/v2/pkg/iamkey"
	"github.com/yandex-cloud/go-sdk/v2/pkg/options"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeYandexCloud,
		dnsmgr.ProviderCapabilities{
			CanListZones: true,
			Supported:    true,
		},
		func(factoryOpts *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForYandexCloud{}
			if err := xmaps.Populate(factoryOpts.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			var key iamkey.Key
			if err := json.Unmarshal([]byte(creds.ServiceAccountKey), &key); err != nil {
				return nil, fmt.Errorf("invalid yandex cloud service account key: %w", err)
			}
			ycCreds, err := credentials.ServiceAccountKey(&key)
			if err != nil {
				return nil, err
			}
			sdk, err := ycsdk.Build(context.Background(), options.WithCredentials(ycCreds))
			if err != nil {
				return nil, err
			}
			return &yandexcloudDNSManager{
				client:   ycdns.NewDnsZoneClient(sdk),
				folderID: creds.FolderId,
			}, nil
		},
	)
}

type yandexcloudDNSManager struct {
	client   ycdns.DnsZoneClient
	folderID string
}

func (m *yandexcloudDNSManager) resolveZoneID(ctx context.Context, zoneId, domainName string) (string, error) {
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
	return "", fmt.Errorf("zone '%s' not found in yandex cloud", domainName)
}

func (m *yandexcloudDNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	zones := make([]dnsmgr.DNSZone, 0)
	pageToken := ""
	for {
		resp, err := m.client.List(ctx, &ycdnsproto.ListDnsZonesRequest{
			FolderId:  m.folderID,
			PageToken: pageToken,
		})
		if err != nil {
			return nil, err
		}
		for _, z := range resp.DnsZones {
			zones = append(zones, dnsmgr.DNSZone{
				Id:   z.Id,
				Name: dnsmgr.NormalizeDomain(z.Zone),
			})
		}
		if resp.NextPageToken == "" {
			break
		}
		pageToken = resp.NextPageToken
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *yandexcloudDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	zoneID, err := m.resolveZoneID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0)
	pageToken := ""
	for {
		resp, err := m.client.ListRecordSets(ctx, &ycdnsproto.ListDnsZoneRecordSetsRequest{
			DnsZoneId: zoneID,
			PageToken: pageToken,
		})
		if err != nil {
			return nil, err
		}
		for _, rs := range resp.RecordSets {
			fullName := dnsmgr.NormalizeDomain(rs.Name)
			records = append(records, dnsmgr.DNSRecord{
				Id:       dnsmgr.MakeSyntheticRecordID(fullName, rs.Type, ""),
				ZoneId:   zoneID,
				Domain:   req.Domain,
				Name:     dnsmgr.ToRelativeName(fullName, req.Domain),
				FullName: fullName,
				Type:     rs.Type,
				Value:    strings.Join(rs.Data, "\n"),
				TTL:      int(rs.Ttl),
			})
		}
		if resp.NextPageToken == "" {
			break
		}
		pageToken = resp.NextPageToken
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *yandexcloudDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	zoneID, err := m.resolveZoneID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	ttl := int64(dnsmgr.DefaultTTL(req.TTL, 300))
	fqdn := dnsmgr.ToFQDN(req.Name, req.Domain)
	data := strings.Split(strings.TrimSpace(req.Value), "\n")
	if _, err := m.client.UpdateRecordSets(ctx, &ycdnsproto.UpdateRecordSetsRequest{
		DnsZoneId: zoneID,
		Additions: []*ycdnsproto.RecordSet{
			{Name: fqdn, Type: req.Type, Ttl: ttl, Data: data},
		},
	}); err != nil {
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

func (m *yandexcloudDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	zoneID, err := m.resolveZoneID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	ttl := int64(dnsmgr.DefaultTTL(req.TTL, 300))
	fqdn := dnsmgr.ToFQDN(req.Name, req.Domain)
	data := strings.Split(strings.TrimSpace(req.Value), "\n")
	r := &ycdnsproto.UpdateRecordSetsRequest{
		DnsZoneId: zoneID,
		Additions: []*ycdnsproto.RecordSet{
			{Name: fqdn, Type: req.Type, Ttl: ttl, Data: data},
		},
	}
	if req.OldValue != "" {
		r.Deletions = []*ycdnsproto.RecordSet{
			{
				Name: dnsmgr.ToFQDN(req.OldName, req.Domain),
				Type: req.OldType,
				Ttl:  int64(dnsmgr.DefaultTTL(req.OldTTL, 300)),
				Data: strings.Split(strings.TrimSpace(req.OldValue), "\n"),
			},
		}
	}
	if _, err := m.client.UpdateRecordSets(ctx, r); err != nil {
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

func (m *yandexcloudDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	zoneID, err := m.resolveZoneID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return err
	}
	_, err = m.client.UpdateRecordSets(ctx, &ycdnsproto.UpdateRecordSetsRequest{
		DnsZoneId: zoneID,
		Deletions: []*ycdnsproto.RecordSet{
			{
				Name: dnsmgr.ToFQDN(req.Name, req.Domain),
				Type: req.Type,
				Ttl:  int64(dnsmgr.DefaultTTL(req.TTL, 300)),
				Data: strings.Split(strings.TrimSpace(req.Value), "\n"),
			},
		},
	})
	return err
}
