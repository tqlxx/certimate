package providers

import (
	"context"
	"fmt"

	"github.com/nrdcg/oci-go-sdk/common/v1065"
	"github.com/nrdcg/oci-go-sdk/common/v1065/auth"
	ocidns "github.com/nrdcg/oci-go-sdk/dns/v1065"
	"github.com/samber/lo"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeOracleCloud,
		dnsmgr.ProviderCapabilities{
			CanListZones: true,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForOracleCloud{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			var provider common.ConfigurationProvider
			var err error
			if creds.AuthMethod == "instance_principal" {
				provider, err = auth.InstancePrincipalConfigurationProvider()
				if err != nil {
					return nil, err
				}
			} else {
				provider = common.NewRawConfigurationProvider(
					creds.TenancyOcid,
					creds.UserOcid,
					"",
					creds.PublicKeyFingerprint,
					creds.PrivateKey,
					lo.Ternary(creds.PrivateKeyPassphrase != "", lo.ToPtr(creds.PrivateKeyPassphrase), nil),
				)
			}
			client, err := ocidns.NewDnsClientWithConfigurationProvider(provider)
			if err != nil {
				return nil, err
			}
			compartmentID := creds.TenancyOcid
			return &oraclecloudDNSManager{client: client, compartmentID: compartmentID}, nil
		},
	)
}

type oraclecloudDNSManager struct {
	client        ocidns.DnsClient
	compartmentID string
}

func (m *oraclecloudDNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	if m.compartmentID == "" {
		return &dnsmgr.ListZonesResult{Zones: []dnsmgr.DNSZone{}}, nil
	}
	zones := make([]dnsmgr.DNSZone, 0)
	var page *string
	for {
		resp, err := m.client.ListZones(ctx, ocidns.ListZonesRequest{
			CompartmentId: lo.ToPtr(m.compartmentID),
			Page:          page,
		})
		if err != nil {
			return nil, err
		}
		for _, z := range resp.Items {
			zones = append(zones, dnsmgr.DNSZone{
				Id:   lo.FromPtr(z.Id),
				Name: lo.FromPtr(z.Name),
			})
		}
		if resp.OpcNextPage == nil || *resp.OpcNextPage == "" {
			break
		}
		page = resp.OpcNextPage
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *oraclecloudDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	records := make([]dnsmgr.DNSRecord, 0)
	var page *string
	for {
		resp, err := m.client.GetZoneRecords(ctx, ocidns.GetZoneRecordsRequest{
			ZoneNameOrId: lo.ToPtr(req.Domain),
			Page:         page,
		})
		if err != nil {
			return nil, err
		}
		for _, rec := range resp.Items {
			fullName := dnsmgr.NormalizeDomain(lo.FromPtr(rec.Domain))
			records = append(records, dnsmgr.DNSRecord{
				Id:       lo.FromPtr(rec.RecordHash),
				Domain:   req.Domain,
				Name:     dnsmgr.ToRelativeName(fullName, req.Domain),
				FullName: fullName,
				Type:     lo.FromPtr(rec.Rtype),
				Value:    lo.FromPtr(rec.Rdata),
				TTL:      lo.FromPtr(rec.Ttl),
			})
		}
		if resp.OpcNextPage == nil || *resp.OpcNextPage == "" {
			break
		}
		page = resp.OpcNextPage
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *oraclecloudDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 300)
	fullName := dnsmgr.ToFullName(req.Name, req.Domain)
	_, err := m.client.PatchZoneRecords(ctx, ocidns.PatchZoneRecordsRequest{
		ZoneNameOrId: lo.ToPtr(req.Domain),
		PatchZoneRecordsDetails: ocidns.PatchZoneRecordsDetails{
			Items: []ocidns.RecordOperation{
				{
					Domain:    lo.ToPtr(fullName),
					Rtype:     lo.ToPtr(req.Type),
					Rdata:     lo.ToPtr(req.Value),
					Ttl:       lo.ToPtr(ttl),
					Operation: ocidns.RecordOperationOperationAdd,
				},
			},
		},
	})
	if err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       dnsmgr.MakeSyntheticRecordID(fullName, req.Type, req.Value),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: fullName,
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
	}, nil
}

func (m *oraclecloudDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 300)
	fullName := dnsmgr.ToFullName(req.Name, req.Domain)
	ops := []ocidns.RecordOperation{}
	if req.OldValue != "" {
		ops = append(ops, ocidns.RecordOperation{
			Domain:    lo.ToPtr(dnsmgr.ToFullName(req.OldName, req.Domain)),
			Rtype:     lo.ToPtr(req.OldType),
			Rdata:     lo.ToPtr(req.OldValue),
			Operation: ocidns.RecordOperationOperationRemove,
		})
	}
	ops = append(ops, ocidns.RecordOperation{
		Domain:    lo.ToPtr(fullName),
		Rtype:     lo.ToPtr(req.Type),
		Rdata:     lo.ToPtr(req.Value),
		Ttl:       lo.ToPtr(ttl),
		Operation: ocidns.RecordOperationOperationAdd,
	})
	_, err := m.client.PatchZoneRecords(ctx, ocidns.PatchZoneRecordsRequest{
		ZoneNameOrId:            lo.ToPtr(req.Domain),
		PatchZoneRecordsDetails: ocidns.PatchZoneRecordsDetails{Items: ops},
	})
	if err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       dnsmgr.MakeSyntheticRecordID(fullName, req.Type, req.Value),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: fullName,
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
	}, nil
}

func (m *oraclecloudDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	if req.Name == "" && req.Type == "" {
		return fmt.Errorf("record name and type are required")
	}
	fullName := dnsmgr.ToFullName(req.Name, req.Domain)
	_, err := m.client.PatchZoneRecords(ctx, ocidns.PatchZoneRecordsRequest{
		ZoneNameOrId: lo.ToPtr(req.Domain),
		PatchZoneRecordsDetails: ocidns.PatchZoneRecordsDetails{
			Items: []ocidns.RecordOperation{
				{
					Domain:    lo.ToPtr(fullName),
					Rtype:     lo.ToPtr(req.Type),
					Rdata:     lo.ToPtr(req.Value),
					Operation: ocidns.RecordOperationOperationRemove,
				},
			},
		},
	})
	return err
}
