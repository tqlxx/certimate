package providers

import (
	"context"
	"fmt"
	"strconv"

	"github.com/ucloud/ucloud-sdk-go/ucloud"
	"github.com/ucloud/ucloud-sdk-go/ucloud/auth"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	ucloudsdk "github.com/certimate-go/certimate/pkg/sdk3rd/ucloud/udnr"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeUCloud,
		dnsmgr.ProviderCapabilities{
			CanListZones: false,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForUCloud{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			credential := auth.NewCredential()
			credential.PublicKey = creds.PublicKey
			credential.PrivateKey = creds.PrivateKey
			cfg := ucloud.NewConfig()
			if creds.ProjectId != "" {
				cfg.ProjectId = creds.ProjectId
			}
			return &ucloudDNSManager{client: ucloudsdk.NewClient(&cfg, &credential)}, nil
		},
	)
}

type ucloudDNSManager struct {
	client *ucloudsdk.UDNRClient
}

func (m *ucloudDNSManager) ListZones(_ context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	return &dnsmgr.ListZonesResult{Zones: []dnsmgr.DNSZone{}}, nil
}

func (m *ucloudDNSManager) ListRecords(_ context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	r := m.client.NewDomainDNSQueryRequest()
	r.Dn = ucloud.String(req.Domain)
	resp, err := m.client.DomainDNSQuery(r)
	if err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0, len(resp.Data))
	for _, rec := range resp.Data {
		ttl, _ := strconv.Atoi(rec.TTL)
		prio, _ := strconv.Atoi(rec.Priority)
		records = append(records, dnsmgr.DNSRecord{
			Id:       dnsmgr.MakeSyntheticRecordID(rec.Name, rec.Type, rec.Content),
			Domain:   req.Domain,
			Name:     dnsmgr.ToRelativeName(rec.Name, req.Domain),
			FullName: dnsmgr.ToFullName(rec.Name, req.Domain),
			Type:     rec.Type,
			Value:    rec.Content,
			TTL:      ttl,
			Priority: prio,
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *ucloudDNSManager) CreateRecord(_ context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 600)
	fullName := dnsmgr.ToFullName(req.Name, req.Domain)
	r := m.client.NewDomainDNSAddRequest()
	r.Dn = ucloud.String(req.Domain)
	r.RecordName = ucloud.String(fullName)
	r.DnsType = ucloud.String(req.Type)
	r.Content = ucloud.String(req.Value)
	r.TTL = ucloud.String(strconv.Itoa(ttl))
	if req.Priority > 0 {
		r.Prio = ucloud.String(strconv.Itoa(req.Priority))
	}
	if _, err := m.client.DomainDNSAdd(r); err != nil {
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
		Priority: req.Priority,
	}, nil
}

func (m *ucloudDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	delName := req.OldName
	if delName == "" {
		delName = req.Name
	}
	delType := req.OldType
	if delType == "" {
		delType = req.Type
	}
	if err := m.DeleteRecord(ctx, &dnsmgr.DeleteRecordRequest{
		Domain: req.Domain,
		Name:   delName,
		Type:   delType,
		Value:  req.OldValue,
	}); err != nil {
		return nil, fmt.Errorf("ucloud update delete step failed: %w", err)
	}
	return m.CreateRecord(ctx, &dnsmgr.CreateRecordRequest{
		Domain:   req.Domain,
		Name:     req.Name,
		Type:     req.Type,
		Value:    req.Value,
		TTL:      req.TTL,
		Priority: req.Priority,
	})
}

func (m *ucloudDNSManager) DeleteRecord(_ context.Context, req *dnsmgr.DeleteRecordRequest) error {
	r := m.client.NewDNSRecordDeleteRequest()
	r.Dn = ucloud.String(req.Domain)
	r.RecordName = ucloud.String(dnsmgr.ToFullName(req.Name, req.Domain))
	r.DnsType = ucloud.String(req.Type)
	r.Content = ucloud.String(req.Value)
	_, err := m.client.DNSRecordDelete(r)
	return err
}
