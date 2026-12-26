package providers

import (
	"context"
	"strconv"

	"github.com/nrdcg/namesilo"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeNameSilo,
		dnsmgr.ProviderCapabilities{
			CanListZones: true,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForNameSilo{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &namesiloDNSManager{client: namesilo.NewClient(creds.ApiKey)}, nil
		},
	)
}

type namesiloDNSManager struct {
	client *namesilo.Client
}

func (m *namesiloDNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	resp, err := m.client.ListDomains(ctx, &namesilo.ListDomainsParams{})
	if err != nil {
		return nil, err
	}
	zones := make([]dnsmgr.DNSZone, 0, len(resp.Reply.Domains.Domain))
	for _, d := range resp.Reply.Domains.Domain {
		zones = append(zones, dnsmgr.DNSZone{Id: d.Name, Name: d.Name})
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *namesiloDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	resp, err := m.client.DnsListRecords(ctx, &namesilo.DnsListRecordsParams{Domain: req.Domain})
	if err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0, len(resp.Reply.ResourceRecord))
	for _, r := range resp.Reply.ResourceRecord {
		ttl, _ := strconv.Atoi(r.TTL)
		dist, _ := strconv.Atoi(r.Distance)
		records = append(records, dnsmgr.DNSRecord{
			Id:       r.RecordID,
			Domain:   req.Domain,
			Name:     dnsmgr.ToRelativeName(r.Host, req.Domain),
			FullName: dnsmgr.NormalizeDomain(r.Host),
			Type:     r.Type,
			Value:    r.Value,
			TTL:      ttl,
			Priority: dist,
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *namesiloDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 3600)
	host := req.Name
	if host == "@" {
		host = ""
	}
	resp, err := m.client.DnsAddRecord(ctx, &namesilo.DnsAddRecordParams{
		Domain:   req.Domain,
		Type:     req.Type,
		Host:     host,
		Value:    req.Value,
		TTL:      ttl,
		Distance: req.Priority,
	})
	if err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       resp.Reply.RecordID,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
		Priority: req.Priority,
	}, nil
}

func (m *namesiloDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 3600)
	host := req.Name
	if host == "@" {
		host = ""
	}
	if _, err := m.client.DnsUpdateRecord(ctx, &namesilo.DnsUpdateRecordParams{
		Domain:   req.Domain,
		ID:       req.RecordId,
		Host:     host,
		Value:    req.Value,
		TTL:      ttl,
		Distance: req.Priority,
	}); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       req.RecordId,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
		Priority: req.Priority,
	}, nil
}

func (m *namesiloDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	_, err := m.client.DnsDeleteRecord(ctx, &namesilo.DnsDeleteRecordParams{
		Domain: req.Domain,
		ID:     req.RecordId,
	})
	return err
}
