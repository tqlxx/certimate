package providers

import (
	"context"

	"github.com/samber/lo"
	"github.com/vultr/govultr/v3"
	"golang.org/x/oauth2"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeVultr,
		dnsmgr.ProviderCapabilities{
			CanListZones: true,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForVultr{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			ts := oauth2.StaticTokenSource(&oauth2.Token{AccessToken: creds.ApiKey})
			httpClient := oauth2.NewClient(context.Background(), ts)
			return &vultrDNSManager{client: govultr.NewClient(httpClient)}, nil
		},
	)
}

type vultrDNSManager struct {
	client *govultr.Client
}

func (m *vultrDNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	zones := make([]dnsmgr.DNSZone, 0)
	opts := &govultr.ListOptions{PerPage: 100}
	for {
		list, meta, _, err := m.client.Domain.List(ctx, opts)
		if err != nil {
			return nil, err
		}
		for _, d := range list {
			zones = append(zones, dnsmgr.DNSZone{Id: d.Domain, Name: d.Domain})
		}
		if meta == nil || meta.Links == nil || meta.Links.Next == "" {
			break
		}
		opts.Cursor = meta.Links.Next
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *vultrDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	records := make([]dnsmgr.DNSRecord, 0)
	opts := &govultr.ListOptions{PerPage: 100}
	for {
		list, meta, _, err := m.client.DomainRecord.List(ctx, req.Domain, opts)
		if err != nil {
			return nil, err
		}
		for _, r := range list {
			name := r.Name
			if name == "" {
				name = "@"
			}
			records = append(records, dnsmgr.DNSRecord{
				Id:       r.ID,
				Domain:   req.Domain,
				Name:     name,
				FullName: dnsmgr.ToFullName(name, req.Domain),
				Type:     r.Type,
				Value:    r.Data,
				TTL:      r.TTL,
				Priority: r.Priority,
			})
		}
		if meta == nil || meta.Links == nil || meta.Links.Next == "" {
			break
		}
		opts.Cursor = meta.Links.Next
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *vultrDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 300)
	name := req.Name
	if name == "@" {
		name = ""
	}
	createReq := &govultr.DomainRecordCreateReq{
		Name: name,
		Type: req.Type,
		Data: req.Value,
		TTL:  ttl,
	}
	if req.Priority > 0 {
		createReq.Priority = lo.ToPtr(req.Priority)
	}
	rec, _, err := m.client.DomainRecord.Create(ctx, req.Domain, createReq)
	if err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       rec.ID,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
		Priority: req.Priority,
	}, nil
}

func (m *vultrDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 300)
	name := req.Name
	if name == "@" {
		name = ""
	}
	updateReq := &govultr.DomainRecordUpdateReq{
		Name: lo.ToPtr(name),
		Data: req.Value,
		TTL:  ttl,
	}
	if req.Priority > 0 {
		updateReq.Priority = lo.ToPtr(req.Priority)
	}
	if err := m.client.DomainRecord.Update(ctx, req.Domain, req.RecordId, updateReq); err != nil {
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

func (m *vultrDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	return m.client.DomainRecord.Delete(ctx, req.Domain, req.RecordId)
}
