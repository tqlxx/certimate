package providers

import (
	"context"
	"fmt"
	"strconv"

	"github.com/namedotcom/go/v4/namecom"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeNameDotCom,
		dnsmgr.ProviderCapabilities{
			CanListZones: true,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForNameDotCom{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &namedotcomDNSManager{client: namecom.New(creds.Username, creds.ApiToken)}, nil
		},
	)
}

type namedotcomDNSManager struct {
	client *namecom.NameCom
}

func (m *namedotcomDNSManager) ListZones(_ context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	zones := make([]dnsmgr.DNSZone, 0)
	var page int32 = 1
	for {
		resp, err := m.client.ListDomains(&namecom.ListDomainsRequest{PerPage: 1000, Page: page})
		if err != nil {
			return nil, err
		}
		for _, d := range resp.Domains {
			zones = append(zones, dnsmgr.DNSZone{Id: d.DomainName, Name: d.DomainName})
		}
		if resp.NextPage == 0 {
			break
		}
		page = resp.NextPage
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *namedotcomDNSManager) ListRecords(_ context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	records := make([]dnsmgr.DNSRecord, 0)
	var page int32 = 1
	for {
		resp, err := m.client.ListRecords(&namecom.ListRecordsRequest{DomainName: req.Domain, PerPage: 1000, Page: page})
		if err != nil {
			return nil, err
		}
		for _, r := range resp.Records {
			name := r.Host
			if name == "" {
				name = "@"
			}
			records = append(records, dnsmgr.DNSRecord{
				Id:       strconv.FormatInt(int64(r.ID), 10),
				Domain:   req.Domain,
				Name:     name,
				FullName: dnsmgr.ToFullName(name, req.Domain),
				Type:     r.Type,
				Value:    r.Answer,
				TTL:      int(r.TTL),
				Priority: int(r.Priority),
			})
		}
		if resp.NextPage == 0 {
			break
		}
		page = resp.NextPage
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *namedotcomDNSManager) CreateRecord(_ context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := uint32(dnsmgr.DefaultTTL(req.TTL, 300))
	host := req.Name
	if host == "@" {
		host = ""
	}
	resp, err := m.client.CreateRecord(&namecom.Record{
		DomainName: req.Domain,
		Host:       host,
		Type:       req.Type,
		Answer:     req.Value,
		TTL:        ttl,
		Priority:   uint32(req.Priority),
	})
	if err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       strconv.FormatInt(int64(resp.ID), 10),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      int(ttl),
		Priority: req.Priority,
	}, nil
}

func (m *namedotcomDNSManager) UpdateRecord(_ context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	id, err := strconv.Atoi(req.RecordId)
	if err != nil {
		return nil, fmt.Errorf("invalid namedotcom recordId: %w", err)
	}
	ttl := uint32(dnsmgr.DefaultTTL(req.TTL, 300))
	host := req.Name
	if host == "@" {
		host = ""
	}
	if _, err := m.client.UpdateRecord(&namecom.Record{
		ID:         int32(id),
		DomainName: req.Domain,
		Host:       host,
		Type:       req.Type,
		Answer:     req.Value,
		TTL:        ttl,
		Priority:   uint32(req.Priority),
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
		TTL:      int(ttl),
		Priority: req.Priority,
	}, nil
}

func (m *namedotcomDNSManager) DeleteRecord(_ context.Context, req *dnsmgr.DeleteRecordRequest) error {
	id, err := strconv.Atoi(req.RecordId)
	if err != nil {
		return fmt.Errorf("invalid namedotcom recordId: %w", err)
	}
	_, err = m.client.DeleteRecord(&namecom.DeleteRecordRequest{
		DomainName: req.Domain,
		ID:         int32(id),
	})
	return err
}
