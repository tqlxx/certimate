package providers

import (
	"context"
	"fmt"
	"strconv"

	"github.com/nrdcg/porkbun"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypePorkbun,
		dnsmgr.ProviderCapabilities{
			CanListZones:   false,
			SupportsRemark: true,
			Supported:      true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForPorkbun{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &porkbunDNSManager{client: porkbun.New(creds.SecretApiKey, creds.ApiKey)}, nil
		},
	)
}

type porkbunDNSManager struct {
	client *porkbun.Client
}

func (m *porkbunDNSManager) ListZones(_ context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	return &dnsmgr.ListZonesResult{Zones: []dnsmgr.DNSZone{}}, nil
}

func (m *porkbunDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	raw, err := m.client.RetrieveRecords(ctx, req.Domain)
	if err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0, len(raw))
	for _, r := range raw {
		ttl, _ := strconv.Atoi(r.TTL)
		prio, _ := strconv.Atoi(r.Prio)
		fullName := dnsmgr.NormalizeDomain(r.Name)
		records = append(records, dnsmgr.DNSRecord{
			Id:       r.ID,
			Domain:   req.Domain,
			Name:     dnsmgr.ToRelativeName(fullName, req.Domain),
			FullName: fullName,
			Type:     r.Type,
			Value:    r.Content,
			TTL:      ttl,
			Priority: prio,
			Remark:   r.Notes,
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *porkbunDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 600)
	name := req.Name
	if name == "@" {
		name = ""
	}
	pRec := porkbun.Record{
		Name:    name,
		Type:    req.Type,
		Content: req.Value,
		TTL:     strconv.Itoa(ttl),
		Notes:   req.Remark,
	}
	if req.Priority > 0 {
		pRec.Prio = strconv.Itoa(req.Priority)
	}
	id, err := m.client.CreateRecord(ctx, req.Domain, pRec)
	if err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       fmt.Sprintf("%d", id),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
		Priority: req.Priority,
		Remark:   req.Remark,
	}, nil
}

func (m *porkbunDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	id, err := strconv.Atoi(req.RecordId)
	if err != nil {
		return nil, fmt.Errorf("invalid porkbun recordId: %w", err)
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 600)
	name := req.Name
	if name == "@" {
		name = ""
	}
	pRec := porkbun.Record{
		Name:    name,
		Type:    req.Type,
		Content: req.Value,
		TTL:     strconv.Itoa(ttl),
		Notes:   req.Remark,
	}
	if req.Priority > 0 {
		pRec.Prio = strconv.Itoa(req.Priority)
	}
	if err := m.client.EditRecord(ctx, req.Domain, id, pRec); err != nil {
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
		Remark:   req.Remark,
	}, nil
}

func (m *porkbunDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	id, err := strconv.Atoi(req.RecordId)
	if err != nil {
		return fmt.Errorf("invalid porkbun recordId: %w", err)
	}
	return m.client.DeleteRecord(ctx, req.Domain, id)
}
