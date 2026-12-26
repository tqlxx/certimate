package dnsmgr

import (
	"context"
	"fmt"
	"strings"

	"github.com/certimate-go/certimate/internal/domain"
	"github.com/certimate-go/certimate/internal/domain/dtos"
)

type DNSService struct {
	accessRepo accessRepository
}

func NewDNSService(accessRepo accessRepository) *DNSService {
	return &DNSService{
		accessRepo: accessRepo,
	}
}

func (s *DNSService) ListProviders(_ context.Context) map[string]ProviderCapabilities {
	return Registries.ListCapabilities()
}

func (s *DNSService) getManager(ctx context.Context, accessId string) (DNSManager, ProviderCapabilities, error) {
	if strings.TrimSpace(accessId) == "" {
		return nil, ProviderCapabilities{}, fmt.Errorf("accessId is required")
	}

	access, err := s.accessRepo.GetById(ctx, accessId)
	if err != nil {
		return nil, ProviderCapabilities{}, fmt.Errorf("failed to get access #%s record: %w", accessId, err)
	}
	if access.Reserve != "" {
		return nil, ProviderCapabilities{}, fmt.Errorf("access #%s is not available for DNS management", accessId)
	}

	reg, err := Registries.Get(domain.AccessProviderType(access.Provider))
	if err != nil {
		return nil, ProviderCapabilities{}, err
	}
	if !reg.Capabilities.Supported {
		return nil, reg.Capabilities, UnsupportedManagerErr(access.Provider, reg.Capabilities.UnsupportedReason)
	}

	mgr, err := reg.Factory(&ProviderFactoryOptions{
		ProviderAccessConfig: access.Config,
	})
	if err != nil {
		return nil, reg.Capabilities, fmt.Errorf("failed to initialize DNS provider '%s': %w", access.Provider, err)
	}

	return mgr, reg.Capabilities, nil
}

func (s *DNSService) ListZones(ctx context.Context, req *dtos.DNSListZonesReq) (*ListZonesResult, error) {
	mgr, _, err := s.getManager(ctx, req.AccessId)
	if err != nil {
		return nil, err
	}
	res, err := mgr.ListZones(ctx, &ListZonesRequest{
		Keyword: req.Keyword,
	})
	if err != nil {
		return nil, err
	}
	if res == nil {
		return &ListZonesResult{Zones: []DNSZone{}}, nil
	}
	if res.Zones == nil {
		res.Zones = []DNSZone{}
	}
	res.Zones = FilterZones(res.Zones, req.Keyword)
	return res, nil
}

func (s *DNSService) ListRecords(ctx context.Context, req *dtos.DNSListRecordsReq) (*ListRecordsResult, error) {
	if strings.TrimSpace(req.Domain) == "" {
		return nil, fmt.Errorf("domain is required")
	}
	mgr, _, err := s.getManager(ctx, req.AccessId)
	if err != nil {
		return nil, err
	}
	zone := NormalizeDomain(req.Domain)
	res, err := mgr.ListRecords(ctx, &ListRecordsRequest{
		ZoneId:  strings.TrimSpace(req.ZoneId),
		Domain:  zone,
		Keyword: req.Keyword,
		Type:    strings.ToUpper(strings.TrimSpace(req.Type)),
	})
	if err != nil {
		return nil, err
	}
	if res == nil {
		return &ListRecordsResult{Records: []DNSRecord{}}, nil
	}
	if res.Records == nil {
		res.Records = []DNSRecord{}
	}
	for i := range res.Records {
		if res.Records[i].Domain == "" {
			res.Records[i].Domain = zone
		}
		if res.Records[i].FullName == "" {
			res.Records[i].FullName = ToFullName(res.Records[i].Name, res.Records[i].Domain)
		}
		res.Records[i].Name = ToRelativeName(res.Records[i].Name, res.Records[i].Domain)
		res.Records[i].Type = strings.ToUpper(res.Records[i].Type)
	}
	res.Records = FilterRecords(res.Records, req.Keyword, req.Type)
	return res, nil
}

func (s *DNSService) CreateRecord(ctx context.Context, req *dtos.DNSCreateRecordReq) (*DNSRecord, error) {
	if strings.TrimSpace(req.Domain) == "" {
		return nil, fmt.Errorf("domain is required")
	}
	if strings.TrimSpace(req.Type) == "" {
		return nil, fmt.Errorf("record type is required")
	}
	mgr, _, err := s.getManager(ctx, req.AccessId)
	if err != nil {
		return nil, err
	}
	zone := NormalizeDomain(req.Domain)
	rec, err := mgr.CreateRecord(ctx, &CreateRecordRequest{
		ZoneId:   strings.TrimSpace(req.ZoneId),
		Domain:   zone,
		Name:     ToRelativeName(req.Name, zone),
		Type:     strings.ToUpper(strings.TrimSpace(req.Type)),
		Value:    req.Value,
		TTL:      req.TTL,
		Priority: req.Priority,
		Weight:   req.Weight,
		Line:     strings.TrimSpace(req.Line),
		Proxied:  req.Proxied,
		Remark:   req.Remark,
	})
	if err != nil {
		return nil, err
	}
	if rec != nil {
		if rec.Domain == "" {
			rec.Domain = zone
		}
		if rec.FullName == "" {
			rec.FullName = ToFullName(rec.Name, rec.Domain)
		}
	}
	return rec, nil
}

func (s *DNSService) UpdateRecord(ctx context.Context, req *dtos.DNSUpdateRecordReq) (*DNSRecord, error) {
	if strings.TrimSpace(req.Domain) == "" {
		return nil, fmt.Errorf("domain is required")
	}
	if strings.TrimSpace(req.Type) == "" {
		return nil, fmt.Errorf("record type is required")
	}
	mgr, _, err := s.getManager(ctx, req.AccessId)
	if err != nil {
		return nil, err
	}
	zone := NormalizeDomain(req.Domain)
	oldName := req.OldName
	if oldName == "" {
		oldName = req.Name
	}
	oldType := req.OldType
	if oldType == "" {
		oldType = req.Type
	}
	rec, err := mgr.UpdateRecord(ctx, &UpdateRecordRequest{
		ZoneId:      strings.TrimSpace(req.ZoneId),
		Domain:      zone,
		RecordId:    strings.TrimSpace(req.RecordId),
		Name:        ToRelativeName(req.Name, zone),
		Type:        strings.ToUpper(strings.TrimSpace(req.Type)),
		Value:       req.Value,
		TTL:         req.TTL,
		Priority:    req.Priority,
		Weight:      req.Weight,
		Line:        strings.TrimSpace(req.Line),
		Proxied:     req.Proxied,
		Enabled:     req.Enabled,
		Remark:      req.Remark,
		OldName:     ToRelativeName(oldName, zone),
		OldType:     strings.ToUpper(strings.TrimSpace(oldType)),
		OldValue:    req.OldValue,
		OldTTL:      req.OldTTL,
		OldPriority: req.OldPriority,
	})
	if err != nil {
		return nil, err
	}
	if rec != nil {
		if rec.Domain == "" {
			rec.Domain = zone
		}
		if rec.FullName == "" {
			rec.FullName = ToFullName(rec.Name, rec.Domain)
		}
	}
	return rec, nil
}

func (s *DNSService) DeleteRecord(ctx context.Context, req *dtos.DNSDeleteRecordReq) error {
	if strings.TrimSpace(req.Domain) == "" {
		return fmt.Errorf("domain is required")
	}
	mgr, _, err := s.getManager(ctx, req.AccessId)
	if err != nil {
		return err
	}
	zone := NormalizeDomain(req.Domain)
	return mgr.DeleteRecord(ctx, &DeleteRecordRequest{
		ZoneId:   strings.TrimSpace(req.ZoneId),
		Domain:   zone,
		RecordId: strings.TrimSpace(req.RecordId),
		Name:     ToRelativeName(req.Name, zone),
		Type:     strings.ToUpper(strings.TrimSpace(req.Type)),
		Value:    req.Value,
		TTL:      req.TTL,
		Priority: req.Priority,
	})
}
