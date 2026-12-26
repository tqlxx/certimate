package providers

import (
	"context"
	"fmt"
	"net/http"
	"strconv"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeRainYun,
		dnsmgr.ProviderCapabilities{
			CanListZones: true,
			SupportsLine: true,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForRainYun{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &rainyunDNSManager{apiKey: creds.ApiKey, client: dnsmgr.NewHTTPClient(false)}, nil
		},
	)
}

type rainyunDNSManager struct {
	apiKey string
	client *http.Client
}

const rainyunBaseURL = "https://api.v2.rainyun.com/product"

func (m *rainyunDNSManager) headers() map[string]string {
	return map[string]string{"x-api-key": m.apiKey}
}

func (m *rainyunDNSManager) resolveDomainID(ctx context.Context, zoneId, domainName string) (int, error) {
	if zoneId != "" {
		if id, err := strconv.Atoi(zoneId); err == nil {
			return id, nil
		}
	}
	res, err := m.ListZones(ctx, &dnsmgr.ListZonesRequest{})
	if err != nil {
		return 0, err
	}
	target := dnsmgr.NormalizeDomain(domainName)
	for _, z := range res.Zones {
		if dnsmgr.NormalizeDomain(z.Name) == target {
			return strconv.Atoi(z.Id)
		}
	}
	return 0, fmt.Errorf("domain '%s' not found in rainyun", domainName)
}

func (m *rainyunDNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	var resp struct {
		Code int `json:"code"`
		Data struct {
			Records []struct {
				ID     int    `json:"id"`
				Domain string `json:"domain"`
			} `json:"Records"`
		} `json:"data"`
	}
	u := rainyunBaseURL + `/domain?options={"columnFilters":{"domains.Domain":""},"sort":[],"page":1,"perPage":100}`
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, u, m.headers(), nil, &resp); err != nil {
		return nil, err
	}
	zones := make([]dnsmgr.DNSZone, 0, len(resp.Data.Records))
	for _, d := range resp.Data.Records {
		zones = append(zones, dnsmgr.DNSZone{Id: strconv.Itoa(d.ID), Name: d.Domain})
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *rainyunDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	domainID, err := m.resolveDomainID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Code int `json:"code"`
		Data struct {
			Records []struct {
				ID    int    `json:"record_id"`
				Host  string `json:"host"`
				Level int    `json:"level"`
				Line  string `json:"line"`
				TTL   int    `json:"ttl"`
				Type  string `json:"type"`
				Value string `json:"value"`
			} `json:"Records"`
		} `json:"data"`
	}
	u := fmt.Sprintf("%s/domain/%d/dns?limit=500&page_no=1", rainyunBaseURL, domainID)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, u, m.headers(), nil, &resp); err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0, len(resp.Data.Records))
	for _, rec := range resp.Data.Records {
		records = append(records, dnsmgr.DNSRecord{
			Id:       strconv.Itoa(rec.ID),
			ZoneId:   strconv.Itoa(domainID),
			Domain:   req.Domain,
			Name:     rec.Host,
			FullName: dnsmgr.ToFullName(rec.Host, req.Domain),
			Type:     rec.Type,
			Value:    rec.Value,
			TTL:      rec.TTL,
			Priority: rec.Level,
			Line:     rec.Line,
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *rainyunDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	domainID, err := m.resolveDomainID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 600)
	line := req.Line
	if line == "" {
		line = "DEFAULT"
	}
	body := map[string]any{
		"host":  req.Name,
		"type":  req.Type,
		"value": req.Value,
		"ttl":   ttl,
		"line":  line,
	}
	if req.Priority > 0 {
		body["level"] = req.Priority
	}
	u := fmt.Sprintf("%s/domain/%d/dns", rainyunBaseURL, domainID)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPost, u, m.headers(), body, nil); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       dnsmgr.MakeSyntheticRecordID(req.Name, req.Type, req.Value),
		ZoneId:   strconv.Itoa(domainID),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
		Priority: req.Priority,
		Line:     line,
	}, nil
}

func (m *rainyunDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	domainID, err := m.resolveDomainID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	rid, err := strconv.Atoi(req.RecordId)
	if err != nil {
		return nil, fmt.Errorf("invalid rainyun recordId: %w", err)
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 600)
	line := req.Line
	if line == "" {
		line = "DEFAULT"
	}
	body := map[string]any{
		"record_id": rid,
		"host":      req.Name,
		"type":      req.Type,
		"value":     req.Value,
		"ttl":       ttl,
		"line":      line,
	}
	if req.Priority > 0 {
		body["level"] = req.Priority
	}
	u := fmt.Sprintf("%s/domain/%d/dns", rainyunBaseURL, domainID)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPatch, u, m.headers(), body, nil); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       req.RecordId,
		ZoneId:   strconv.Itoa(domainID),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
		Priority: req.Priority,
		Line:     line,
	}, nil
}

func (m *rainyunDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	domainID, err := m.resolveDomainID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return err
	}
	u := fmt.Sprintf("%s/domain/%d/dns?record_id=%s", rainyunBaseURL, domainID, req.RecordId)
	return dnsmgr.DoJSONRequest(ctx, m.client, http.MethodDelete, u, m.headers(), nil, nil)
}
