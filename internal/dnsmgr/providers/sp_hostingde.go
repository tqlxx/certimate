package providers

import (
	"context"
	"fmt"
	"net/http"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeHostingde,
		dnsmgr.ProviderCapabilities{
			CanListZones: true,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForHostingde{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &hostingdeDNSManager{apiKey: creds.ApiKey, client: dnsmgr.NewHTTPClient(false)}, nil
		},
	)
}

type hostingdeDNSManager struct {
	apiKey string
	client *http.Client
}

const hostingdeBaseURL = "https://secure.hosting.de/api/dns/v1/json"

func (m *hostingdeDNSManager) findZoneConfig(ctx context.Context, domainName string) (map[string]any, error) {
	body := map[string]any{
		"authToken": m.apiKey,
		"filter": map[string]any{
			"field": "ZoneName",
			"value": domainName,
		},
		"limit": 1,
	}
	var resp struct {
		Status   string `json:"status"`
		Errors   []struct{ Text string `json:"text"` } `json:"errors"`
		Response struct {
			Data []map[string]any `json:"data"`
		} `json:"response"`
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPost, hostingdeBaseURL+"/zoneConfigsFind", nil, body, &resp); err != nil {
		return nil, err
	}
	if resp.Status != "success" && resp.Status != "pending" {
		if len(resp.Errors) > 0 {
			return nil, fmt.Errorf("hostingde error: %s", resp.Errors[0].Text)
		}
		return nil, fmt.Errorf("hostingde api failed")
	}
	if len(resp.Response.Data) == 0 {
		return nil, fmt.Errorf("zone '%s' not found in hosting.de", domainName)
	}
	return resp.Response.Data[0], nil
}

func (m *hostingdeDNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	body := map[string]any{"authToken": m.apiKey, "limit": 100}
	var resp struct {
		Response struct {
			Data []struct {
				ID     string `json:"id"`
				Name   string `json:"name"`
				Status string `json:"status"`
			} `json:"data"`
		} `json:"response"`
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPost, hostingdeBaseURL+"/zoneConfigsFind", nil, body, &resp); err != nil {
		return nil, err
	}
	zones := make([]dnsmgr.DNSZone, 0, len(resp.Response.Data))
	for _, z := range resp.Response.Data {
		zones = append(zones, dnsmgr.DNSZone{Id: z.ID, Name: z.Name, Status: z.Status})
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *hostingdeDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	zc, err := m.findZoneConfig(ctx, req.Domain)
	if err != nil {
		return nil, err
	}
	body := map[string]any{
		"authToken": m.apiKey,
		"filter": map[string]any{
			"field": "ZoneConfigId",
			"value": zc["id"],
		},
		"limit": 500,
	}
	var resp struct {
		Response struct {
			Data []struct {
				ID       string `json:"id"`
				Name     string `json:"name"`
				Type     string `json:"type"`
				Content  string `json:"content"`
				TTL      int    `json:"ttl"`
				Priority int    `json:"priority"`
			} `json:"data"`
		} `json:"response"`
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPost, hostingdeBaseURL+"/recordsFind", nil, body, &resp); err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0, len(resp.Response.Data))
	for _, r := range resp.Response.Data {
		fullName := dnsmgr.NormalizeDomain(r.Name)
		records = append(records, dnsmgr.DNSRecord{
			Id:       r.ID,
			Domain:   req.Domain,
			Name:     dnsmgr.ToRelativeName(fullName, req.Domain),
			FullName: fullName,
			Type:     r.Type,
			Value:    r.Content,
			TTL:      r.TTL,
			Priority: r.Priority,
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *hostingdeDNSManager) zoneUpdate(ctx context.Context, domainName string, add, del []map[string]any) error {
	zc, err := m.findZoneConfig(ctx, domainName)
	if err != nil {
		return err
	}
	body := map[string]any{
		"authToken":       m.apiKey,
		"zoneConfig":      zc,
		"recordsToAdd":    add,
		"recordsToDelete": del,
	}
	var resp struct {
		Status string `json:"status"`
		Errors []struct{ Text string `json:"text"` } `json:"errors"`
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPost, hostingdeBaseURL+"/zoneUpdate", nil, body, &resp); err != nil {
		return err
	}
	if resp.Status != "success" && resp.Status != "pending" {
		if len(resp.Errors) > 0 {
			return fmt.Errorf("hostingde error: %s", resp.Errors[0].Text)
		}
		return fmt.Errorf("hostingde zoneUpdate failed")
	}
	return nil
}

func (m *hostingdeDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 3600)
	fullName := dnsmgr.ToFullName(req.Name, req.Domain)
	rec := map[string]any{
		"name":    fullName,
		"type":    req.Type,
		"content": req.Value,
		"ttl":     ttl,
	}
	if req.Priority > 0 {
		rec["priority"] = req.Priority
	}
	if err := m.zoneUpdate(ctx, req.Domain, []map[string]any{rec}, nil); err != nil {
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

func (m *hostingdeDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 3600)
	fullName := dnsmgr.ToFullName(req.Name, req.Domain)
	add := []map[string]any{{
		"name":    fullName,
		"type":    req.Type,
		"content": req.Value,
		"ttl":     ttl,
	}}
	if req.Priority > 0 {
		add[0]["priority"] = req.Priority
	}
	del := []map[string]any{{"id": req.RecordId}}
	if err := m.zoneUpdate(ctx, req.Domain, add, del); err != nil {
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

func (m *hostingdeDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	return m.zoneUpdate(ctx, req.Domain, nil, []map[string]any{{"id": req.RecordId}})
}
