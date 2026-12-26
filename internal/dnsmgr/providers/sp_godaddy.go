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
		domain.AccessProviderTypeGoDaddy,
		dnsmgr.ProviderCapabilities{
			CanListZones: true,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForGoDaddy{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			authHeader := fmt.Sprintf("sso-key %s:%s", creds.ApiKey, creds.ApiSecret)
			if creds.AuthMethod == "pat" || (creds.ApiKey == "" && creds.PersonalAccessToken != "") {
				authHeader = "Bearer " + creds.PersonalAccessToken
			}
			return &godaddyDNSManager{authHeader: authHeader, client: dnsmgr.NewHTTPClient(false)}, nil
		},
	)
}

type godaddyDNSManager struct {
	authHeader string
	client     *http.Client
}

const godaddyBaseURL = "https://api.godaddy.com"

func (m *godaddyDNSManager) headers() map[string]string {
	return map[string]string{"Authorization": m.authHeader}
}

func (m *godaddyDNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	var raw []struct {
		Domain string `json:"domain"`
		Status string `json:"status"`
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, godaddyBaseURL+"/v1/domains?limit=1000", m.headers(), nil, &raw); err != nil {
		return nil, err
	}
	zones := make([]dnsmgr.DNSZone, 0, len(raw))
	for _, z := range raw {
		zones = append(zones, dnsmgr.DNSZone{Id: z.Domain, Name: z.Domain, Status: z.Status})
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *godaddyDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	var raw []struct {
		Name     string `json:"name"`
		Type     string `json:"type"`
		Data     string `json:"data"`
		TTL      int    `json:"ttl"`
		Priority int    `json:"priority"`
		Weight   int    `json:"weight"`
	}
	u := fmt.Sprintf("%s/v1/domains/%s/records", godaddyBaseURL, req.Domain)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, u, m.headers(), nil, &raw); err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0, len(raw))
	for _, r := range raw {
		records = append(records, dnsmgr.DNSRecord{
			Id:       dnsmgr.MakeSyntheticRecordID(r.Name, r.Type, r.Data),
			Domain:   req.Domain,
			Name:     r.Name,
			FullName: dnsmgr.ToFullName(r.Name, req.Domain),
			Type:     r.Type,
			Value:    r.Data,
			TTL:      r.TTL,
			Priority: r.Priority,
			Weight:   r.Weight,
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *godaddyDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 600)
	rec := map[string]any{
		"name": req.Name,
		"type": req.Type,
		"data": req.Value,
		"ttl":  ttl,
	}
	if req.Priority > 0 {
		rec["priority"] = req.Priority
	}
	u := fmt.Sprintf("%s/v1/domains/%s/records", godaddyBaseURL, req.Domain)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPatch, u, m.headers(), []map[string]any{rec}, nil); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       dnsmgr.MakeSyntheticRecordID(req.Name, req.Type, req.Value),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
		Priority: req.Priority,
	}, nil
}

func (m *godaddyDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 600)
	rec := map[string]any{
		"data": req.Value,
		"ttl":  ttl,
	}
	if req.Priority > 0 {
		rec["priority"] = req.Priority
	}
	u := fmt.Sprintf("%s/v1/domains/%s/records/%s/%s", godaddyBaseURL, req.Domain, req.Type, req.Name)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPut, u, m.headers(), []map[string]any{rec}, nil); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       dnsmgr.MakeSyntheticRecordID(req.Name, req.Type, req.Value),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
		Priority: req.Priority,
	}, nil
}

func (m *godaddyDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	u := fmt.Sprintf("%s/v1/domains/%s/records/%s/%s", godaddyBaseURL, req.Domain, req.Type, req.Name)
	return dnsmgr.DoJSONRequest(ctx, m.client, http.MethodDelete, u, m.headers(), nil, nil)
}
