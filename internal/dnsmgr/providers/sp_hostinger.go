package providers

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeHostinger,
		dnsmgr.ProviderCapabilities{
			CanListZones: false,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForHostinger{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &hostingerDNSManager{token: creds.ApiToken, client: dnsmgr.NewHTTPClient(false)}, nil
		},
	)
}

type hostingerDNSManager struct {
	token  string
	client *http.Client
}

const hostingerBaseURL = "https://developers.hostinger.com/api/dns/v1/zones"

func (m *hostingerDNSManager) headers() map[string]string {
	return map[string]string{"Authorization": "Bearer " + m.token}
}

func (m *hostingerDNSManager) ListZones(_ context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	return &dnsmgr.ListZonesResult{Zones: []dnsmgr.DNSZone{}}, nil
}

func (m *hostingerDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	var raw []struct {
		Name    string `json:"name"`
		Type    string `json:"type"`
		TTL     int    `json:"ttl"`
		Records []struct {
			Content  string `json:"content"`
			Disabled bool   `json:"is_disabled"`
		} `json:"records"`
	}
	u := fmt.Sprintf("%s/%s", hostingerBaseURL, req.Domain)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, u, m.headers(), nil, &raw); err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0, len(raw))
	for _, r := range raw {
		vals := make([]string, 0, len(r.Records))
		enabled := true
		for _, item := range r.Records {
			vals = append(vals, item.Content)
			if item.Disabled {
				enabled = false
			}
		}
		records = append(records, dnsmgr.DNSRecord{
			Id:       dnsmgr.MakeSyntheticRecordID(r.Name, r.Type, ""),
			Domain:   req.Domain,
			Name:     r.Name,
			FullName: dnsmgr.ToFullName(r.Name, req.Domain),
			Type:     r.Type,
			Value:    strings.Join(vals, "\n"),
			TTL:      r.TTL,
			Enabled:  dnsmgr.BoolPtr(enabled),
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *hostingerDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 300)
	body := map[string]any{
		"overwrite": false,
		"zone": []map[string]any{
			{
				"name": req.Name,
				"type": req.Type,
				"ttl":  ttl,
				"records": []map[string]any{
					{"content": req.Value},
				},
			},
		},
	}
	u := fmt.Sprintf("%s/%s", hostingerBaseURL, req.Domain)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPut, u, m.headers(), body, nil); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       dnsmgr.MakeSyntheticRecordID(req.Name, req.Type, ""),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
	}, nil
}

func (m *hostingerDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 300)
	lines := strings.Split(strings.TrimSpace(req.Value), "\n")
	items := make([]map[string]any, 0, len(lines))
	for _, l := range lines {
		if t := strings.TrimSpace(l); t != "" {
			items = append(items, map[string]any{"content": t})
		}
	}
	body := map[string]any{
		"overwrite": true,
		"zone": []map[string]any{
			{
				"name":    req.Name,
				"type":    req.Type,
				"ttl":     ttl,
				"records": items,
			},
		},
	}
	u := fmt.Sprintf("%s/%s", hostingerBaseURL, req.Domain)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPut, u, m.headers(), body, nil); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       dnsmgr.MakeSyntheticRecordID(req.Name, req.Type, ""),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
	}, nil
}

func (m *hostingerDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	body := map[string]any{
		"filters": []map[string]any{
			{"name": req.Name, "type": req.Type},
		},
	}
	u := fmt.Sprintf("%s/%s", hostingerBaseURL, req.Domain)
	return dnsmgr.DoJSONRequest(ctx, m.client, http.MethodDelete, u, m.headers(), body, nil)
}
