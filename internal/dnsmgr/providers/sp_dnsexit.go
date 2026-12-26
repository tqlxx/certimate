package providers

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func marshalJSONString(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func decodeJSONResponse(resp *http.Response, out any) error {
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(data)))
	}
	if out != nil && len(strings.TrimSpace(string(data))) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeDNSExit,
		dnsmgr.ProviderCapabilities{
			CanListZones: false,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForDNSExit{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &dnsexitDNSManager{apiKey: creds.ApiKey, client: dnsmgr.NewHTTPClient(false)}, nil
		},
	)
}

type dnsexitDNSManager struct {
	apiKey string
	client *http.Client
}

const dnsexitBaseURL = "https://api.dnsexit.com/dns"

func (m *dnsexitDNSManager) headers() map[string]string {
	return map[string]string{"apikey": m.apiKey}
}

func (m *dnsexitDNSManager) ListZones(_ context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	return &dnsmgr.ListZonesResult{Zones: []dnsmgr.DNSZone{}}, nil
}

func (m *dnsexitDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	var resp struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Details []struct {
			Name    string `json:"name"`
			Type    string `json:"type"`
			Content string `json:"content"`
			TTL     int    `json:"ttl"`
		} `json:"details"`
	}
	body := map[string]any{"domain": req.Domain, "action": "list"}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPost, dnsexitBaseURL+"/lse.jsp", m.headers(), body, &resp); err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0, len(resp.Details))
	for _, r := range resp.Details {
		name := r.Name
		if name == "" {
			name = "@"
		}
		records = append(records, dnsmgr.DNSRecord{
			Id:       dnsmgr.MakeSyntheticRecordID(name, r.Type, r.Content),
			Domain:   req.Domain,
			Name:     name,
			FullName: dnsmgr.ToFullName(name, req.Domain),
			Type:     r.Type,
			Value:    r.Content,
			TTL:      r.TTL,
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *dnsexitDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 480)
	name := req.Name
	if name == "@" {
		name = ""
	}
	body := map[string]any{
		"apikey": m.apiKey,
		"domain": req.Domain,
		"add": map[string]any{
			"type":      req.Type,
			"name":      name,
			"content":   req.Value,
			"ttl":       ttl,
			"overwrite": true,
		},
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPost, dnsexitBaseURL+"/ud/", m.headers(), body, nil); err != nil {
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
	}, nil
}

func (m *dnsexitDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	name := req.Name
	if name == "@" {
		name = ""
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 480)
	body := map[string]any{
		"apikey": m.apiKey,
		"domain": req.Domain,
		"update": map[string]any{
			"type":    req.Type,
			"name":    name,
			"content": req.Value,
			"ttl":     ttl,
		},
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPost, dnsexitBaseURL+"/ud/", m.headers(), body, nil); err != nil {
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
	}, nil
}

func (m *dnsexitDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	name := req.Name
	if name == "@" {
		name = ""
	}
	body := map[string]any{
		"apikey": m.apiKey,
		"domain": req.Domain,
		"delete": map[string]any{
			"type": req.Type,
			"name": name,
		},
	}
	return dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPost, dnsexitBaseURL+"/ud/", m.headers(), body, nil)
}
