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
		domain.AccessProviderTypeArvanCloud,
		dnsmgr.ProviderCapabilities{
			CanListZones:  true,
			SupportsProxy: true,
			Supported:     true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForArvanCloud{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			key := creds.ApiKey
			if !strings.HasPrefix(strings.ToLower(key), "apikey ") {
				key = "Apikey " + key
			}
			return &arvancloudDNSManager{authHeader: key, client: dnsmgr.NewHTTPClient(false)}, nil
		},
	)
}

type arvancloudDNSManager struct {
	authHeader string
	client     *http.Client
}

const arvanBaseURL = "https://napi.arvancloud.ir/cdn/4.0"

func (m *arvancloudDNSManager) headers() map[string]string {
	return map[string]string{"Authorization": m.authHeader}
}

func (m *arvancloudDNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	var resp struct {
		Data []struct {
			ID     string `json:"id"`
			Domain string `json:"domain"`
			Status string `json:"status"`
		} `json:"data"`
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, arvanBaseURL+"/domains", m.headers(), nil, &resp); err != nil {
		return nil, err
	}
	zones := make([]dnsmgr.DNSZone, 0, len(resp.Data))
	for _, d := range resp.Data {
		zones = append(zones, dnsmgr.DNSZone{Id: d.ID, Name: d.Domain, Status: d.Status})
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func arvanValueToString(recType string, val any) string {
	switch v := val.(type) {
	case string:
		return v
	case map[string]any:
		for _, k := range []string{"text", "ip", "host"} {
			if s, ok := v[k]; ok {
				return fmt.Sprintf("%v", s)
			}
		}
	case []any:
		parts := make([]string, 0, len(v))
		for _, item := range v {
			parts = append(parts, arvanValueToString(recType, item))
		}
		return strings.Join(parts, "\n")
	}
	return fmt.Sprintf("%v", val)
}

func arvanBuildValue(recType, value string) any {
	switch strings.ToUpper(recType) {
	case "A", "AAAA":
		return []map[string]any{{"ip": value}}
	case "TXT":
		return map[string]any{"text": value}
	case "CNAME":
		return map[string]any{"host": value}
	default:
		return map[string]any{"text": value}
	}
}

func (m *arvancloudDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	var resp struct {
		Data []struct {
			ID    string `json:"id"`
			Name  string `json:"name"`
			Type  string `json:"type"`
			Value any    `json:"value"`
			TTL   int    `json:"ttl"`
			Cloud bool   `json:"cloud"`
		} `json:"data"`
	}
	u := fmt.Sprintf("%s/domains/%s/dns-records?per_page=100", arvanBaseURL, req.Domain)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, u, m.headers(), nil, &resp); err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0, len(resp.Data))
	for _, r := range resp.Data {
		records = append(records, dnsmgr.DNSRecord{
			Id:       r.ID,
			Domain:   req.Domain,
			Name:     r.Name,
			FullName: dnsmgr.ToFullName(r.Name, req.Domain),
			Type:     strings.ToUpper(r.Type),
			Value:    arvanValueToString(r.Type, r.Value),
			TTL:      r.TTL,
			Proxied:  dnsmgr.BoolPtr(r.Cloud),
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *arvancloudDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 120)
	cloud := false
	if req.Proxied != nil {
		cloud = *req.Proxied
	}
	body := map[string]any{
		"name":  req.Name,
		"type":  strings.ToLower(req.Type),
		"value": arvanBuildValue(req.Type, req.Value),
		"ttl":   ttl,
		"cloud": cloud,
	}
	var resp struct {
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	u := fmt.Sprintf("%s/domains/%s/dns-records", arvanBaseURL, req.Domain)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPost, u, m.headers(), body, &resp); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       resp.Data.ID,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
		Proxied:  dnsmgr.BoolPtr(cloud),
	}, nil
}

func (m *arvancloudDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 120)
	cloud := false
	if req.Proxied != nil {
		cloud = *req.Proxied
	}
	body := map[string]any{
		"name":  req.Name,
		"type":  strings.ToLower(req.Type),
		"value": arvanBuildValue(req.Type, req.Value),
		"ttl":   ttl,
		"cloud": cloud,
	}
	u := fmt.Sprintf("%s/domains/%s/dns-records/%s", arvanBaseURL, req.Domain, req.RecordId)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPut, u, m.headers(), body, nil); err != nil {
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
		Proxied:  dnsmgr.BoolPtr(cloud),
	}, nil
}

func (m *arvancloudDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	u := fmt.Sprintf("%s/domains/%s/dns-records/%s", arvanBaseURL, req.Domain, req.RecordId)
	return dnsmgr.DoJSONRequest(ctx, m.client, http.MethodDelete, u, m.headers(), nil, nil)
}
