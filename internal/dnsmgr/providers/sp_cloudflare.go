package providers

import (
	"context"
	"fmt"
	"net/http"
	"net/url"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeCloudflare,
		dnsmgr.ProviderCapabilities{
			CanListZones:   true,
			SupportsProxy:  true,
			SupportsRemark: true,
			Supported:      true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForCloudflare{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			zoneToken := creds.ApiTokenForZone
			if zoneToken == "" {
				zoneToken = creds.ApiToken
			}
			return &cloudflareDNSManager{
				apiToken:  creds.ApiToken,
				zoneToken: zoneToken,
				client:    dnsmgr.NewHTTPClient(false),
			}, nil
		},
	)
}

type cloudflareDNSManager struct {
	apiToken  string
	zoneToken string
	client    *http.Client
}

type cfResp[T any] struct {
	Success    bool `json:"success"`
	Result     T    `json:"result"`
	ResultInfo struct {
		Page       int `json:"page"`
		PerPage    int `json:"per_page"`
		TotalPages int `json:"total_pages"`
	} `json:"result_info"`
	Errors []struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
	} `json:"errors"`
}

func (r cfResp[T]) err() error {
	if r.Success {
		return nil
	}
	if len(r.Errors) > 0 {
		return fmt.Errorf("cloudflare api error %d: %s", r.Errors[0].Code, r.Errors[0].Message)
	}
	return fmt.Errorf("cloudflare api request failed")
}

type cfZone struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status"`
}

type cfRecord struct {
	ID       string `json:"id"`
	ZoneID   string `json:"zone_id"`
	ZoneName string `json:"zone_name"`
	Name     string `json:"name"`
	Type     string `json:"type"`
	Content  string `json:"content"`
	TTL      int    `json:"ttl"`
	Priority int    `json:"priority"`
	Proxied  *bool  `json:"proxied"`
	Comment  string `json:"comment"`
}

func (m *cloudflareDNSManager) headers(token string) map[string]string {
	return map[string]string{
		"Authorization": "Bearer " + token,
	}
}

func (m *cloudflareDNSManager) resolveZoneID(ctx context.Context, zoneId, domainName string) (string, error) {
	if zoneId != "" {
		return zoneId, nil
	}
	var out cfResp[[]cfZone]
	u := "https://api.cloudflare.com/client/v4/zones?name=" + url.QueryEscape(domainName)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, u, m.headers(m.zoneToken), nil, &out); err != nil {
		return "", err
	}
	if err := out.err(); err != nil {
		return "", err
	}
	if len(out.Result) == 0 {
		return "", fmt.Errorf("zone '%s' not found in cloudflare", domainName)
	}
	return out.Result[0].ID, nil
}

func (m *cloudflareDNSManager) ListZones(ctx context.Context, req *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	zones := make([]dnsmgr.DNSZone, 0)
	page := 1
	for {
		q := url.Values{}
		q.Set("page", fmt.Sprintf("%d", page))
		q.Set("per_page", "50")
		if req.Keyword != "" {
			q.Set("name", "contains:"+req.Keyword)
		}
		var out cfResp[[]cfZone]
		if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, "https://api.cloudflare.com/client/v4/zones?"+q.Encode(), m.headers(m.zoneToken), nil, &out); err != nil {
			return nil, err
		}
		if err := out.err(); err != nil {
			return nil, err
		}
		for _, z := range out.Result {
			zones = append(zones, dnsmgr.DNSZone{
				Id:     z.ID,
				Name:   z.Name,
				Status: z.Status,
			})
		}
		if page >= out.ResultInfo.TotalPages || len(out.Result) == 0 {
			break
		}
		page++
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *cloudflareDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	zoneID, err := m.resolveZoneID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0)
	page := 1
	for {
		q := url.Values{}
		q.Set("page", fmt.Sprintf("%d", page))
		q.Set("per_page", "100")
		if req.Type != "" {
			q.Set("type", req.Type)
		}
		var out cfResp[[]cfRecord]
		u := fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records?%s", zoneID, q.Encode())
		if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, u, m.headers(m.apiToken), nil, &out); err != nil {
			return nil, err
		}
		if err := out.err(); err != nil {
			return nil, err
		}
		for _, rec := range out.Result {
			records = append(records, dnsmgr.DNSRecord{
				Id:       rec.ID,
				ZoneId:   zoneID,
				Domain:   req.Domain,
				Name:     dnsmgr.ToRelativeName(rec.Name, req.Domain),
				FullName: rec.Name,
				Type:     rec.Type,
				Value:    rec.Content,
				TTL:      rec.TTL,
				Priority: rec.Priority,
				Proxied:  rec.Proxied,
				Remark:   rec.Comment,
			})
		}
		if page >= out.ResultInfo.TotalPages || len(out.Result) == 0 {
			break
		}
		page++
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *cloudflareDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	zoneID, err := m.resolveZoneID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	body := map[string]any{
		"type":    req.Type,
		"name":    dnsmgr.ToFullName(req.Name, req.Domain),
		"content": req.Value,
		"ttl":     dnsmgr.DefaultTTL(req.TTL, 1),
	}
	if req.Priority > 0 {
		body["priority"] = req.Priority
	}
	if req.Proxied != nil {
		body["proxied"] = *req.Proxied
	}
	if req.Remark != "" {
		body["comment"] = req.Remark
	}
	var out cfResp[cfRecord]
	u := fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records", zoneID)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPost, u, m.headers(m.apiToken), body, &out); err != nil {
		return nil, err
	}
	if err := out.err(); err != nil {
		return nil, err
	}
	rec := out.Result
	return &dnsmgr.DNSRecord{
		Id:       rec.ID,
		ZoneId:   zoneID,
		Domain:   req.Domain,
		Name:     dnsmgr.ToRelativeName(rec.Name, req.Domain),
		FullName: rec.Name,
		Type:     rec.Type,
		Value:    rec.Content,
		TTL:      rec.TTL,
		Priority: rec.Priority,
		Proxied:  rec.Proxied,
		Remark:   rec.Comment,
	}, nil
}

func (m *cloudflareDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	zoneID, err := m.resolveZoneID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	body := map[string]any{
		"type":    req.Type,
		"name":    dnsmgr.ToFullName(req.Name, req.Domain),
		"content": req.Value,
		"ttl":     dnsmgr.DefaultTTL(req.TTL, 1),
		"comment": req.Remark,
	}
	if req.Priority > 0 {
		body["priority"] = req.Priority
	}
	if req.Proxied != nil {
		body["proxied"] = *req.Proxied
	}
	var out cfResp[cfRecord]
	u := fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records/%s", zoneID, req.RecordId)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPatch, u, m.headers(m.apiToken), body, &out); err != nil {
		return nil, err
	}
	if err := out.err(); err != nil {
		return nil, err
	}
	rec := out.Result
	return &dnsmgr.DNSRecord{
		Id:       rec.ID,
		ZoneId:   zoneID,
		Domain:   req.Domain,
		Name:     dnsmgr.ToRelativeName(rec.Name, req.Domain),
		FullName: rec.Name,
		Type:     rec.Type,
		Value:    rec.Content,
		TTL:      rec.TTL,
		Priority: rec.Priority,
		Proxied:  rec.Proxied,
		Remark:   rec.Comment,
	}, nil
}

func (m *cloudflareDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	zoneID, err := m.resolveZoneID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return err
	}
	var out cfResp[map[string]any]
	u := fmt.Sprintf("https://api.cloudflare.com/client/v4/zones/%s/dns_records/%s", zoneID, req.RecordId)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodDelete, u, m.headers(m.apiToken), nil, &out); err != nil {
		return err
	}
	return out.err()
}
