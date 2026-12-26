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
		domain.AccessProviderTypeHetzner,
		dnsmgr.ProviderCapabilities{
			CanListZones: true,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForHetzner{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &hetznerDNSManager{token: creds.ApiToken, client: dnsmgr.NewHTTPClient(false)}, nil
		},
	)
}

type hetznerDNSManager struct {
	token  string
	client *http.Client
}

const hetznerBaseURL = "https://dns.hetzner.com/api/v1"

func (m *hetznerDNSManager) headers() map[string]string {
	return map[string]string{"Auth-API-Token": m.token}
}

func (m *hetznerDNSManager) resolveZoneID(ctx context.Context, zoneId, domainName string) (string, error) {
	if zoneId != "" {
		return zoneId, nil
	}
	res, err := m.ListZones(ctx, &dnsmgr.ListZonesRequest{})
	if err != nil {
		return "", err
	}
	target := dnsmgr.NormalizeDomain(domainName)
	for _, z := range res.Zones {
		if dnsmgr.NormalizeDomain(z.Name) == target {
			return z.Id, nil
		}
	}
	return "", fmt.Errorf("zone '%s' not found in hetzner dns", domainName)
}

func (m *hetznerDNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	zones := make([]dnsmgr.DNSZone, 0)
	page := 1
	for {
		var resp struct {
			Zones []struct {
				ID           string `json:"id"`
				Name         string `json:"name"`
				Status       string `json:"status"`
				RecordsCount int    `json:"records_count"`
			} `json:"zones"`
			Meta struct {
				Pagination struct {
					LastPage int `json:"last_page"`
				} `json:"pagination"`
			} `json:"meta"`
		}
		u := fmt.Sprintf("%s/zones?page=%d&per_page=100", hetznerBaseURL, page)
		if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, u, m.headers(), nil, &resp); err != nil {
			return nil, err
		}
		for _, z := range resp.Zones {
			zones = append(zones, dnsmgr.DNSZone{
				Id:          z.ID,
				Name:        z.Name,
				Status:      z.Status,
				RecordCount: z.RecordsCount,
			})
		}
		if page >= resp.Meta.Pagination.LastPage || len(resp.Zones) == 0 {
			break
		}
		page++
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *hetznerDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	zoneID, err := m.resolveZoneID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0)
	page := 1
	for {
		var resp struct {
			Records []struct {
				ID     string `json:"id"`
				Type   string `json:"type"`
				Name   string `json:"name"`
				Value  string `json:"value"`
				TTL    int    `json:"ttl"`
				ZoneID string `json:"zone_id"`
			} `json:"records"`
			Meta struct {
				Pagination struct {
					LastPage int `json:"last_page"`
				} `json:"pagination"`
			} `json:"meta"`
		}
		u := fmt.Sprintf("%s/records?zone_id=%s&page=%d&per_page=100", hetznerBaseURL, zoneID, page)
		if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, u, m.headers(), nil, &resp); err != nil {
			return nil, err
		}
		for _, r := range resp.Records {
			records = append(records, dnsmgr.DNSRecord{
				Id:       r.ID,
				ZoneId:   r.ZoneID,
				Domain:   req.Domain,
				Name:     r.Name,
				FullName: dnsmgr.ToFullName(r.Name, req.Domain),
				Type:     r.Type,
				Value:    r.Value,
				TTL:      r.TTL,
			})
		}
		if page >= resp.Meta.Pagination.LastPage || len(resp.Records) == 0 {
			break
		}
		page++
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *hetznerDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	zoneID, err := m.resolveZoneID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 300)
	var resp struct {
		Record struct {
			ID string `json:"id"`
		} `json:"record"`
	}
	body := map[string]any{
		"zone_id": zoneID,
		"type":    req.Type,
		"name":    req.Name,
		"value":   req.Value,
		"ttl":     ttl,
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPost, hetznerBaseURL+"/records", m.headers(), body, &resp); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       resp.Record.ID,
		ZoneId:   zoneID,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
	}, nil
}

func (m *hetznerDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	zoneID, err := m.resolveZoneID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 300)
	body := map[string]any{
		"zone_id": zoneID,
		"type":    req.Type,
		"name":    req.Name,
		"value":   req.Value,
		"ttl":     ttl,
	}
	u := fmt.Sprintf("%s/records/%s", hetznerBaseURL, req.RecordId)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPut, u, m.headers(), body, nil); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       req.RecordId,
		ZoneId:   zoneID,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
	}, nil
}

func (m *hetznerDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	u := fmt.Sprintf("%s/records/%s", hetznerBaseURL, req.RecordId)
	return dnsmgr.DoJSONRequest(ctx, m.client, http.MethodDelete, u, m.headers(), nil, nil)
}
