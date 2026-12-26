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
		domain.AccessProviderTypeIONOS,
		dnsmgr.ProviderCapabilities{
			CanListZones:   true,
			SupportsStatus: true,
			Supported:      true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForIONOS{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &ionosDNSManager{
				apiKey: creds.ApiKeyPublicPrefix + "." + creds.ApiKeySecret,
				client: dnsmgr.NewHTTPClient(false),
			}, nil
		},
	)
}

type ionosDNSManager struct {
	apiKey string
	client *http.Client
}

const ionosBaseURL = "https://api.hosting.ionos.com/dns/v1"

func (m *ionosDNSManager) headers() map[string]string {
	return map[string]string{"X-Api-Key": m.apiKey}
}

func (m *ionosDNSManager) resolveZoneID(ctx context.Context, zoneId, domainName string) (string, error) {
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
	return "", fmt.Errorf("zone '%s' not found in ionos", domainName)
}

func (m *ionosDNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	var raw []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, ionosBaseURL+"/zones", m.headers(), nil, &raw); err != nil {
		return nil, err
	}
	zones := make([]dnsmgr.DNSZone, 0, len(raw))
	for _, z := range raw {
		zones = append(zones, dnsmgr.DNSZone{Id: z.ID, Name: z.Name})
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *ionosDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	zoneID, err := m.resolveZoneID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Records []struct {
			ID       string `json:"id"`
			Name     string `json:"name"`
			Type     string `json:"type"`
			Content  string `json:"content"`
			TTL      int    `json:"ttl"`
			Prio     int    `json:"prio"`
			Disabled bool   `json:"disabled"`
		} `json:"records"`
	}
	u := fmt.Sprintf("%s/zones/%s", ionosBaseURL, zoneID)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, u, m.headers(), nil, &resp); err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0, len(resp.Records))
	for _, r := range resp.Records {
		fullName := dnsmgr.NormalizeDomain(r.Name)
		records = append(records, dnsmgr.DNSRecord{
			Id:       r.ID,
			ZoneId:   zoneID,
			Domain:   req.Domain,
			Name:     dnsmgr.ToRelativeName(fullName, req.Domain),
			FullName: fullName,
			Type:     r.Type,
			Value:    r.Content,
			TTL:      r.TTL,
			Priority: r.Prio,
			Enabled:  dnsmgr.BoolPtr(!r.Disabled),
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *ionosDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	zoneID, err := m.resolveZoneID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 3600)
	fullName := dnsmgr.ToFullName(req.Name, req.Domain)
	payload := []map[string]any{
		{
			"name":     fullName,
			"type":     req.Type,
			"content":  req.Value,
			"ttl":      ttl,
			"prio":     req.Priority,
			"disabled": false,
		},
	}
	var out []struct {
		ID string `json:"id"`
	}
	u := fmt.Sprintf("%s/zones/%s/records", ionosBaseURL, zoneID)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPost, u, m.headers(), payload, &out); err != nil {
		return nil, err
	}
	id := ""
	if len(out) > 0 {
		id = out[0].ID
	}
	return &dnsmgr.DNSRecord{
		Id:       id,
		ZoneId:   zoneID,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: fullName,
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
		Priority: req.Priority,
		Enabled:  dnsmgr.BoolPtr(true),
	}, nil
}

func (m *ionosDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	zoneID, err := m.resolveZoneID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 3600)
	body := map[string]any{
		"content":  req.Value,
		"ttl":      ttl,
		"prio":     req.Priority,
		"disabled": req.Enabled != nil && !*req.Enabled,
	}
	u := fmt.Sprintf("%s/zones/%s/records/%s", ionosBaseURL, zoneID, req.RecordId)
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
		Priority: req.Priority,
		Enabled:  req.Enabled,
	}, nil
}

func (m *ionosDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	zoneID, err := m.resolveZoneID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return err
	}
	u := fmt.Sprintf("%s/zones/%s/records/%s", ionosBaseURL, zoneID, req.RecordId)
	return dnsmgr.DoJSONRequest(ctx, m.client, http.MethodDelete, u, m.headers(), nil, nil)
}
