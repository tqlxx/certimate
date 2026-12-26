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
		domain.AccessProviderTypeNetlify,
		dnsmgr.ProviderCapabilities{
			CanListZones: true,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForNetlify{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &netlifyDNSManager{token: creds.ApiToken, client: dnsmgr.NewHTTPClient(false)}, nil
		},
	)
}

type netlifyDNSManager struct {
	token  string
	client *http.Client
}

const netlifyBaseURL = "https://api.netlify.com/api/v1"

func (m *netlifyDNSManager) headers() map[string]string {
	return map[string]string{"Authorization": "Bearer " + m.token}
}

func (m *netlifyDNSManager) resolveZoneID(ctx context.Context, zoneId, domainName string) (string, error) {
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
	return "", fmt.Errorf("dns zone '%s' not found in netlify", domainName)
}

func (m *netlifyDNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	var raw []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, netlifyBaseURL+"/dns_zones", m.headers(), nil, &raw); err != nil {
		return nil, err
	}
	zones := make([]dnsmgr.DNSZone, 0, len(raw))
	for _, z := range raw {
		zones = append(zones, dnsmgr.DNSZone{Id: z.ID, Name: z.Name})
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *netlifyDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	zoneID, err := m.resolveZoneID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	var raw []struct {
		ID       string `json:"id"`
		Hostname string `json:"hostname"`
		Type     string `json:"type"`
		Value    string `json:"value"`
		TTL      int    `json:"ttl"`
		Priority int    `json:"priority"`
		Weight   int    `json:"weight"`
	}
	u := fmt.Sprintf("%s/dns_zones/%s/dns_records", netlifyBaseURL, zoneID)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, u, m.headers(), nil, &raw); err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0, len(raw))
	for _, r := range raw {
		fullName := dnsmgr.NormalizeDomain(r.Hostname)
		records = append(records, dnsmgr.DNSRecord{
			Id:       r.ID,
			ZoneId:   zoneID,
			Domain:   req.Domain,
			Name:     dnsmgr.ToRelativeName(fullName, req.Domain),
			FullName: fullName,
			Type:     r.Type,
			Value:    r.Value,
			TTL:      r.TTL,
			Priority: r.Priority,
			Weight:   r.Weight,
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *netlifyDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	zoneID, err := m.resolveZoneID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 3600)
	fullName := dnsmgr.ToFullName(req.Name, req.Domain)
	body := map[string]any{
		"type":     req.Type,
		"hostname": fullName,
		"value":    req.Value,
		"ttl":      ttl,
	}
	if req.Priority > 0 {
		body["priority"] = req.Priority
	}
	var resp struct {
		ID string `json:"id"`
	}
	u := fmt.Sprintf("%s/dns_zones/%s/dns_records", netlifyBaseURL, zoneID)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPost, u, m.headers(), body, &resp); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       resp.ID,
		ZoneId:   zoneID,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: fullName,
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
		Priority: req.Priority,
	}, nil
}

func (m *netlifyDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	if err := m.DeleteRecord(ctx, &dnsmgr.DeleteRecordRequest{
		ZoneId:   req.ZoneId,
		Domain:   req.Domain,
		RecordId: req.RecordId,
	}); err != nil {
		return nil, err
	}
	return m.CreateRecord(ctx, &dnsmgr.CreateRecordRequest{
		ZoneId:   req.ZoneId,
		Domain:   req.Domain,
		Name:     req.Name,
		Type:     req.Type,
		Value:    req.Value,
		TTL:      req.TTL,
		Priority: req.Priority,
	})
}

func (m *netlifyDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	zoneID, err := m.resolveZoneID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return err
	}
	u := fmt.Sprintf("%s/dns_zones/%s/dns_records/%s", netlifyBaseURL, zoneID, req.RecordId)
	return dnsmgr.DoJSONRequest(ctx, m.client, http.MethodDelete, u, m.headers(), nil, nil)
}
