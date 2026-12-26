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
		domain.AccessProviderTypeDynv6,
		dnsmgr.ProviderCapabilities{
			CanListZones: true,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForDynv6{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &dynv6DNSManager{token: creds.HttpToken, client: dnsmgr.NewHTTPClient(false)}, nil
		},
	)
}

type dynv6DNSManager struct {
	token  string
	client *http.Client
}

const dynv6BaseURL = "https://dynv6.com/api/v2"

func (m *dynv6DNSManager) headers() map[string]string {
	return map[string]string{"Authorization": "Bearer " + m.token}
}

func (m *dynv6DNSManager) resolveZoneID(ctx context.Context, zoneId, domainName string) (string, error) {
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
	return "", fmt.Errorf("zone '%s' not found in dynv6", domainName)
}

func (m *dynv6DNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	var raw []struct {
		ID   int64  `json:"id"`
		Name string `json:"name"`
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, dynv6BaseURL+"/zones", m.headers(), nil, &raw); err != nil {
		return nil, err
	}
	zones := make([]dnsmgr.DNSZone, 0, len(raw))
	for _, z := range raw {
		zones = append(zones, dnsmgr.DNSZone{Id: strconv.FormatInt(z.ID, 10), Name: z.Name})
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *dynv6DNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	zoneID, err := m.resolveZoneID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	var raw []struct {
		ID       int64  `json:"id"`
		Type     string `json:"type"`
		Name     string `json:"name"`
		Data     string `json:"data"`
		Priority int    `json:"priority"`
		Weight   int    `json:"weight"`
	}
	u := fmt.Sprintf("%s/zones/%s/records", dynv6BaseURL, zoneID)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, u, m.headers(), nil, &raw); err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0, len(raw))
	for _, r := range raw {
		name := r.Name
		if name == "" {
			name = "@"
		}
		records = append(records, dnsmgr.DNSRecord{
			Id:       strconv.FormatInt(r.ID, 10),
			ZoneId:   zoneID,
			Domain:   req.Domain,
			Name:     name,
			FullName: dnsmgr.ToFullName(name, req.Domain),
			Type:     r.Type,
			Value:    r.Data,
			Priority: r.Priority,
			Weight:   r.Weight,
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *dynv6DNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	zoneID, err := m.resolveZoneID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	name := req.Name
	if name == "@" {
		name = ""
	}
	body := map[string]any{
		"type": req.Type,
		"name": name,
		"data": req.Value,
	}
	if req.Priority > 0 {
		body["priority"] = req.Priority
	}
	var resp struct {
		ID int64 `json:"id"`
	}
	u := fmt.Sprintf("%s/zones/%s/records", dynv6BaseURL, zoneID)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPost, u, m.headers(), body, &resp); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       strconv.FormatInt(resp.ID, 10),
		ZoneId:   zoneID,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		Priority: req.Priority,
	}, nil
}

func (m *dynv6DNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	zoneID, err := m.resolveZoneID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	name := req.Name
	if name == "@" {
		name = ""
	}
	body := map[string]any{
		"type": req.Type,
		"name": name,
		"data": req.Value,
	}
	if req.Priority > 0 {
		body["priority"] = req.Priority
	}
	u := fmt.Sprintf("%s/zones/%s/records/%s", dynv6BaseURL, zoneID, req.RecordId)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPatch, u, m.headers(), body, nil); err != nil {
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
		Priority: req.Priority,
	}, nil
}

func (m *dynv6DNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	zoneID, err := m.resolveZoneID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return err
	}
	u := fmt.Sprintf("%s/zones/%s/records/%s", dynv6BaseURL, zoneID, req.RecordId)
	return dnsmgr.DoJSONRequest(ctx, m.client, http.MethodDelete, u, m.headers(), nil, nil)
}
