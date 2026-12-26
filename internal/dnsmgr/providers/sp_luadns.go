package providers

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"strconv"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeLuaDNS,
		dnsmgr.ProviderCapabilities{
			CanListZones: true,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForLuaDNS{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(creds.Username+":"+creds.ApiKey))
			return &luadnsDNSManager{auth: auth, client: dnsmgr.NewHTTPClient(false)}, nil
		},
	)
}

type luadnsDNSManager struct {
	auth   string
	client *http.Client
}

const luadnsBaseURL = "https://api.luadns.com/v1"

func (m *luadnsDNSManager) headers() map[string]string {
	return map[string]string{"Authorization": m.auth}
}

func (m *luadnsDNSManager) resolveZoneID(ctx context.Context, zoneId, domainName string) (string, error) {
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
	return "", fmt.Errorf("zone '%s' not found in luadns", domainName)
}

func (m *luadnsDNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	var raw []struct {
		ID   int    `json:"id"`
		Name string `json:"name"`
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, luadnsBaseURL+"/zones", m.headers(), nil, &raw); err != nil {
		return nil, err
	}
	zones := make([]dnsmgr.DNSZone, 0, len(raw))
	for _, z := range raw {
		zones = append(zones, dnsmgr.DNSZone{Id: strconv.Itoa(z.ID), Name: z.Name})
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *luadnsDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	zoneID, err := m.resolveZoneID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	var raw []struct {
		ID      int    `json:"id"`
		Name    string `json:"name"`
		Type    string `json:"type"`
		Content string `json:"content"`
		TTL     int    `json:"ttl"`
	}
	u := fmt.Sprintf("%s/zones/%s/records", luadnsBaseURL, zoneID)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, u, m.headers(), nil, &raw); err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0, len(raw))
	for _, r := range raw {
		fullName := dnsmgr.NormalizeDomain(r.Name)
		records = append(records, dnsmgr.DNSRecord{
			Id:       strconv.Itoa(r.ID),
			ZoneId:   zoneID,
			Domain:   req.Domain,
			Name:     dnsmgr.ToRelativeName(fullName, req.Domain),
			FullName: fullName,
			Type:     r.Type,
			Value:    r.Content,
			TTL:      r.TTL,
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *luadnsDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	zoneID, err := m.resolveZoneID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 300)
	fqdn := dnsmgr.ToFQDN(req.Name, req.Domain)
	var resp struct {
		ID int `json:"id"`
	}
	u := fmt.Sprintf("%s/zones/%s/records", luadnsBaseURL, zoneID)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPost, u, m.headers(), map[string]any{
		"name":    fqdn,
		"type":    req.Type,
		"content": req.Value,
		"ttl":     ttl,
	}, &resp); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       strconv.Itoa(resp.ID),
		ZoneId:   zoneID,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
	}, nil
}

func (m *luadnsDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	zoneID, err := m.resolveZoneID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 300)
	fqdn := dnsmgr.ToFQDN(req.Name, req.Domain)
	u := fmt.Sprintf("%s/zones/%s/records/%s", luadnsBaseURL, zoneID, req.RecordId)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPut, u, m.headers(), map[string]any{
		"name":    fqdn,
		"type":    req.Type,
		"content": req.Value,
		"ttl":     ttl,
	}, nil); err != nil {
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

func (m *luadnsDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	zoneID, err := m.resolveZoneID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return err
	}
	u := fmt.Sprintf("%s/zones/%s/records/%s", luadnsBaseURL, zoneID, req.RecordId)
	return dnsmgr.DoJSONRequest(ctx, m.client, http.MethodDelete, u, m.headers(), nil, nil)
}
