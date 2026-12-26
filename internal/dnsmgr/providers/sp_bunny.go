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
		domain.AccessProviderTypeBunny,
		dnsmgr.ProviderCapabilities{
			CanListZones: true,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForBunny{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &bunnyDNSManager{apiKey: creds.ApiKey, client: dnsmgr.NewHTTPClient(false)}, nil
		},
	)
}

type bunnyDNSManager struct {
	apiKey string
	client *http.Client
}

const bunnyBaseURL = "https://api.bunny.net"

var bunnyTypeMap = map[string]int{
	"A": 0, "AAAA": 1, "CNAME": 2, "TXT": 3, "MX": 4, "REDIRECT": 5, "FLATTEN": 6, "PULLZONE": 7, "SRV": 8, "CAA": 9, "PTR": 10, "SCRIPT": 11, "NS": 12,
}

var bunnyTypeRevMap = map[int]string{
	0: "A", 1: "AAAA", 2: "CNAME", 3: "TXT", 4: "MX", 5: "REDIRECT", 6: "FLATTEN", 7: "PULLZONE", 8: "SRV", 9: "CAA", 10: "PTR", 11: "SCRIPT", 12: "NS",
}

func (m *bunnyDNSManager) headers() map[string]string {
	return map[string]string{"AccessKey": m.apiKey}
}

func (m *bunnyDNSManager) resolveZoneID(ctx context.Context, zoneId, domainName string) (string, error) {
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
	return "", fmt.Errorf("dns zone '%s' not found in bunny.net", domainName)
}

func (m *bunnyDNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	var resp struct {
		Items []struct {
			ID     int64  `json:"Id"`
			Domain string `json:"Domain"`
		} `json:"Items"`
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, bunnyBaseURL+"/dnszone?perPage=1000", m.headers(), nil, &resp); err != nil {
		return nil, err
	}
	zones := make([]dnsmgr.DNSZone, 0, len(resp.Items))
	for _, z := range resp.Items {
		zones = append(zones, dnsmgr.DNSZone{Id: strconv.FormatInt(z.ID, 10), Name: z.Domain})
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *bunnyDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	zoneID, err := m.resolveZoneID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Records []struct {
			ID       int64  `json:"Id"`
			Type     int    `json:"Type"`
			Name     string `json:"Name"`
			Value    string `json:"Value"`
			TTL      int    `json:"Ttl"`
			Priority int    `json:"Priority"`
			Weight   int    `json:"Weight"`
			Disabled bool   `json:"Disabled"`
			Comment  string `json:"Comment"`
		} `json:"Records"`
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, bunnyBaseURL+"/dnszone/"+zoneID, m.headers(), nil, &resp); err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0, len(resp.Records))
	for _, r := range resp.Records {
		name := r.Name
		if name == "" {
			name = "@"
		}
		rt := bunnyTypeRevMap[r.Type]
		if rt == "" {
			rt = fmt.Sprintf("TYPE%d", r.Type)
		}
		records = append(records, dnsmgr.DNSRecord{
			Id:       strconv.FormatInt(r.ID, 10),
			ZoneId:   zoneID,
			Domain:   req.Domain,
			Name:     name,
			FullName: dnsmgr.ToFullName(name, req.Domain),
			Type:     rt,
			Value:    r.Value,
			TTL:      r.TTL,
			Priority: r.Priority,
			Weight:   r.Weight,
			Enabled:  dnsmgr.BoolPtr(!r.Disabled),
			Remark:   r.Comment,
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *bunnyDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	zoneID, err := m.resolveZoneID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	typeCode, ok := bunnyTypeMap[req.Type]
	if !ok {
		return nil, fmt.Errorf("unsupported record type for bunny: %s", req.Type)
	}
	name := req.Name
	if name == "@" {
		name = ""
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 300)
	body := map[string]any{
		"Type":     typeCode,
		"Name":     name,
		"Value":    req.Value,
		"Ttl":      ttl,
		"Priority": req.Priority,
	}
	var resp struct {
		ID int64 `json:"Id"`
	}
	u := fmt.Sprintf("%s/dnszone/%s/records", bunnyBaseURL, zoneID)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPut, u, m.headers(), body, &resp); err != nil {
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
		TTL:      ttl,
		Priority: req.Priority,
		Enabled:  dnsmgr.BoolPtr(true),
	}, nil
}

func (m *bunnyDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	zoneID, err := m.resolveZoneID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	typeCode, ok := bunnyTypeMap[req.Type]
	if !ok {
		return nil, fmt.Errorf("unsupported record type for bunny: %s", req.Type)
	}
	name := req.Name
	if name == "@" {
		name = ""
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 300)
	body := map[string]any{
		"Type":     typeCode,
		"Name":     name,
		"Value":    req.Value,
		"Ttl":      ttl,
		"Priority": req.Priority,
		"Disabled": req.Enabled != nil && !*req.Enabled,
	}
	u := fmt.Sprintf("%s/dnszone/%s/records/%s", bunnyBaseURL, zoneID, req.RecordId)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPost, u, m.headers(), body, nil); err != nil {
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

func (m *bunnyDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	zoneID, err := m.resolveZoneID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return err
	}
	u := fmt.Sprintf("%s/dnszone/%s/records/%s", bunnyBaseURL, zoneID, req.RecordId)
	return dnsmgr.DoJSONRequest(ctx, m.client, http.MethodDelete, u, m.headers(), nil, nil)
}
