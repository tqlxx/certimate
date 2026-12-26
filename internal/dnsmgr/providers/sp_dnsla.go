package providers

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeDNSLA,
		dnsmgr.ProviderCapabilities{
			CanListZones:   true,
			SupportsStatus: true,
			Supported:      true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForDNSLA{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(creds.ApiId+":"+creds.ApiSecret))
			return &dnslaDNSManager{auth: auth, client: dnsmgr.NewHTTPClient(false)}, nil
		},
	)
}

type dnslaDNSManager struct {
	auth   string
	client *http.Client
}

const dnslaBaseURL = "https://api.dns.la"

var dnslaTypeMap = map[string]int{
	"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28, "SRV": 33, "CAA": 257,
}

var dnslaTypeRevMap = map[int]string{
	1: "A", 2: "NS", 5: "CNAME", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 257: "CAA",
}

func (m *dnslaDNSManager) headers() map[string]string {
	return map[string]string{"Authorization": m.auth}
}

func (m *dnslaDNSManager) resolveDomainID(ctx context.Context, zoneId, domainName string) (string, error) {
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
	return "", fmt.Errorf("domain '%s' not found in dnsla", domainName)
}

func (m *dnslaDNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	zones := make([]dnsmgr.DNSZone, 0)
	page := 1
	for {
		var resp struct {
			Code int    `json:"code"`
			Msg  string `json:"msg"`
			Data struct {
				Total   int `json:"total"`
				Results []struct {
					ID     string `json:"id"`
					Domain string `json:"domain"`
					State  int    `json:"state"`
				} `json:"results"`
			} `json:"data"`
		}
		u := fmt.Sprintf("%s/api/domainList?pageIndex=%d&pageSize=100", dnslaBaseURL, page)
		if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, u, m.headers(), nil, &resp); err != nil {
			return nil, err
		}
		if resp.Code != 200 {
			return nil, fmt.Errorf("dnsla error %d: %s", resp.Code, resp.Msg)
		}
		for _, d := range resp.Data.Results {
			zones = append(zones, dnsmgr.DNSZone{Id: d.ID, Name: d.Domain})
		}
		if len(zones) >= resp.Data.Total || len(resp.Data.Results) < 100 {
			break
		}
		page++
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *dnslaDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	domainID, err := m.resolveDomainID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0)
	page := 1
	for {
		var resp struct {
			Code int    `json:"code"`
			Msg  string `json:"msg"`
			Data struct {
				Total   int `json:"total"`
				Results []struct {
					ID         string `json:"id"`
					Host       string `json:"host"`
					Type       int    `json:"type"`
					Data       string `json:"data"`
					TTL        int    `json:"ttl"`
					Preference int    `json:"preference"`
					Weight     int    `json:"weight"`
					Disable    bool   `json:"disable"`
				} `json:"results"`
			} `json:"data"`
		}
		u := fmt.Sprintf("%s/api/recordList?domainId=%s&pageIndex=%d&pageSize=100", dnslaBaseURL, domainID, page)
		if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, u, m.headers(), nil, &resp); err != nil {
			return nil, err
		}
		if resp.Code != 200 {
			return nil, fmt.Errorf("dnsla error %d: %s", resp.Code, resp.Msg)
		}
		for _, rec := range resp.Data.Results {
			rt := dnslaTypeRevMap[rec.Type]
			if rt == "" {
				rt = fmt.Sprintf("TYPE%d", rec.Type)
			}
			records = append(records, dnsmgr.DNSRecord{
				Id:       rec.ID,
				ZoneId:   domainID,
				Domain:   req.Domain,
				Name:     rec.Host,
				FullName: dnsmgr.ToFullName(rec.Host, req.Domain),
				Type:     rt,
				Value:    rec.Data,
				TTL:      rec.TTL,
				Priority: rec.Preference,
				Weight:   rec.Weight,
				Enabled:  dnsmgr.BoolPtr(!rec.Disable),
			})
		}
		if len(records) >= resp.Data.Total || len(resp.Data.Results) < 100 {
			break
		}
		page++
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *dnslaDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	domainID, err := m.resolveDomainID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	typeCode, ok := dnslaTypeMap[strings.ToUpper(req.Type)]
	if !ok {
		return nil, fmt.Errorf("unsupported record type for dnsla: %s", req.Type)
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 600)
	body := map[string]any{
		"domainId": domainID,
		"host":     req.Name,
		"type":     typeCode,
		"data":     req.Value,
		"ttl":      ttl,
	}
	if req.Priority > 0 {
		body["preference"] = req.Priority
	}
	var resp struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
		Data struct {
			ID string `json:"id"`
		} `json:"data"`
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPost, dnslaBaseURL+"/api/record", m.headers(), body, &resp); err != nil {
		return nil, err
	}
	if resp.Code != 200 {
		return nil, fmt.Errorf("dnsla error %d: %s", resp.Code, resp.Msg)
	}
	return &dnsmgr.DNSRecord{
		Id:       resp.Data.ID,
		ZoneId:   domainID,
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

func (m *dnslaDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	typeCode, ok := dnslaTypeMap[strings.ToUpper(req.Type)]
	if !ok {
		return nil, fmt.Errorf("unsupported record type for dnsla: %s", req.Type)
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 600)
	body := map[string]any{
		"id":   req.RecordId,
		"host": req.Name,
		"type": typeCode,
		"data": req.Value,
		"ttl":  ttl,
	}
	if req.Priority > 0 {
		body["preference"] = req.Priority
	}
	if req.Enabled != nil {
		body["disable"] = !*req.Enabled
	}
	var resp struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPut, dnslaBaseURL+"/api/record", m.headers(), body, &resp); err != nil {
		return nil, err
	}
	if resp.Code != 200 {
		return nil, fmt.Errorf("dnsla error %d: %s", resp.Code, resp.Msg)
	}
	return &dnsmgr.DNSRecord{
		Id:       req.RecordId,
		ZoneId:   req.ZoneId,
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

func (m *dnslaDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	var resp struct {
		Code int    `json:"code"`
		Msg  string `json:"msg"`
	}
	u := fmt.Sprintf("%s/api/record?id=%s", dnslaBaseURL, req.RecordId)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodDelete, u, m.headers(), nil, &resp); err != nil {
		return err
	}
	if resp.Code != 200 {
		return fmt.Errorf("dnsla error %d: %s", resp.Code, resp.Msg)
	}
	return nil
}
