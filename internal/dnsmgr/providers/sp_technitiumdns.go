package providers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeTechnitiumDNS,
		dnsmgr.ProviderCapabilities{
			CanListZones: true,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForTechnitiumDNS{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &technitiumDNSManager{
				serverURL: strings.TrimRight(creds.ServerUrl, "/"),
				apiToken:  creds.ApiToken,
				client:    dnsmgr.NewHTTPClient(creds.AllowInsecureConnections),
			}, nil
		},
	)
}

type technitiumDNSManager struct {
	serverURL string
	apiToken  string
	client    *http.Client
}

func (m *technitiumDNSManager) postForm(ctx context.Context, path string, form url.Values, out any) error {
	form.Set("token", m.apiToken)
	status, body, err := dnsmgr.DoHTTPRequest(ctx, m.client, http.MethodPost, m.serverURL+path, map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
		"Accept":       "application/json",
	}, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	if status >= 400 {
		return fmt.Errorf("technitium HTTP %d: %s", status, string(body))
	}
	if out != nil {
		return json.Unmarshal(body, out)
	}
	return nil
}

func (m *technitiumDNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	var resp struct {
		Status       string `json:"status"`
		ErrorMessage string `json:"errorMessage"`
		Response     struct {
			Zones []struct {
				Name string `json:"name"`
				Type string `json:"type"`
			} `json:"zones"`
		} `json:"response"`
	}
	if err := m.postForm(ctx, "/api/zones/list", url.Values{}, &resp); err != nil {
		return nil, err
	}
	if resp.Status != "ok" {
		return nil, fmt.Errorf("technitium error: %s", resp.ErrorMessage)
	}
	zones := make([]dnsmgr.DNSZone, 0, len(resp.Response.Zones))
	for _, z := range resp.Response.Zones {
		zones = append(zones, dnsmgr.DNSZone{Id: z.Name, Name: z.Name, Status: z.Type})
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *technitiumDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	form := url.Values{}
	form.Set("domain", req.Domain)
	form.Set("zone", req.Domain)
	form.Set("listZone", "true")
	var resp struct {
		Status       string `json:"status"`
		ErrorMessage string `json:"errorMessage"`
		Response     struct {
			Records []struct {
				Name     string         `json:"name"`
				Type     string         `json:"type"`
				TTL      int            `json:"ttl"`
				Disabled bool           `json:"disabled"`
				RData    map[string]any `json:"rData"`
			} `json:"records"`
		} `json:"response"`
	}
	if err := m.postForm(ctx, "/api/zones/records/get", form, &resp); err != nil {
		return nil, err
	}
	if resp.Status != "ok" {
		return nil, fmt.Errorf("technitium error: %s", resp.ErrorMessage)
	}
	records := make([]dnsmgr.DNSRecord, 0, len(resp.Response.Records))
	for _, r := range resp.Response.Records {
		val := extractTechnitiumValue(r.Type, r.RData)
		fullName := dnsmgr.NormalizeDomain(r.Name)
		records = append(records, dnsmgr.DNSRecord{
			Id:       dnsmgr.MakeSyntheticRecordID(fullName, r.Type, val),
			Domain:   req.Domain,
			Name:     dnsmgr.ToRelativeName(fullName, req.Domain),
			FullName: fullName,
			Type:     r.Type,
			Value:    val,
			TTL:      r.TTL,
			Enabled:  dnsmgr.BoolPtr(!r.Disabled),
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func extractTechnitiumValue(recType string, rdata map[string]any) string {
	for _, key := range []string{"ipAddress", "cname", "text", "exchange", "nameServer", "ptrName", "value"} {
		if v, ok := rdata[key]; ok {
			return fmt.Sprintf("%v", v)
		}
	}
	return fmt.Sprintf("%v", rdata)
}

func setTechnitiumValueField(form url.Values, recType, value string, priority int) {
	switch strings.ToUpper(recType) {
	case "A", "AAAA":
		form.Set("ipAddress", value)
	case "CNAME":
		form.Set("cname", value)
	case "TXT":
		form.Set("text", value)
	case "MX":
		form.Set("exchange", value)
		form.Set("preference", strconv.Itoa(priority))
	case "NS":
		form.Set("nameServer", value)
	case "PTR":
		form.Set("ptrName", value)
	default:
		form.Set("value", value)
	}
}

func (m *technitiumDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 600)
	fullName := dnsmgr.ToFullName(req.Name, req.Domain)
	form := url.Values{}
	form.Set("zone", req.Domain)
	form.Set("domain", fullName)
	form.Set("type", req.Type)
	form.Set("ttl", strconv.Itoa(ttl))
	setTechnitiumValueField(form, req.Type, req.Value, req.Priority)
	var resp struct {
		Status       string `json:"status"`
		ErrorMessage string `json:"errorMessage"`
	}
	if err := m.postForm(ctx, "/api/zones/records/add", form, &resp); err != nil {
		return nil, err
	}
	if resp.Status != "ok" {
		return nil, fmt.Errorf("technitium error: %s", resp.ErrorMessage)
	}
	return &dnsmgr.DNSRecord{
		Id:       dnsmgr.MakeSyntheticRecordID(fullName, req.Type, req.Value),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: fullName,
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
		Priority: req.Priority,
	}, nil
}

func (m *technitiumDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	if err := m.DeleteRecord(ctx, &dnsmgr.DeleteRecordRequest{
		Domain:   req.Domain,
		Name:     req.OldName,
		Type:     req.OldType,
		Value:    req.OldValue,
		Priority: req.OldPriority,
	}); err != nil {
		return nil, err
	}
	return m.CreateRecord(ctx, &dnsmgr.CreateRecordRequest{
		Domain:   req.Domain,
		Name:     req.Name,
		Type:     req.Type,
		Value:    req.Value,
		TTL:      req.TTL,
		Priority: req.Priority,
	})
}

func (m *technitiumDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	fullName := dnsmgr.ToFullName(req.Name, req.Domain)
	form := url.Values{}
	form.Set("zone", req.Domain)
	form.Set("domain", fullName)
	form.Set("type", req.Type)
	setTechnitiumValueField(form, req.Type, req.Value, req.Priority)
	var resp struct {
		Status       string `json:"status"`
		ErrorMessage string `json:"errorMessage"`
	}
	if err := m.postForm(ctx, "/api/zones/records/delete", form, &resp); err != nil {
		return err
	}
	if resp.Status != "ok" {
		return fmt.Errorf("technitium error: %s", resp.ErrorMessage)
	}
	return nil
}
