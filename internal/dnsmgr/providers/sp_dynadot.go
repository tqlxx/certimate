package providers

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strings"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeDynadot,
		dnsmgr.ProviderCapabilities{
			CanListZones: false,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForDynadot{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &dynadotDNSManager{
				apiKey:    creds.ApiKey,
				apiSecret: creds.ApiSecret,
				client:    dnsmgr.NewHTTPClient(false),
			}, nil
		},
	)
}

type dynadotDNSManager struct {
	apiKey    string
	apiSecret string
	client    *http.Client
}

const dynadotBaseURL = "https://api.dynadot.com"

func (m *dynadotDNSManager) do(ctx context.Context, method, rawPath string, payload any, out any) error {
	var bodyBytes []byte
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		bodyBytes = b
	}
	u, _ := url.Parse(dynadotBaseURL + rawPath)
	fpq := path.Clean("/" + u.EscapedPath())
	if u.RawQuery != "" {
		fpq += "?" + u.RawQuery
	}
	elems := []string{m.apiKey, fpq, "", string(bodyBytes)}
	mac := hmac.New(sha256.New, []byte(m.apiSecret))
	mac.Write([]byte(strings.Join(elems, "\n")))
	sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	hdrs := map[string]string{
		"Authorization": "Bearer " + m.apiKey,
		"X-Signature":   sig,
		"Accept":        "application/json",
		"Content-Type":  "application/json",
	}
	var reader *bytes.Reader
	if len(bodyBytes) > 0 {
		reader = bytes.NewReader(bodyBytes)
	} else {
		reader = bytes.NewReader(nil)
	}
	status, raw, err := dnsmgr.DoHTTPRequest(ctx, m.client, method, u.String(), hdrs, reader)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("dynadot HTTP %d: %s", status, string(raw))
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func (m *dynadotDNSManager) ListZones(_ context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	return &dnsmgr.ListZonesResult{Zones: []dnsmgr.DNSZone{}}, nil
}

func (m *dynadotDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	var resp struct {
		Data struct {
			DNSRecords []struct {
				Type      string `json:"type"`
				Subdomain string `json:"subdomain"`
				Value     string `json:"value"`
				TTL       int    `json:"ttl"`
				Priority  int    `json:"priority"`
			} `json:"dns_records"`
		} `json:"data"`
	}
	if err := m.do(ctx, http.MethodGet, fmt.Sprintf("/restful/v2/domains/%s/records", req.Domain), nil, &resp); err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0, len(resp.Data.DNSRecords))
	for _, r := range resp.Data.DNSRecords {
		sub := r.Subdomain
		if sub == "" {
			sub = "@"
		}
		records = append(records, dnsmgr.DNSRecord{
			Id:       dnsmgr.MakeSyntheticRecordID(sub, r.Type, r.Value),
			Domain:   req.Domain,
			Name:     sub,
			FullName: dnsmgr.ToFullName(sub, req.Domain),
			Type:     strings.ToUpper(r.Type),
			Value:    r.Value,
			TTL:      r.TTL,
			Priority: r.Priority,
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *dynadotDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 300)
	sub := req.Name
	if sub == "@" {
		sub = ""
	}
	body := map[string]any{
		"add_dns_records": []map[string]any{
			{
				"type":      strings.ToLower(req.Type),
				"subdomain": sub,
				"value":     req.Value,
				"ttl":       ttl,
			},
		},
	}
	if err := m.do(ctx, http.MethodPost, fmt.Sprintf("/restful/v2/domains/%s/records", req.Domain), body, nil); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       dnsmgr.MakeSyntheticRecordID(req.Name, req.Type, req.Value),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
	}, nil
}

func (m *dynadotDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	if err := m.DeleteRecord(ctx, &dnsmgr.DeleteRecordRequest{
		Domain: req.Domain,
		Name:   req.OldName,
		Type:   req.OldType,
		Value:  req.OldValue,
	}); err != nil {
		return nil, err
	}
	return m.CreateRecord(ctx, &dnsmgr.CreateRecordRequest{
		Domain: req.Domain,
		Name:   req.Name,
		Type:   req.Type,
		Value:  req.Value,
		TTL:    req.TTL,
	})
}

func (m *dynadotDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	sub := req.Name
	if sub == "@" {
		sub = ""
	}
	body := map[string]any{
		"delete_dns_records": []map[string]any{
			{
				"type":      strings.ToLower(req.Type),
				"subdomain": sub,
				"value":     req.Value,
			},
		},
	}
	return m.do(ctx, http.MethodDelete, fmt.Sprintf("/restful/v2/domains/%s/records", req.Domain), body, nil)
}
