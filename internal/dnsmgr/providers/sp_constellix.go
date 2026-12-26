package providers

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeConstellix,
		dnsmgr.ProviderCapabilities{
			CanListZones: true,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForConstellix{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &constellixDNSManager{
				apiKey:    creds.ApiKey,
				secretKey: creds.SecretKey,
				client:    dnsmgr.NewHTTPClient(false),
			}, nil
		},
	)
}

type constellixDNSManager struct {
	apiKey    string
	secretKey string
	client    *http.Client
}

const constellixBaseURL = "https://api.dns.constellix.com/v1"

func (m *constellixDNSManager) headers() map[string]string {
	ts := strconv.FormatInt(time.Now().UnixMilli(), 10)
	h := hmac.New(sha1.New, []byte(m.secretKey))
	h.Write([]byte(ts))
	sig := base64.StdEncoding.EncodeToString(h.Sum(nil))
	return map[string]string{
		"x-cns-security-token": fmt.Sprintf("%s:%s:%s", m.apiKey, sig, ts),
	}
}

func (m *constellixDNSManager) resolveDomainID(ctx context.Context, zoneId, domainName string) (string, error) {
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
	return "", fmt.Errorf("domain '%s' not found in constellix", domainName)
}

func (m *constellixDNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	var raw []struct {
		ID   int64  `json:"id"`
		Name string `json:"name"`
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, constellixBaseURL+"/domains", m.headers(), nil, &raw); err != nil {
		return nil, err
	}
	zones := make([]dnsmgr.DNSZone, 0, len(raw))
	for _, d := range raw {
		zones = append(zones, dnsmgr.DNSZone{Id: strconv.FormatInt(d.ID, 10), Name: d.Name})
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *constellixDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	domainID, err := m.resolveDomainID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	var raw []struct {
		ID       int64  `json:"id"`
		Name     string `json:"name"`
		Type     string `json:"type"`
		TTL      int    `json:"ttl"`
		Value    any    `json:"value"`
		RoundRobin []struct {
			Value string `json:"value"`
		} `json:"roundRobin"`
	}
	u := fmt.Sprintf("%s/domains/%s/records", constellixBaseURL, domainID)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, u, m.headers(), nil, &raw); err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0, len(raw))
	for _, r := range raw {
		vals := make([]string, 0)
		for _, rr := range r.RoundRobin {
			vals = append(vals, rr.Value)
		}
		if len(vals) == 0 && r.Value != nil {
			vals = append(vals, fmt.Sprintf("%v", r.Value))
		}
		name := r.Name
		if name == "" {
			name = "@"
		}
		records = append(records, dnsmgr.DNSRecord{
			Id:       strconv.FormatInt(r.ID, 10),
			ZoneId:   domainID,
			Domain:   req.Domain,
			Name:     name,
			FullName: dnsmgr.ToFullName(name, req.Domain),
			Type:     strings.ToUpper(r.Type),
			Value:    strings.Join(vals, "\n"),
			TTL:      r.TTL,
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *constellixDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	domainID, err := m.resolveDomainID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	name := req.Name
	if name == "@" {
		name = ""
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 600)
	rt := strings.ToLower(req.Type)
	body := map[string]any{
		"name":       name,
		"ttl":        ttl,
		"roundRobin": []map[string]any{{"value": req.Value}},
	}
	var resp struct {
		ID int64 `json:"id"`
	}
	u := fmt.Sprintf("%s/domains/%s/records/%s", constellixBaseURL, domainID, rt)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPost, u, m.headers(), body, &resp); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       strconv.FormatInt(resp.ID, 10),
		ZoneId:   domainID,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     strings.ToUpper(req.Type),
		Value:    req.Value,
		TTL:      ttl,
	}, nil
}

func (m *constellixDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	domainID, err := m.resolveDomainID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	name := req.Name
	if name == "@" {
		name = ""
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 600)
	rt := strings.ToLower(req.Type)
	lines := strings.Split(strings.TrimSpace(req.Value), "\n")
	rr := make([]map[string]any, 0, len(lines))
	for _, l := range lines {
		if t := strings.TrimSpace(l); t != "" {
			rr = append(rr, map[string]any{"value": t})
		}
	}
	body := map[string]any{
		"name":       name,
		"ttl":        ttl,
		"roundRobin": rr,
	}
	u := fmt.Sprintf("%s/domains/%s/records/%s/%s", constellixBaseURL, domainID, rt, req.RecordId)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPut, u, m.headers(), body, nil); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       req.RecordId,
		ZoneId:   domainID,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     strings.ToUpper(req.Type),
		Value:    req.Value,
		TTL:      ttl,
	}, nil
}

func (m *constellixDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	domainID, err := m.resolveDomainID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return err
	}
	u := fmt.Sprintf("%s/domains/%s/records/%s/%s", constellixBaseURL, domainID, strings.ToLower(req.Type), req.RecordId)
	return dnsmgr.DoJSONRequest(ctx, m.client, http.MethodDelete, u, m.headers(), nil, nil)
}
