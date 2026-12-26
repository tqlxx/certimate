package providers

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeDNSMadeEasy,
		dnsmgr.ProviderCapabilities{
			CanListZones: true,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForDNSMadeEasy{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &dnsmadeeasyDNSManager{
				apiKey:    creds.ApiKey,
				apiSecret: creds.ApiSecret,
				client:    dnsmgr.NewHTTPClient(false),
			}, nil
		},
	)
}

type dnsmadeeasyDNSManager struct {
	apiKey    string
	apiSecret string
	client    *http.Client
}

const dmeBaseURL = "https://api.dnsmadeeasy.com/V2.0"

func (m *dnsmadeeasyDNSManager) headers() map[string]string {
	ts := time.Now().UTC().Format(http.TimeFormat)
	mac := hmac.New(sha1.New, []byte(m.apiSecret))
	mac.Write([]byte(ts))
	return map[string]string{
		"x-dnsme-apiKey":      m.apiKey,
		"x-dnsme-requestDate": ts,
		"x-dnsme-hmac":        hex.EncodeToString(mac.Sum(nil)),
	}
}

func (m *dnsmadeeasyDNSManager) resolveDomainID(ctx context.Context, zoneId, domainName string) (string, error) {
	if zoneId != "" {
		return zoneId, nil
	}
	var resp struct {
		ID   int    `json:"id"`
		Name string `json:"name"`
	}
	u := fmt.Sprintf("%s/dns/managed/name?domainname=%s", dmeBaseURL, domainName)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, u, m.headers(), nil, &resp); err != nil {
		return "", err
	}
	return strconv.Itoa(resp.ID), nil
}

func (m *dnsmadeeasyDNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	var resp struct {
		Data []struct {
			ID   int    `json:"id"`
			Name string `json:"name"`
		} `json:"data"`
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, dmeBaseURL+"/dns/managed/", m.headers(), nil, &resp); err != nil {
		return nil, err
	}
	zones := make([]dnsmgr.DNSZone, 0, len(resp.Data))
	for _, d := range resp.Data {
		zones = append(zones, dnsmgr.DNSZone{Id: strconv.Itoa(d.ID), Name: d.Name})
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *dnsmadeeasyDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	domainID, err := m.resolveDomainID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Data []struct {
			ID       int    `json:"id"`
			Name     string `json:"name"`
			Type     string `json:"type"`
			Value    string `json:"value"`
			TTL      int    `json:"ttl"`
			MxLevel  int    `json:"mxLevel"`
			Weight   int    `json:"weight"`
		} `json:"data"`
	}
	u := fmt.Sprintf("%s/dns/managed/%s/records", dmeBaseURL, domainID)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, u, m.headers(), nil, &resp); err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0, len(resp.Data))
	for _, r := range resp.Data {
		name := r.Name
		if name == "" {
			name = "@"
		}
		records = append(records, dnsmgr.DNSRecord{
			Id:       strconv.Itoa(r.ID),
			ZoneId:   domainID,
			Domain:   req.Domain,
			Name:     name,
			FullName: dnsmgr.ToFullName(name, req.Domain),
			Type:     r.Type,
			Value:    r.Value,
			TTL:      r.TTL,
			Priority: r.MxLevel,
			Weight:   r.Weight,
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *dnsmadeeasyDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	domainID, err := m.resolveDomainID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	name := req.Name
	if name == "@" {
		name = ""
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 1800)
	body := map[string]any{
		"name":  name,
		"type":  req.Type,
		"value": req.Value,
		"ttl":   ttl,
	}
	if req.Priority > 0 {
		body["mxLevel"] = req.Priority
	}
	var resp struct {
		ID int `json:"id"`
	}
	u := fmt.Sprintf("%s/dns/managed/%s/records", dmeBaseURL, domainID)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPost, u, m.headers(), body, &resp); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       strconv.Itoa(resp.ID),
		ZoneId:   domainID,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
		Priority: req.Priority,
	}, nil
}

func (m *dnsmadeeasyDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	domainID, err := m.resolveDomainID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	name := req.Name
	if name == "@" {
		name = ""
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 1800)
	body := map[string]any{
		"name":  name,
		"type":  req.Type,
		"value": req.Value,
		"ttl":   ttl,
	}
	if req.Priority > 0 {
		body["mxLevel"] = req.Priority
	}
	u := fmt.Sprintf("%s/dns/managed/%s/records/%s", dmeBaseURL, domainID, req.RecordId)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPut, u, m.headers(), body, nil); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       req.RecordId,
		ZoneId:   domainID,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
		Priority: req.Priority,
	}, nil
}

func (m *dnsmadeeasyDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	domainID, err := m.resolveDomainID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return err
	}
	u := fmt.Sprintf("%s/dns/managed/%s/records/%s", dmeBaseURL, domainID, req.RecordId)
	return dnsmgr.DoJSONRequest(ctx, m.client, http.MethodDelete, u, m.headers(), nil, nil)
}
