package providers

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeSpaceship,
		dnsmgr.ProviderCapabilities{
			CanListZones: true,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForSpaceship{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &spaceshipDNSManager{
				apiKey:    creds.ApiKey,
				apiSecret: creds.ApiSecret,
				client:    dnsmgr.NewHTTPClient(false),
			}, nil
		},
	)
}

type spaceshipDNSManager struct {
	apiKey    string
	apiSecret string
	client    *http.Client
}

const spaceshipBaseURL = "https://spaceship.dev/api/v1"

func (m *spaceshipDNSManager) headers() map[string]string {
	return map[string]string{
		"X-Api-Key":    m.apiKey,
		"X-Api-Secret": m.apiSecret,
	}
}

func (m *spaceshipDNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	var resp struct {
		Items []struct {
			Name string `json:"name"`
		} `json:"items"`
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, spaceshipBaseURL+"/domains?take=100&skip=0", m.headers(), nil, &resp); err != nil {
		return nil, err
	}
	zones := make([]dnsmgr.DNSZone, 0, len(resp.Items))
	for _, d := range resp.Items {
		zones = append(zones, dnsmgr.DNSZone{Id: d.Name, Name: d.Name})
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *spaceshipDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	var resp struct {
		Items []struct {
			Type       string `json:"type"`
			Name       string `json:"name"`
			TTL        int    `json:"ttl"`
			Address    string `json:"address"`
			CName      string `json:"cname"`
			Value      string `json:"value"`
			Exchange   string `json:"exchange"`
			Preference int    `json:"preference"`
			Nameserver string `json:"nameserver"`
		} `json:"items"`
	}
	u := fmt.Sprintf("%s/dns/records/%s?take=500&skip=0", spaceshipBaseURL, req.Domain)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, u, m.headers(), nil, &resp); err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0, len(resp.Items))
	for _, r := range resp.Items {
		val := r.Value
		if val == "" {
			val = r.Address
		}
		if val == "" {
			val = r.CName
		}
		if val == "" {
			val = r.Exchange
		}
		if val == "" {
			val = r.Nameserver
		}
		records = append(records, dnsmgr.DNSRecord{
			Id:       dnsmgr.MakeSyntheticRecordID(r.Name, r.Type, val),
			Domain:   req.Domain,
			Name:     r.Name,
			FullName: dnsmgr.ToFullName(r.Name, req.Domain),
			Type:     r.Type,
			Value:    val,
			TTL:      r.TTL,
			Priority: r.Preference,
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func spaceshipRecordItem(name, recType, value string, ttl, priority int) map[string]any {
	item := map[string]any{
		"type": strings.ToUpper(recType),
		"name": name,
	}
	if ttl > 0 {
		item["ttl"] = ttl
	}
	switch strings.ToUpper(recType) {
	case "A", "AAAA":
		item["address"] = value
	case "CNAME":
		item["cname"] = value
	case "MX":
		item["exchange"] = value
		item["preference"] = priority
	case "NS":
		item["nameserver"] = value
	default:
		item["value"] = value
	}
	return item
}

func (m *spaceshipDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 3600)
	body := map[string]any{
		"force": false,
		"items": []map[string]any{spaceshipRecordItem(req.Name, req.Type, req.Value, ttl, req.Priority)},
	}
	u := fmt.Sprintf("%s/dns/records/%s", spaceshipBaseURL, req.Domain)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPut, u, m.headers(), body, nil); err != nil {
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
		Priority: req.Priority,
	}, nil
}

func (m *spaceshipDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	if req.OldValue != "" {
		_ = m.DeleteRecord(ctx, &dnsmgr.DeleteRecordRequest{
			Domain:   req.Domain,
			Name:     req.OldName,
			Type:     req.OldType,
			Value:    req.OldValue,
			Priority: req.OldPriority,
		})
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

func (m *spaceshipDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	item := spaceshipRecordItem(req.Name, req.Type, req.Value, 0, req.Priority)
	u := fmt.Sprintf("%s/dns/records/%s", spaceshipBaseURL, req.Domain)
	return dnsmgr.DoJSONRequest(ctx, m.client, http.MethodDelete, u, m.headers(), []map[string]any{item}, nil)
}
