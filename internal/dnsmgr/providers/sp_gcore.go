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
		domain.AccessProviderTypeGcore,
		dnsmgr.ProviderCapabilities{
			CanListZones: true,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForGcore{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &gcoreDNSManager{token: creds.ApiToken, client: dnsmgr.NewHTTPClient(false)}, nil
		},
	)
}

type gcoreDNSManager struct {
	token  string
	client *http.Client
}

const gcoreBaseURL = "https://api.gcore.com/dns/v2"

func (m *gcoreDNSManager) headers() map[string]string {
	return map[string]string{"Authorization": "APIKey " + m.token}
}

func (m *gcoreDNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	var resp struct {
		Zones []struct {
			ID     int64  `json:"id"`
			Name   string `json:"name"`
			Status string `json:"status"`
		} `json:"zones"`
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, gcoreBaseURL+"/zones?limit=100", m.headers(), nil, &resp); err != nil {
		return nil, err
	}
	zones := make([]dnsmgr.DNSZone, 0, len(resp.Zones))
	for _, z := range resp.Zones {
		zones = append(zones, dnsmgr.DNSZone{Id: fmt.Sprintf("%d", z.ID), Name: z.Name, Status: z.Status})
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *gcoreDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	var resp struct {
		Records []struct {
			Name            string   `json:"name"`
			Type            string   `json:"type"`
			TTL             int      `json:"ttl"`
			ShortAnswers    []string `json:"short_answers"`
		} `json:"records"`
	}
	u := fmt.Sprintf("%s/zones/%s/rrsets", gcoreBaseURL, req.Domain)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, u, m.headers(), nil, &resp); err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0, len(resp.Records))
	for _, r := range resp.Records {
		fullName := dnsmgr.NormalizeDomain(r.Name)
		records = append(records, dnsmgr.DNSRecord{
			Id:       dnsmgr.MakeSyntheticRecordID(fullName, r.Type, ""),
			Domain:   req.Domain,
			Name:     dnsmgr.ToRelativeName(fullName, req.Domain),
			FullName: fullName,
			Type:     r.Type,
			Value:    strings.Join(r.ShortAnswers, "\n"),
			TTL:      r.TTL,
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *gcoreDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 300)
	fullName := dnsmgr.ToFullName(req.Name, req.Domain)
	body := map[string]any{
		"ttl": ttl,
		"resource_records": []map[string]any{
			{"content": []string{req.Value}, "enabled": true},
		},
	}
	u := fmt.Sprintf("%s/zones/%s/%s/%s", gcoreBaseURL, req.Domain, fullName, req.Type)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPost, u, m.headers(), body, nil); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       dnsmgr.MakeSyntheticRecordID(fullName, req.Type, ""),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: fullName,
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
	}, nil
}

func (m *gcoreDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 300)
	fullName := dnsmgr.ToFullName(req.Name, req.Domain)
	lines := strings.Split(strings.TrimSpace(req.Value), "\n")
	rrs := make([]map[string]any, 0, len(lines))
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l != "" {
			rrs = append(rrs, map[string]any{"content": []string{l}, "enabled": true})
		}
	}
	body := map[string]any{
		"ttl":              ttl,
		"resource_records": rrs,
	}
	u := fmt.Sprintf("%s/zones/%s/%s/%s", gcoreBaseURL, req.Domain, fullName, req.Type)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPut, u, m.headers(), body, nil); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       dnsmgr.MakeSyntheticRecordID(fullName, req.Type, ""),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: fullName,
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
	}, nil
}

func (m *gcoreDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	fullName := dnsmgr.ToFullName(req.Name, req.Domain)
	u := fmt.Sprintf("%s/zones/%s/%s/%s", gcoreBaseURL, req.Domain, fullName, req.Type)
	return dnsmgr.DoJSONRequest(ctx, m.client, http.MethodDelete, u, m.headers(), nil, nil)
}
