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
		domain.AccessProviderTypeInfomaniak,
		dnsmgr.ProviderCapabilities{
			CanListZones: false,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForInfomaniak{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &infomaniakDNSManager{token: creds.AccessToken, client: dnsmgr.NewHTTPClient(false)}, nil
		},
	)
}

type infomaniakDNSManager struct {
	token  string
	client *http.Client
}

const infomaniakBaseURL = "https://api.infomaniak.com/2/zones"

func (m *infomaniakDNSManager) headers() map[string]string {
	return map[string]string{"Authorization": "Bearer " + m.token}
}

func (m *infomaniakDNSManager) ListZones(_ context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	return &dnsmgr.ListZonesResult{Zones: []dnsmgr.DNSZone{}}, nil
}

func (m *infomaniakDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	var resp struct {
		Result string `json:"result"`
		Data   []struct {
			ID     any    `json:"id"`
			Source string `json:"source"`
			Type   string `json:"type"`
			Target string `json:"target"`
			TTL    int    `json:"ttl"`
		} `json:"data"`
	}
	u := fmt.Sprintf("%s/%s/records", infomaniakBaseURL, req.Domain)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, u, m.headers(), nil, &resp); err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0, len(resp.Data))
	for _, r := range resp.Data {
		name := r.Source
		if name == "" {
			name = "."
		}
		records = append(records, dnsmgr.DNSRecord{
			Id:       fmt.Sprintf("%v", r.ID),
			Domain:   req.Domain,
			Name:     dnsmgr.ToRelativeName(name, req.Domain),
			FullName: dnsmgr.ToFullName(name, req.Domain),
			Type:     r.Type,
			Value:    r.Target,
			TTL:      r.TTL,
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *infomaniakDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	source := req.Name
	if source == "@" {
		source = "."
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 300)
	var resp struct {
		Data any `json:"data"`
	}
	u := fmt.Sprintf("%s/%s/records", infomaniakBaseURL, req.Domain)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPost, u, m.headers(), map[string]any{
		"type":   req.Type,
		"source": source,
		"target": req.Value,
		"ttl":    ttl,
	}, &resp); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       fmt.Sprintf("%v", resp.Data),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
	}, nil
}

func (m *infomaniakDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	source := req.Name
	if source == "@" {
		source = "."
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 300)
	u := fmt.Sprintf("%s/%s/records/%s", infomaniakBaseURL, req.Domain, req.RecordId)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPut, u, m.headers(), map[string]any{
		"type":   req.Type,
		"source": source,
		"target": req.Value,
		"ttl":    ttl,
	}, nil); err != nil {
		return nil, err
	}
	_ = strconv.Itoa
	return &dnsmgr.DNSRecord{
		Id:       req.RecordId,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
	}, nil
}

func (m *infomaniakDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	u := fmt.Sprintf("%s/%s/records/%s", infomaniakBaseURL, req.Domain, req.RecordId)
	return dnsmgr.DoJSONRequest(ctx, m.client, http.MethodDelete, u, m.headers(), nil, nil)
}
