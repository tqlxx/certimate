package providers

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeSimplyCom,
		dnsmgr.ProviderCapabilities{
			CanListZones:   false,
			SupportsRemark: true,
			Supported:      true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForSimplyCom{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(creds.AccountNumber+":"+creds.ApiKey))
			return &simplycomDNSManager{auth: auth, client: dnsmgr.NewHTTPClient(false)}, nil
		},
	)
}

type simplycomDNSManager struct {
	auth   string
	client *http.Client
}

const simplyBaseURL = "https://api.simply.com/2"

func (m *simplycomDNSManager) headers() map[string]string {
	return map[string]string{"Authorization": m.auth}
}

func (m *simplycomDNSManager) ListZones(_ context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	return &dnsmgr.ListZonesResult{Zones: []dnsmgr.DNSZone{}}, nil
}

func (m *simplycomDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	var resp struct {
		Records []struct {
			ID       int    `json:"record_id"`
			Name     string `json:"name"`
			Type     string `json:"type"`
			Data     string `json:"data"`
			TTL      int    `json:"ttl"`
			Priority int    `json:"priority"`
			Comment  string `json:"comment"`
		} `json:"records"`
	}
	u := fmt.Sprintf("%s/my/products/%s/dns/records/", simplyBaseURL, req.Domain)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, u, m.headers(), nil, &resp); err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0, len(resp.Records))
	for _, r := range resp.Records {
		name := r.Name
		if name == "" {
			name = "@"
		}
		records = append(records, dnsmgr.DNSRecord{
			Id:       fmt.Sprintf("%d", r.ID),
			Domain:   req.Domain,
			Name:     name,
			FullName: dnsmgr.ToFullName(name, req.Domain),
			Type:     r.Type,
			Value:    r.Data,
			TTL:      r.TTL,
			Priority: r.Priority,
			Remark:   r.Comment,
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *simplycomDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 3600)
	var resp struct {
		Record struct {
			ID int `json:"id"`
		} `json:"record"`
	}
	body := map[string]any{
		"type":     req.Type,
		"name":     req.Name,
		"data":     req.Value,
		"ttl":      ttl,
		"priority": req.Priority,
		"comment":  req.Remark,
	}
	u := fmt.Sprintf("%s/my/products/%s/dns/records/", simplyBaseURL, req.Domain)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPost, u, m.headers(), body, &resp); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       fmt.Sprintf("%d", resp.Record.ID),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
		Priority: req.Priority,
		Remark:   req.Remark,
	}, nil
}

func (m *simplycomDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 3600)
	body := map[string]any{
		"type":     req.Type,
		"name":     req.Name,
		"data":     req.Value,
		"ttl":      ttl,
		"priority": req.Priority,
		"comment":  req.Remark,
	}
	u := fmt.Sprintf("%s/my/products/%s/dns/records/%s/", simplyBaseURL, req.Domain, req.RecordId)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPut, u, m.headers(), body, nil); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       req.RecordId,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
		Priority: req.Priority,
		Remark:   req.Remark,
	}, nil
}

func (m *simplycomDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	u := fmt.Sprintf("%s/my/products/%s/dns/records/%s/", simplyBaseURL, req.Domain, req.RecordId)
	return dnsmgr.DoJSONRequest(ctx, m.client, http.MethodDelete, u, m.headers(), nil, nil)
}
