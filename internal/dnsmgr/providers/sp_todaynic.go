package providers

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeTodayNIC,
		dnsmgr.ProviderCapabilities{
			CanListZones: false,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForTodayNIC{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &todaynicDNSManager{
				userId: creds.UserId,
				apiKey: creds.ApiKey,
				client: dnsmgr.NewHTTPClient(false),
			}, nil
		},
	)
}

type todaynicDNSManager struct {
	userId string
	apiKey string
	client *http.Client
}

const todaynicBaseURL = "https://todapi.now.cn:2443"

func (m *todaynicDNSManager) auth(q url.Values) string {
	q.Set("auth-userid", m.userId)
	q.Set("api-key", m.apiKey)
	return q.Encode()
}

func (m *todaynicDNSManager) ListZones(_ context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	return &dnsmgr.ListZonesResult{Zones: []dnsmgr.DNSZone{}}, nil
}

func (m *todaynicDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	q := url.Values{}
	q.Set("Domain", req.Domain)
	var resp struct {
		List []struct {
			ID       int    `json:"Id"`
			Name     string `json:"Name"`
			Type     string `json:"Type"`
			Value    string `json:"Value"`
			TTL      int    `json:"TTL"`
			Priority int    `json:"Priority"`
		} `json:"list"`
	}
	u := todaynicBaseURL + "/api/dns/get-domain-records.json?" + m.auth(q)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, u, nil, nil, &resp); err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0, len(resp.List))
	for _, r := range resp.List {
		records = append(records, dnsmgr.DNSRecord{
			Id:       strconv.Itoa(r.ID),
			Domain:   req.Domain,
			Name:     r.Name,
			FullName: dnsmgr.ToFullName(r.Name, req.Domain),
			Type:     r.Type,
			Value:    r.Value,
			TTL:      r.TTL,
			Priority: r.Priority,
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *todaynicDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 600)
	q := url.Values{}
	q.Set("Domain", req.Domain)
	q.Set("Name", req.Name)
	q.Set("Type", req.Type)
	q.Set("Value", req.Value)
	q.Set("TTL", strconv.Itoa(ttl))
	if req.Priority > 0 {
		q.Set("Priority", strconv.Itoa(req.Priority))
	}
	var resp struct {
		ID int `json:"Id"`
	}
	u := todaynicBaseURL + "/api/dns/add-domain-record.json?" + m.auth(q)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, u, nil, nil, &resp); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       strconv.Itoa(resp.ID),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
		Priority: req.Priority,
	}, nil
}

func (m *todaynicDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 600)
	q := url.Values{}
	q.Set("Id", req.RecordId)
	q.Set("Domain", req.Domain)
	q.Set("Name", req.Name)
	q.Set("Type", req.Type)
	q.Set("Value", req.Value)
	q.Set("TTL", strconv.Itoa(ttl))
	if req.Priority > 0 {
		q.Set("Priority", strconv.Itoa(req.Priority))
	}
	u := todaynicBaseURL + "/api/dns/update-domain-record.json?" + m.auth(q)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, u, nil, nil, nil); err != nil {
		return nil, fmt.Errorf("todaynic update failed: %w", err)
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
	}, nil
}

func (m *todaynicDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	q := url.Values{}
	q.Set("Id", req.RecordId)
	u := todaynicBaseURL + "/api/dns/delete-domain-record.json?" + m.auth(q)
	return dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, u, nil, nil, nil)
}
