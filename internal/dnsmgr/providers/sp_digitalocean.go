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
		domain.AccessProviderTypeDigitalOcean,
		dnsmgr.ProviderCapabilities{
			CanListZones: true,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForDigitalOcean{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &digitaloceanDNSManager{token: creds.AccessToken, client: dnsmgr.NewHTTPClient(false)}, nil
		},
	)
}

type digitaloceanDNSManager struct {
	token  string
	client *http.Client
}

const doBaseURL = "https://api.digitalocean.com/v2"

func (m *digitaloceanDNSManager) headers() map[string]string {
	return map[string]string{"Authorization": "Bearer " + m.token}
}

func (m *digitaloceanDNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	zones := make([]dnsmgr.DNSZone, 0)
	page := 1
	for {
		var resp struct {
			Domains []struct {
				Name string `json:"name"`
			} `json:"domains"`
			Links struct {
				Pages struct {
					Next string `json:"next"`
				} `json:"pages"`
			} `json:"links"`
		}
		u := fmt.Sprintf("%s/domains?per_page=200&page=%d", doBaseURL, page)
		if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, u, m.headers(), nil, &resp); err != nil {
			return nil, err
		}
		for _, d := range resp.Domains {
			zones = append(zones, dnsmgr.DNSZone{Id: d.Name, Name: d.Name})
		}
		if resp.Links.Pages.Next == "" || len(resp.Domains) == 0 {
			break
		}
		page++
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *digitaloceanDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	records := make([]dnsmgr.DNSRecord, 0)
	page := 1
	for {
		var resp struct {
			Records []struct {
				ID       int    `json:"id"`
				Type     string `json:"type"`
				Name     string `json:"name"`
				Data     string `json:"data"`
				TTL      int    `json:"ttl"`
				Priority int    `json:"priority"`
				Weight   int    `json:"weight"`
			} `json:"domain_records"`
			Links struct {
				Pages struct {
					Next string `json:"next"`
				} `json:"pages"`
			} `json:"links"`
		}
		u := fmt.Sprintf("%s/domains/%s/records?per_page=200&page=%d", doBaseURL, req.Domain, page)
		if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, u, m.headers(), nil, &resp); err != nil {
			return nil, err
		}
		for _, r := range resp.Records {
			records = append(records, dnsmgr.DNSRecord{
				Id:       strconv.Itoa(r.ID),
				Domain:   req.Domain,
				Name:     r.Name,
				FullName: dnsmgr.ToFullName(r.Name, req.Domain),
				Type:     r.Type,
				Value:    r.Data,
				TTL:      r.TTL,
				Priority: r.Priority,
				Weight:   r.Weight,
			})
		}
		if resp.Links.Pages.Next == "" || len(resp.Records) == 0 {
			break
		}
		page++
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *digitaloceanDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 300)
	body := map[string]any{
		"type": req.Type,
		"name": req.Name,
		"data": req.Value,
		"ttl":  ttl,
	}
	if req.Priority > 0 {
		body["priority"] = req.Priority
	}
	var resp struct {
		Record struct {
			ID int `json:"id"`
		} `json:"domain_record"`
	}
	u := fmt.Sprintf("%s/domains/%s/records", doBaseURL, req.Domain)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPost, u, m.headers(), body, &resp); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       strconv.Itoa(resp.Record.ID),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
		Priority: req.Priority,
	}, nil
}

func (m *digitaloceanDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 300)
	body := map[string]any{
		"type": req.Type,
		"name": req.Name,
		"data": req.Value,
		"ttl":  ttl,
	}
	if req.Priority > 0 {
		body["priority"] = req.Priority
	}
	u := fmt.Sprintf("%s/domains/%s/records/%s", doBaseURL, req.Domain, req.RecordId)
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
	}, nil
}

func (m *digitaloceanDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	u := fmt.Sprintf("%s/domains/%s/records/%s", doBaseURL, req.Domain, req.RecordId)
	return dnsmgr.DoJSONRequest(ctx, m.client, http.MethodDelete, u, m.headers(), nil, nil)
}
