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
		domain.AccessProviderTypeLinode,
		dnsmgr.ProviderCapabilities{
			CanListZones: true,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForLinode{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &linodeDNSManager{token: creds.AccessToken, client: dnsmgr.NewHTTPClient(false)}, nil
		},
	)
}

type linodeDNSManager struct {
	token  string
	client *http.Client
}

const linodeBaseURL = "https://api.linode.com/v4"

func (m *linodeDNSManager) headers() map[string]string {
	return map[string]string{"Authorization": "Bearer " + m.token}
}

func (m *linodeDNSManager) resolveDomainID(ctx context.Context, zoneId, domainName string) (string, error) {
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
	return "", fmt.Errorf("domain '%s' not found in linode", domainName)
}

func (m *linodeDNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	zones := make([]dnsmgr.DNSZone, 0)
	page := 1
	for {
		var resp struct {
			Data []struct {
				ID     int    `json:"id"`
				Domain string `json:"domain"`
				Status string `json:"status"`
			} `json:"data"`
			Pages int `json:"pages"`
		}
		u := fmt.Sprintf("%s/domains?page=%d&page_size=100", linodeBaseURL, page)
		if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, u, m.headers(), nil, &resp); err != nil {
			return nil, err
		}
		for _, d := range resp.Data {
			zones = append(zones, dnsmgr.DNSZone{Id: strconv.Itoa(d.ID), Name: d.Domain, Status: d.Status})
		}
		if page >= resp.Pages || len(resp.Data) == 0 {
			break
		}
		page++
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *linodeDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	domainID, err := m.resolveDomainID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0)
	page := 1
	for {
		var resp struct {
			Data []struct {
				ID       int    `json:"id"`
				Type     string `json:"type"`
				Name     string `json:"name"`
				Target   string `json:"target"`
				TTLSec   int    `json:"ttl_sec"`
				Priority int    `json:"priority"`
				Weight   int    `json:"weight"`
			} `json:"data"`
			Pages int `json:"pages"`
		}
		u := fmt.Sprintf("%s/domains/%s/records?page=%d&page_size=100", linodeBaseURL, domainID, page)
		if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, u, m.headers(), nil, &resp); err != nil {
			return nil, err
		}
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
				Value:    r.Target,
				TTL:      r.TTLSec,
				Priority: r.Priority,
				Weight:   r.Weight,
			})
		}
		if page >= resp.Pages || len(resp.Data) == 0 {
			break
		}
		page++
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *linodeDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	domainID, err := m.resolveDomainID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	name := req.Name
	if name == "@" {
		name = ""
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 300)
	body := map[string]any{
		"type":    req.Type,
		"name":    name,
		"target":  req.Value,
		"ttl_sec": ttl,
	}
	if req.Priority > 0 {
		body["priority"] = req.Priority
	}
	var resp struct {
		ID int `json:"id"`
	}
	u := fmt.Sprintf("%s/domains/%s/records", linodeBaseURL, domainID)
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

func (m *linodeDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	domainID, err := m.resolveDomainID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	name := req.Name
	if name == "@" {
		name = ""
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 300)
	body := map[string]any{
		"type":    req.Type,
		"name":    name,
		"target":  req.Value,
		"ttl_sec": ttl,
	}
	if req.Priority > 0 {
		body["priority"] = req.Priority
	}
	u := fmt.Sprintf("%s/domains/%s/records/%s", linodeBaseURL, domainID, req.RecordId)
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

func (m *linodeDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	domainID, err := m.resolveDomainID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return err
	}
	u := fmt.Sprintf("%s/domains/%s/records/%s", linodeBaseURL, domainID, req.RecordId)
	return dnsmgr.DoJSONRequest(ctx, m.client, http.MethodDelete, u, m.headers(), nil, nil)
}
