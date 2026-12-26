package providers

import (
	"context"
	"fmt"
	"net/http"
	"net/url"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeVercel,
		dnsmgr.ProviderCapabilities{
			CanListZones: true,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForVercel{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &vercelDNSManager{
				token:  creds.ApiAccessToken,
				teamId: creds.TeamId,
				client: dnsmgr.NewHTTPClient(false),
			}, nil
		},
	)
}

type vercelDNSManager struct {
	token  string
	teamId string
	client *http.Client
}

const vercelBaseURL = "https://api.vercel.com"

func (m *vercelDNSManager) headers() map[string]string {
	return map[string]string{"Authorization": "Bearer " + m.token}
}

func (m *vercelDNSManager) withTeam(u string) string {
	if m.teamId == "" {
		return u
	}
	sep := "?"
	if urlContainsQuery(u) {
		sep = "&"
	}
	return u + sep + "teamId=" + url.QueryEscape(m.teamId)
}

func urlContainsQuery(u string) bool {
	for i := 0; i < len(u); i++ {
		if u[i] == '?' {
			return true
		}
	}
	return false
}

func (m *vercelDNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	var resp struct {
		Domains []struct {
			Name string `json:"name"`
		} `json:"domains"`
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, m.withTeam(vercelBaseURL+"/v5/domains?limit=100"), m.headers(), nil, &resp); err != nil {
		return nil, err
	}
	zones := make([]dnsmgr.DNSZone, 0, len(resp.Domains))
	for _, d := range resp.Domains {
		zones = append(zones, dnsmgr.DNSZone{Id: d.Name, Name: d.Name})
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *vercelDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	var resp struct {
		Records []struct {
			ID         string `json:"id"`
			Name       string `json:"name"`
			Type       string `json:"type"`
			Value      string `json:"value"`
			TTL        int    `json:"ttl"`
			MXPriority int    `json:"mxPriority"`
			Comment    string `json:"comment"`
		} `json:"records"`
	}
	u := m.withTeam(fmt.Sprintf("%s/v4/domains/%s/records?limit=100", vercelBaseURL, req.Domain))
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
			Id:       r.ID,
			Domain:   req.Domain,
			Name:     name,
			FullName: dnsmgr.ToFullName(name, req.Domain),
			Type:     r.Type,
			Value:    r.Value,
			TTL:      r.TTL,
			Priority: r.MXPriority,
			Remark:   r.Comment,
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *vercelDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	name := req.Name
	if name == "@" {
		name = ""
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 60)
	body := map[string]any{
		"name":  name,
		"type":  req.Type,
		"value": req.Value,
		"ttl":   ttl,
	}
	if req.Priority > 0 {
		body["mxPriority"] = req.Priority
	}
	var resp struct {
		UID string `json:"uid"`
	}
	u := m.withTeam(fmt.Sprintf("%s/v2/domains/%s/records", vercelBaseURL, req.Domain))
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPost, u, m.headers(), body, &resp); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       resp.UID,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
		Priority: req.Priority,
	}, nil
}

func (m *vercelDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	name := req.Name
	if name == "@" {
		name = ""
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 60)
	body := map[string]any{
		"name":  name,
		"type":  req.Type,
		"value": req.Value,
		"ttl":   ttl,
	}
	if req.Priority > 0 {
		body["mxPriority"] = req.Priority
	}
	u := m.withTeam(fmt.Sprintf("%s/v1/domains/records/%s", vercelBaseURL, req.RecordId))
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPatch, u, m.headers(), body, nil); err != nil {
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

func (m *vercelDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	u := m.withTeam(fmt.Sprintf("%s/v2/domains/%s/records/%s", vercelBaseURL, req.Domain, req.RecordId))
	return dnsmgr.DoJSONRequest(ctx, m.client, http.MethodDelete, u, m.headers(), nil, nil)
}
