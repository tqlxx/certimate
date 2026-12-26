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
		domain.AccessProviderTypeClouDNS,
		dnsmgr.ProviderCapabilities{
			CanListZones:   true,
			SupportsStatus: true,
			Supported:      true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForClouDNS{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &cloudnsDNSManager{
				authId:       creds.AuthId,
				authPassword: creds.AuthPassword,
				isSubAuth:    creds.IsSubAuth,
				client:       dnsmgr.NewHTTPClient(false),
			}, nil
		},
	)
}

type cloudnsDNSManager struct {
	authId       string
	authPassword string
	isSubAuth    bool
	client       *http.Client
}

const cloudnsBaseURL = "https://api.cloudns.net/dns"

func (m *cloudnsDNSManager) auth(q url.Values) url.Values {
	if m.isSubAuth {
		q.Set("sub-auth-id", m.authId)
	} else {
		q.Set("auth-id", m.authId)
	}
	q.Set("auth-password", m.authPassword)
	return q
}

func (m *cloudnsDNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	q := m.auth(url.Values{})
	q.Set("page", "1")
	q.Set("rows-per-page", "100")
	var raw []struct {
		Name   string `json:"name"`
		Status string `json:"status"`
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, cloudnsBaseURL+"/list-zones.json?"+q.Encode(), nil, nil, &raw); err != nil {
		return nil, err
	}
	zones := make([]dnsmgr.DNSZone, 0, len(raw))
	for _, z := range raw {
		zones = append(zones, dnsmgr.DNSZone{Id: z.Name, Name: z.Name, Status: z.Status})
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *cloudnsDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	q := m.auth(url.Values{})
	q.Set("domain-name", req.Domain)
	var raw map[string]struct {
		ID       string `json:"id"`
		Type     string `json:"type"`
		Host     string `json:"host"`
		Record   string `json:"record"`
		TTL      string `json:"ttl"`
		Priority string `json:"priority"`
		Status   int    `json:"status"`
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, cloudnsBaseURL+"/records.json?"+q.Encode(), nil, nil, &raw); err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0, len(raw))
	for _, r := range raw {
		host := r.Host
		if host == "" {
			host = "@"
		}
		ttl, _ := strconv.Atoi(r.TTL)
		prio, _ := strconv.Atoi(r.Priority)
		records = append(records, dnsmgr.DNSRecord{
			Id:       r.ID,
			Domain:   req.Domain,
			Name:     host,
			FullName: dnsmgr.ToFullName(host, req.Domain),
			Type:     r.Type,
			Value:    r.Record,
			TTL:      ttl,
			Priority: prio,
			Enabled:  dnsmgr.BoolPtr(r.Status == 1),
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *cloudnsDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	host := req.Name
	if host == "@" {
		host = ""
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 3600)
	q := m.auth(url.Values{})
	q.Set("domain-name", req.Domain)
	q.Set("record-type", req.Type)
	q.Set("host", host)
	q.Set("record", req.Value)
	q.Set("ttl", strconv.Itoa(ttl))
	if req.Priority > 0 {
		q.Set("priority", strconv.Itoa(req.Priority))
	}
	var resp struct {
		Status            string `json:"status"`
		StatusDescription string `json:"statusDescription"`
		Data              struct {
			ID int `json:"id"`
		} `json:"data"`
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPost, cloudnsBaseURL+"/add-record.json?"+q.Encode(), nil, nil, &resp); err != nil {
		return nil, err
	}
	if resp.Status != "Success" {
		return nil, fmt.Errorf("cloudns error: %s", resp.StatusDescription)
	}
	return &dnsmgr.DNSRecord{
		Id:       strconv.Itoa(resp.Data.ID),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
		Priority: req.Priority,
		Enabled:  dnsmgr.BoolPtr(true),
	}, nil
}

func (m *cloudnsDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	host := req.Name
	if host == "@" {
		host = ""
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 3600)
	q := m.auth(url.Values{})
	q.Set("domain-name", req.Domain)
	q.Set("record-id", req.RecordId)
	q.Set("host", host)
	q.Set("record", req.Value)
	q.Set("ttl", strconv.Itoa(ttl))
	if req.Priority > 0 {
		q.Set("priority", strconv.Itoa(req.Priority))
	}
	var resp struct {
		Status            string `json:"status"`
		StatusDescription string `json:"statusDescription"`
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPost, cloudnsBaseURL+"/mod-record.json?"+q.Encode(), nil, nil, &resp); err != nil {
		return nil, err
	}
	if resp.Status != "Success" {
		return nil, fmt.Errorf("cloudns error: %s", resp.StatusDescription)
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
		Enabled:  req.Enabled,
	}, nil
}

func (m *cloudnsDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	q := m.auth(url.Values{})
	q.Set("domain-name", req.Domain)
	q.Set("record-id", req.RecordId)
	var resp struct {
		Status            string `json:"status"`
		StatusDescription string `json:"statusDescription"`
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPost, cloudnsBaseURL+"/delete-record.json?"+q.Encode(), nil, nil, &resp); err != nil {
		return err
	}
	if resp.Status != "Success" {
		return fmt.Errorf("cloudns error: %s", resp.StatusDescription)
	}
	return nil
}
