package providers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeBeget,
		dnsmgr.ProviderCapabilities{
			CanListZones: false,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForBeget{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &begetDNSManager{
				login:    creds.Username,
				password: creds.ApiPassword,
				client:   dnsmgr.NewHTTPClient(false),
			}, nil
		},
	)
}

type begetDNSManager struct {
	login    string
	password string
	client   *http.Client
}

const begetBaseURL = "https://api.beget.com/api/dns"

func (m *begetDNSManager) call(ctx context.Context, method string, input any, out any) error {
	b, err := json.Marshal(input)
	if err != nil {
		return err
	}
	q := url.Values{}
	q.Set("input_data", string(b))
	q.Set("login", m.login)
	q.Set("passwd", m.password)
	q.Set("input_format", "json")
	q.Set("output_format", "json")
	var wrap struct {
		Status    string `json:"status"`
		ErrorText string `json:"error_text"`
		Answer    struct {
			Status string          `json:"status"`
			Result json.RawMessage `json:"result"`
			Errors []struct {
				ErrorText string `json:"error_text"`
			} `json:"errors"`
		} `json:"answer"`
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, begetBaseURL+"/"+method+"?"+q.Encode(), nil, nil, &wrap); err != nil {
		return err
	}
	if wrap.Status != "success" || wrap.Answer.Status != "success" {
		if wrap.ErrorText != "" {
			return fmt.Errorf("beget error: %s", wrap.ErrorText)
		}
		if len(wrap.Answer.Errors) > 0 {
			return fmt.Errorf("beget error: %s", wrap.Answer.Errors[0].ErrorText)
		}
		return fmt.Errorf("beget api error")
	}
	if out != nil && len(wrap.Answer.Result) > 0 {
		return json.Unmarshal(wrap.Answer.Result, out)
	}
	return nil
}

type begetRecordItem struct {
	Priority int    `json:"priority,omitempty"`
	Value    string `json:"value"`
}

func (m *begetDNSManager) getAll(ctx context.Context, fqdn string) (map[string][]begetRecordItem, error) {
	var res struct {
		Records map[string][]begetRecordItem `json:"records"`
	}
	if err := m.call(ctx, "getData", map[string]any{"fqdn": fqdn}, &res); err != nil {
		return nil, err
	}
	if res.Records == nil {
		res.Records = map[string][]begetRecordItem{}
	}
	return res.Records, nil
}

func (m *begetDNSManager) ListZones(_ context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	return &dnsmgr.ListZonesResult{Zones: []dnsmgr.DNSZone{}}, nil
}

func (m *begetDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	recs, err := m.getAll(ctx, req.Domain)
	if err != nil {
		return nil, err
	}
	out := make([]dnsmgr.DNSRecord, 0)
	for rt, items := range recs {
		for _, it := range items {
			out = append(out, dnsmgr.DNSRecord{
				Id:       dnsmgr.MakeSyntheticRecordID("@", rt, it.Value),
				Domain:   req.Domain,
				Name:     "@",
				FullName: req.Domain,
				Type:     strings.ToUpper(rt),
				Value:    it.Value,
				TTL:      600,
				Priority: it.Priority,
			})
		}
	}
	return &dnsmgr.ListRecordsResult{Records: out}, nil
}

func (m *begetDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	fqdn := dnsmgr.ToFullName(req.Name, req.Domain)
	recs, err := m.getAll(ctx, fqdn)
	if err != nil {
		return nil, err
	}
	rt := strings.ToUpper(req.Type)
	recs[rt] = append(recs[rt], begetRecordItem{Priority: req.Priority, Value: req.Value})
	if err := m.call(ctx, "changeRecords", map[string]any{"fqdn": fqdn, "records": recs}, nil); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       dnsmgr.MakeSyntheticRecordID(req.Name, rt, req.Value),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: fqdn,
		Type:     rt,
		Value:    req.Value,
		TTL:      600,
		Priority: req.Priority,
	}, nil
}

func (m *begetDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	fqdn := dnsmgr.ToFullName(req.Name, req.Domain)
	recs, err := m.getAll(ctx, fqdn)
	if err != nil {
		return nil, err
	}
	rt := strings.ToUpper(req.Type)
	items := make([]begetRecordItem, 0, len(recs[rt]))
	replaced := false
	for _, it := range recs[rt] {
		if !replaced && it.Value == req.OldValue {
			items = append(items, begetRecordItem{Priority: req.Priority, Value: req.Value})
			replaced = true
		} else {
			items = append(items, it)
		}
	}
	if !replaced {
		items = append(items, begetRecordItem{Priority: req.Priority, Value: req.Value})
	}
	recs[rt] = items
	if err := m.call(ctx, "changeRecords", map[string]any{"fqdn": fqdn, "records": recs}, nil); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       dnsmgr.MakeSyntheticRecordID(req.Name, rt, req.Value),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: fqdn,
		Type:     rt,
		Value:    req.Value,
		TTL:      600,
		Priority: req.Priority,
	}, nil
}

func (m *begetDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	fqdn := dnsmgr.ToFullName(req.Name, req.Domain)
	recs, err := m.getAll(ctx, fqdn)
	if err != nil {
		return err
	}
	rt := strings.ToUpper(req.Type)
	filtered := make([]begetRecordItem, 0, len(recs[rt]))
	for _, it := range recs[rt] {
		if it.Value == req.Value {
			continue
		}
		filtered = append(filtered, it)
	}
	recs[rt] = filtered
	return m.call(ctx, "changeRecords", map[string]any{"fqdn": fqdn, "records": recs}, nil)
}
