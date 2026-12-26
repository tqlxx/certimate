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
		domain.AccessProviderTypeRegru,
		dnsmgr.ProviderCapabilities{
			CanListZones: false,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForRegru{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &regruDNSManager{
				username: creds.Username,
				password: creds.Password,
				client:   dnsmgr.NewHTTPClient(false),
			}, nil
		},
	)
}

type regruDNSManager struct {
	username string
	password string
	client   *http.Client
}

const regruBaseURL = "https://api.reg.ru/api/regru2"

func (m *regruDNSManager) call(ctx context.Context, path string, input map[string]any, out any) error {
	b, err := json.Marshal(input)
	if err != nil {
		return err
	}
	q := url.Values{}
	q.Set("username", m.username)
	q.Set("password", m.password)
	q.Set("input_format", "json")
	q.Set("output_format", "json")
	q.Set("input_data", string(b))
	var wrap struct {
		Result    string          `json:"result"`
		ErrorText string          `json:"error_text"`
		Answer    json.RawMessage `json:"answer"`
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPost, regruBaseURL+"/"+path, map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
	}, nil, &wrap); err != nil {
		// Fallback to query params (reg.ru supports GET/POST query params).
		if err2 := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, regruBaseURL+"/"+path+"?"+q.Encode(), nil, nil, &wrap); err2 != nil {
			return err2
		}
	}
	if wrap.Result != "success" {
		return fmt.Errorf("reg.ru error: %s", wrap.ErrorText)
	}
	if out != nil && len(wrap.Answer) > 0 {
		return json.Unmarshal(wrap.Answer, out)
	}
	return nil
}

func (m *regruDNSManager) ListZones(_ context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	return &dnsmgr.ListZonesResult{Zones: []dnsmgr.DNSZone{}}, nil
}

func (m *regruDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	var ans struct {
		Domains []struct {
			RRs []struct {
				Subname string `json:"subname"`
				Rectype string `json:"rectype"`
				Content string `json:"content"`
				Prio    int    `json:"prio"`
			} `json:"rrs"`
		} `json:"domains"`
	}
	if err := m.call(ctx, "zone/get_resource_records", map[string]any{
		"domains": []map[string]any{{"dname": req.Domain}},
	}, &ans); err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0)
	for _, d := range ans.Domains {
		for _, r := range d.RRs {
			sub := r.Subname
			if sub == "" {
				sub = "@"
			}
			records = append(records, dnsmgr.DNSRecord{
				Id:       dnsmgr.MakeSyntheticRecordID(sub, r.Rectype, r.Content),
				Domain:   req.Domain,
				Name:     sub,
				FullName: dnsmgr.ToFullName(sub, req.Domain),
				Type:     strings.ToUpper(r.Rectype),
				Value:    r.Content,
				Priority: r.Prio,
			})
		}
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *regruDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	sub := req.Name
	if sub == "" {
		sub = "@"
	}
	payload := map[string]any{
		"domains":   []map[string]any{{"dname": req.Domain}},
		"subdomain": sub,
	}
	var action string
	switch strings.ToUpper(req.Type) {
	case "A", "AAAA":
		action = "zone/add_alias"
		payload["ipaddr"] = req.Value
	case "CNAME":
		action = "zone/add_cname"
		payload["canonical_name"] = req.Value
	case "TXT":
		action = "zone/add_txt"
		payload["text"] = req.Value
	case "MX":
		action = "zone/add_mx"
		payload["mail_server"] = req.Value
		payload["priority"] = req.Priority
	case "NS":
		action = "zone/add_ns"
		payload["dns_server"] = req.Value
	default:
		return nil, fmt.Errorf("unsupported record type for reg.ru: %s", req.Type)
	}
	if err := m.call(ctx, action, payload, nil); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       dnsmgr.MakeSyntheticRecordID(sub, req.Type, req.Value),
		Domain:   req.Domain,
		Name:     sub,
		FullName: dnsmgr.ToFullName(sub, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		Priority: req.Priority,
	}, nil
}

func (m *regruDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	if req.OldValue != "" {
		_ = m.DeleteRecord(ctx, &dnsmgr.DeleteRecordRequest{
			Domain: req.Domain,
			Name:   req.OldName,
			Type:   req.OldType,
			Value:  req.OldValue,
		})
	}
	return m.CreateRecord(ctx, &dnsmgr.CreateRecordRequest{
		Domain:   req.Domain,
		Name:     req.Name,
		Type:     req.Type,
		Value:    req.Value,
		Priority: req.Priority,
	})
}

func (m *regruDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	sub := req.Name
	if sub == "" {
		sub = "@"
	}
	return m.call(ctx, "zone/remove_record", map[string]any{
		"domains":     []map[string]any{{"dname": req.Domain}},
		"subdomain":   sub,
		"record_type": strings.ToUpper(req.Type),
		"content":     req.Value,
	}, nil)
}
