package providers

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeCPanel,
		dnsmgr.ProviderCapabilities{
			CanListZones: false,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForCPanel{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &cpanelDNSManager{
				serverURL: strings.TrimRight(creds.ServerUrl, "/"),
				username:  creds.Username,
				token:     creds.ApiToken,
				client:    dnsmgr.NewHTTPClient(creds.AllowInsecureConnections),
			}, nil
		},
	)
}

type cpanelDNSManager struct {
	serverURL string
	username  string
	token     string
	client    *http.Client
}

func (m *cpanelDNSManager) headers() map[string]string {
	return map[string]string{"Authorization": fmt.Sprintf("cpanel %s:%s", m.username, m.token)}
}

func (m *cpanelDNSManager) ListZones(_ context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	return &dnsmgr.ListZonesResult{Zones: []dnsmgr.DNSZone{}}, nil
}

type cpanelZoneRecord struct {
	LineIndex  int      `json:"line_index"`
	Type       string   `json:"type"`
	RecordType string   `json:"record_type"`
	Dname      string   `json:"dname_b64"`
	DataB64    []string `json:"data_b64"`
	TTL        int      `json:"ttl"`
}

func (m *cpanelDNSManager) parseZone(ctx context.Context, domainName string) (uint32, []cpanelZoneRecord, error) {
	var resp struct {
		Status int                `json:"status"`
		Errors []string           `json:"errors"`
		Data   []cpanelZoneRecord `json:"data"`
	}
	u := m.serverURL + "/execute/DNS/parse_zone?zone=" + url.QueryEscape(domainName)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, u, m.headers(), nil, &resp); err != nil {
		return 0, nil, err
	}
	if resp.Status == 0 {
		return 0, nil, fmt.Errorf("cpanel error: %s", strings.Join(resp.Errors, "; "))
	}
	var serial uint32
	for _, r := range resp.Data {
		if r.RecordType == "SOA" && len(r.DataB64) > 2 {
			if b, err := base64.StdEncoding.DecodeString(r.DataB64[2]); err == nil {
				if v, err := strconv.ParseUint(string(b), 10, 32); err == nil {
					serial = uint32(v)
				}
			}
		}
	}
	return serial, resp.Data, nil
}

func (m *cpanelDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	_, raw, err := m.parseZone(ctx, req.Domain)
	if err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0)
	for _, r := range raw {
		if r.Type != "record" || r.RecordType == "" {
			continue
		}
		dname := ""
		if b, err := base64.StdEncoding.DecodeString(r.Dname); err == nil {
			dname = string(b)
		}
		vals := make([]string, 0, len(r.DataB64))
		for _, v := range r.DataB64 {
			if b, err := base64.StdEncoding.DecodeString(v); err == nil {
				vals = append(vals, string(b))
			}
		}
		fullName := dnsmgr.ToFullName(dname, req.Domain)
		records = append(records, dnsmgr.DNSRecord{
			Id:       strconv.Itoa(r.LineIndex),
			Domain:   req.Domain,
			Name:     dnsmgr.ToRelativeName(fullName, req.Domain),
			FullName: fullName,
			Type:     r.RecordType,
			Value:    strings.Join(vals, " "),
			TTL:      r.TTL,
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *cpanelDNSManager) massEdit(ctx context.Context, serial uint32, domainName, action, data string) error {
	q := url.Values{}
	q.Set("serial", strconv.FormatUint(uint64(serial), 10))
	q.Set("zone", domainName)
	q.Set(action, data)
	var resp struct {
		Status int      `json:"status"`
		Errors []string `json:"errors"`
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, m.serverURL+"/execute/DNS/mass_edit_zone?"+q.Encode(), m.headers(), nil, &resp); err != nil {
		return err
	}
	if resp.Status == 0 {
		return fmt.Errorf("cpanel error: %s", strings.Join(resp.Errors, "; "))
	}
	return nil
}

func (m *cpanelDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	serial, _, err := m.parseZone(ctx, req.Domain)
	if err != nil {
		return nil, err
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 600)
	dname := dnsmgr.ToFQDN(req.Name, req.Domain)
	data, _ := json.Marshal(map[string]any{
		"dname":       dname,
		"ttl":         ttl,
		"record_type": req.Type,
		"data":        []string{req.Value},
	})
	if err := m.massEdit(ctx, serial, req.Domain, "add", string(data)); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       dnsmgr.MakeSyntheticRecordID(req.Name, req.Type, req.Value),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
	}, nil
}

func (m *cpanelDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	lineIdx, err := strconv.Atoi(req.RecordId)
	if err != nil {
		return nil, fmt.Errorf("invalid cpanel line_index: %w", err)
	}
	serial, _, err := m.parseZone(ctx, req.Domain)
	if err != nil {
		return nil, err
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 600)
	data, _ := json.Marshal(map[string]any{
		"line_index":  lineIdx,
		"dname":       dnsmgr.ToFQDN(req.Name, req.Domain),
		"ttl":         ttl,
		"record_type": req.Type,
		"data":        []string{req.Value},
	})
	if err := m.massEdit(ctx, serial, req.Domain, "edit", string(data)); err != nil {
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
	}, nil
}

func (m *cpanelDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	serial, _, err := m.parseZone(ctx, req.Domain)
	if err != nil {
		return err
	}
	return m.massEdit(ctx, serial, req.Domain, "remove", req.RecordId)
}
