package providers

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeGandinet,
		dnsmgr.ProviderCapabilities{
			CanListZones: true,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForGandinet{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &gandinetDNSManager{token: creds.PersonalAccessToken, client: dnsmgr.NewHTTPClient(false)}, nil
		},
	)
}

type gandinetDNSManager struct {
	token  string
	client *http.Client
}

const gandiBaseURL = "https://api.gandi.net/v5/livedns"

func (m *gandinetDNSManager) headers() map[string]string {
	return map[string]string{"Authorization": "Bearer " + m.token}
}

func (m *gandinetDNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	var raw []struct {
		FQDN string `json:"fqdn"`
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, gandiBaseURL+"/domains?per_page=100", m.headers(), nil, &raw); err != nil {
		return nil, err
	}
	zones := make([]dnsmgr.DNSZone, 0, len(raw))
	for _, d := range raw {
		zones = append(zones, dnsmgr.DNSZone{Id: d.FQDN, Name: d.FQDN})
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *gandinetDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	var raw []struct {
		Name   string   `json:"rrset_name"`
		Type   string   `json:"rrset_type"`
		TTL    int      `json:"rrset_ttl"`
		Values []string `json:"rrset_values"`
	}
	u := fmt.Sprintf("%s/domains/%s/records?per_page=1000", gandiBaseURL, req.Domain)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, u, m.headers(), nil, &raw); err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0, len(raw))
	for _, r := range raw {
		records = append(records, dnsmgr.DNSRecord{
			Id:       dnsmgr.MakeSyntheticRecordID(r.Name, r.Type, ""),
			Domain:   req.Domain,
			Name:     r.Name,
			FullName: dnsmgr.ToFullName(r.Name, req.Domain),
			Type:     r.Type,
			Value:    strings.Join(r.Values, "\n"),
			TTL:      r.TTL,
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func splitGandiValues(recType, val string) []string {
	lines := strings.Split(val, "\n")
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		if strings.EqualFold(recType, "TXT") && !strings.HasPrefix(l, "\"") {
			l = `"` + l + `"`
		}
		out = append(out, l)
	}
	if len(out) == 0 {
		return []string{val}
	}
	return out
}

func (m *gandinetDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 300)
	vals := splitGandiValues(req.Type, req.Value)
	u := fmt.Sprintf("%s/domains/%s/records/%s/%s", gandiBaseURL, req.Domain, req.Name, req.Type)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPut, u, m.headers(), map[string]any{
		"rrset_ttl":    ttl,
		"rrset_values": vals,
	}, nil); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       dnsmgr.MakeSyntheticRecordID(req.Name, req.Type, ""),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    strings.Join(vals, "\n"),
		TTL:      ttl,
	}, nil
}

func (m *gandinetDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	if req.OldName != "" && req.OldType != "" && (req.OldName != req.Name || !strings.EqualFold(req.OldType, req.Type)) {
		_ = m.DeleteRecord(ctx, &dnsmgr.DeleteRecordRequest{
			Domain: req.Domain,
			Name:   req.OldName,
			Type:   req.OldType,
		})
	}
	return m.CreateRecord(ctx, &dnsmgr.CreateRecordRequest{
		Domain: req.Domain,
		Name:   req.Name,
		Type:   req.Type,
		Value:  req.Value,
		TTL:    req.TTL,
	})
}

func (m *gandinetDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	u := fmt.Sprintf("%s/domains/%s/records/%s/%s", gandiBaseURL, req.Domain, req.Name, req.Type)
	return dnsmgr.DoJSONRequest(ctx, m.client, http.MethodDelete, u, m.headers(), nil, nil)
}
