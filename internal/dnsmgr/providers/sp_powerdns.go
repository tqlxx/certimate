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
		domain.AccessProviderTypePowerDNS,
		dnsmgr.ProviderCapabilities{
			CanListZones: true,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForPowerDNS{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &powerdnsDNSManager{
				serverURL: strings.TrimRight(creds.ServerUrl, "/"),
				apiKey:    creds.ApiKey,
				client:    dnsmgr.NewHTTPClient(creds.AllowInsecureConnections),
			}, nil
		},
	)
}

type powerdnsDNSManager struct {
	serverURL string
	apiKey    string
	client    *http.Client
}

func (m *powerdnsDNSManager) headers() map[string]string {
	return map[string]string{"X-Api-Key": m.apiKey}
}

func (m *powerdnsDNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	var raw []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		Kind string `json:"kind"`
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, m.serverURL+"/api/v1/servers/localhost/zones", m.headers(), nil, &raw); err != nil {
		return nil, err
	}
	zones := make([]dnsmgr.DNSZone, 0, len(raw))
	for _, z := range raw {
		zones = append(zones, dnsmgr.DNSZone{
			Id:     z.ID,
			Name:   dnsmgr.NormalizeDomain(z.Name),
			Status: z.Kind,
		})
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *powerdnsDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	zoneID := req.ZoneId
	if zoneID == "" {
		zoneID = dnsmgr.ToFQDN(req.Domain, req.Domain)
	}
	var zone struct {
		RRSets []struct {
			Name    string `json:"name"`
			Type    string `json:"type"`
			TTL     int    `json:"ttl"`
			Records []struct {
				Content  string `json:"content"`
				Disabled bool   `json:"disabled"`
			} `json:"records"`
		} `json:"rrsets"`
	}
	u := fmt.Sprintf("%s/api/v1/servers/localhost/zones/%s", m.serverURL, zoneID)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, u, m.headers(), nil, &zone); err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0)
	for _, rs := range zone.RRSets {
		vals := make([]string, 0, len(rs.Records))
		enabled := true
		for _, r := range rs.Records {
			vals = append(vals, r.Content)
			if r.Disabled {
				enabled = false
			}
		}
		fullName := dnsmgr.NormalizeDomain(rs.Name)
		records = append(records, dnsmgr.DNSRecord{
			Id:       dnsmgr.MakeSyntheticRecordID(fullName, rs.Type, ""),
			ZoneId:   zoneID,
			Domain:   req.Domain,
			Name:     dnsmgr.ToRelativeName(fullName, req.Domain),
			FullName: fullName,
			Type:     rs.Type,
			Value:    strings.Join(vals, "\n"),
			TTL:      rs.TTL,
			Enabled:  dnsmgr.BoolPtr(enabled),
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func splitPDNSRecords(recType, value string, disabled bool) []map[string]any {
	lines := strings.Split(value, "\n")
	out := make([]map[string]any, 0, len(lines))
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		if strings.EqualFold(recType, "TXT") && !strings.HasPrefix(l, "\"") {
			l = `"` + l + `"`
		}
		out = append(out, map[string]any{"content": l, "disabled": disabled})
	}
	return out
}

func (m *powerdnsDNSManager) patchZone(ctx context.Context, zoneID, domain string, rrsets []map[string]any) error {
	if zoneID == "" {
		zoneID = dnsmgr.ToFQDN(domain, domain)
	}
	u := fmt.Sprintf("%s/api/v1/servers/localhost/zones/%s", m.serverURL, zoneID)
	return dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPatch, u, m.headers(), map[string]any{"rrsets": rrsets}, nil)
}

func (m *powerdnsDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 300)
	fqdn := dnsmgr.ToFQDN(req.Name, req.Domain)
	rrsets := []map[string]any{
		{
			"name":       fqdn,
			"type":       req.Type,
			"ttl":        ttl,
			"changetype": "REPLACE",
			"records":    splitPDNSRecords(req.Type, req.Value, false),
		},
	}
	if err := m.patchZone(ctx, req.ZoneId, req.Domain, rrsets); err != nil {
		return nil, err
	}
	fullName := dnsmgr.ToFullName(req.Name, req.Domain)
	return &dnsmgr.DNSRecord{
		Id:       dnsmgr.MakeSyntheticRecordID(fullName, req.Type, ""),
		ZoneId:   req.ZoneId,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: fullName,
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
	}, nil
}

func (m *powerdnsDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 300)
	fqdn := dnsmgr.ToFQDN(req.Name, req.Domain)
	oldFQDN := dnsmgr.ToFQDN(req.OldName, req.Domain)
	rrsets := []map[string]any{}
	if req.OldName != "" && req.OldType != "" && (oldFQDN != fqdn || !strings.EqualFold(req.OldType, req.Type)) {
		rrsets = append(rrsets, map[string]any{
			"name":       oldFQDN,
			"type":       req.OldType,
			"changetype": "DELETE",
		})
	}
	disabled := req.Enabled != nil && !*req.Enabled
	rrsets = append(rrsets, map[string]any{
		"name":       fqdn,
		"type":       req.Type,
		"ttl":        ttl,
		"changetype": "REPLACE",
		"records":    splitPDNSRecords(req.Type, req.Value, disabled),
	})
	if err := m.patchZone(ctx, req.ZoneId, req.Domain, rrsets); err != nil {
		return nil, err
	}
	fullName := dnsmgr.ToFullName(req.Name, req.Domain)
	return &dnsmgr.DNSRecord{
		Id:       dnsmgr.MakeSyntheticRecordID(fullName, req.Type, ""),
		ZoneId:   req.ZoneId,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: fullName,
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
		Enabled:  req.Enabled,
	}, nil
}

func (m *powerdnsDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	rrsets := []map[string]any{
		{
			"name":       dnsmgr.ToFQDN(req.Name, req.Domain),
			"type":       req.Type,
			"changetype": "DELETE",
		},
	}
	return m.patchZone(ctx, req.ZoneId, req.Domain, rrsets)
}
