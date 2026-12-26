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
		domain.AccessProviderTypeConoHaVPS,
		dnsmgr.ProviderCapabilities{
			CanListZones: true,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForConoHaVPS{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &conohaDNSManager{
				creds:  creds,
				client: dnsmgr.NewHTTPClient(false),
			}, nil
		},
	)
}

type conohaDNSManager struct {
	creds  domain.AccessConfigForConoHaVPS
	client *http.Client
}

func (m *conohaDNSManager) isV3() bool {
	v := strings.ToLower(strings.TrimSpace(m.creds.ApiVersion))
	return v == "3" || v == "3.0" || v == "v3" || v == "v3.0"
}

func (m *conohaDNSManager) getTokenAndBase(ctx context.Context) (token, dnsBase string, err error) {
	if m.isV3() {
		authBody := map[string]any{
			"auth": map[string]any{
				"identity": map[string]any{
					"methods": []string{"password"},
					"password": map[string]any{
						"user": map[string]any{
							"id":       m.creds.ApiUserId,
							"name":     m.creds.ApiUserName,
							"password": m.creds.ApiPassword,
						},
					},
				},
				"scope": map[string]any{
					"project": map[string]any{
						"id":   m.creds.TenantId,
						"name": m.creds.TenantName,
					},
				},
			},
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://identity.c3j1.conoha.io/v3/auth/tokens", jsonReader(authBody))
		if err != nil {
			return "", "", err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := m.client.Do(req)
		if err != nil {
			return "", "", err
		}
		defer resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return "", "", fmt.Errorf("conoha v3 auth failed: HTTP %d", resp.StatusCode)
		}
		tok := resp.Header.Get("X-Subject-Token")
		return tok, "https://dns-service.c3j1.conoha.io", nil
	}

	authBody := map[string]any{
		"auth": map[string]any{
			"passwordCredentials": map[string]any{
				"username": m.creds.ApiUserName,
				"password": m.creds.ApiPassword,
			},
			"tenantId": m.creds.TenantId,
		},
	}
	var out struct {
		Access struct {
			Token struct {
				ID string `json:"id"`
			} `json:"token"`
		} `json:"access"`
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPost, "https://identity.tyo2.conoha.io/v2.0/tokens", nil, authBody, &out); err != nil {
		return "", "", err
	}
	return out.Access.Token.ID, "https://dns-service.tyo2.conoha.io", nil
}

func jsonReader(v any) *strings.Reader {
	s, _ := marshalJSONString(v)
	return strings.NewReader(s)
}

func (m *conohaDNSManager) resolveDomainID(ctx context.Context, token, base, zoneId, domainName string) (string, error) {
	if zoneId != "" {
		return zoneId, nil
	}
	var resp struct {
		Domains []struct {
			ID   string `json:"uuid"`
			Name string `json:"name"`
		} `json:"domains"`
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, base+"/v1/domains", map[string]string{"X-Auth-Token": token}, nil, &resp); err != nil {
		return "", err
	}
	target := dnsmgr.NormalizeDomain(domainName)
	for _, d := range resp.Domains {
		if dnsmgr.NormalizeDomain(d.Name) == target {
			return d.ID, nil
		}
	}
	return "", fmt.Errorf("domain '%s' not found in conoha", domainName)
}

func (m *conohaDNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	tok, base, err := m.getTokenAndBase(ctx)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Domains []struct {
			ID   string `json:"uuid"`
			Name string `json:"name"`
		} `json:"domains"`
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, base+"/v1/domains", map[string]string{"X-Auth-Token": tok}, nil, &resp); err != nil {
		return nil, err
	}
	zones := make([]dnsmgr.DNSZone, 0, len(resp.Domains))
	for _, d := range resp.Domains {
		zones = append(zones, dnsmgr.DNSZone{Id: d.ID, Name: dnsmgr.NormalizeDomain(d.Name)})
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *conohaDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	tok, base, err := m.getTokenAndBase(ctx)
	if err != nil {
		return nil, err
	}
	domainID, err := m.resolveDomainID(ctx, tok, base, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Records []struct {
			ID       string `json:"uuid"`
			Name     string `json:"name"`
			Type     string `json:"type"`
			Data     string `json:"data"`
			TTL      int    `json:"ttl"`
			Priority int    `json:"priority"`
		} `json:"records"`
	}
	u := fmt.Sprintf("%s/v1/domains/%s/records", base, domainID)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, u, map[string]string{"X-Auth-Token": tok}, nil, &resp); err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0, len(resp.Records))
	for _, r := range resp.Records {
		fullName := dnsmgr.NormalizeDomain(r.Name)
		records = append(records, dnsmgr.DNSRecord{
			Id:       r.ID,
			ZoneId:   domainID,
			Domain:   req.Domain,
			Name:     dnsmgr.ToRelativeName(fullName, req.Domain),
			FullName: fullName,
			Type:     r.Type,
			Value:    r.Data,
			TTL:      r.TTL,
			Priority: r.Priority,
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *conohaDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	tok, base, err := m.getTokenAndBase(ctx)
	if err != nil {
		return nil, err
	}
	domainID, err := m.resolveDomainID(ctx, tok, base, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 3600)
	fqdn := dnsmgr.ToFQDN(req.Name, req.Domain)
	body := map[string]any{
		"name": fqdn,
		"type": req.Type,
		"data": req.Value,
		"ttl":  ttl,
	}
	if req.Priority > 0 {
		body["priority"] = req.Priority
	}
	var out struct {
		ID string `json:"uuid"`
	}
	u := fmt.Sprintf("%s/v1/domains/%s/records", base, domainID)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPost, u, map[string]string{"X-Auth-Token": tok}, body, &out); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       out.ID,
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

func (m *conohaDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	tok, base, err := m.getTokenAndBase(ctx)
	if err != nil {
		return nil, err
	}
	domainID, err := m.resolveDomainID(ctx, tok, base, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 3600)
	fqdn := dnsmgr.ToFQDN(req.Name, req.Domain)
	body := map[string]any{
		"name": fqdn,
		"type": req.Type,
		"data": req.Value,
		"ttl":  ttl,
	}
	if req.Priority > 0 {
		body["priority"] = req.Priority
	}
	u := fmt.Sprintf("%s/v1/domains/%s/records/%s", base, domainID, req.RecordId)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPut, u, map[string]string{"X-Auth-Token": tok}, body, nil); err != nil {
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

func (m *conohaDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	tok, base, err := m.getTokenAndBase(ctx)
	if err != nil {
		return err
	}
	domainID, err := m.resolveDomainID(ctx, tok, base, req.ZoneId, req.Domain)
	if err != nil {
		return err
	}
	u := fmt.Sprintf("%s/v1/domains/%s/records/%s", base, domainID, req.RecordId)
	return dnsmgr.DoJSONRequest(ctx, m.client, http.MethodDelete, u, map[string]string{"X-Auth-Token": tok}, nil, nil)
}
