package providers

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/akamai/AkamaiOPEN-edgegrid-golang/v13/pkg/edgegrid"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeAkamai,
		dnsmgr.ProviderCapabilities{
			CanListZones: true,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForAkamai{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			host := strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(creds.Host), "https://"), "http://")
			host = strings.TrimRight(host, "/")
			egCfg := &edgegrid.Config{
				Host:         host,
				ClientToken:  creds.ClientToken,
				ClientSecret: creds.ClientSecret,
				AccessToken:  creds.AccessToken,
				MaxBody:      131072,
			}
			return &akamaiDNSManager{
				cfg:    egCfg,
				host:   "https://" + host,
				client: dnsmgr.NewHTTPClient(false),
			}, nil
		},
	)
}

type akamaiDNSManager struct {
	cfg    *edgegrid.Config
	host   string
	client *http.Client
}

func (m *akamaiDNSManager) doSigned(ctx context.Context, method, path string, payload any, out any) error {
	var bodyReader *strings.Reader
	if payload != nil {
		b, err := marshalJSONString(payload)
		if err != nil {
			return err
		}
		bodyReader = strings.NewReader(b)
	} else {
		bodyReader = strings.NewReader("")
	}
	req, err := http.NewRequestWithContext(ctx, method, m.host+path, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	m.cfg.SignRequest(req)
	resp, err := m.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return decodeJSONResponse(resp, out)
}

func (m *akamaiDNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	var resp struct {
		Zones []struct {
			Zone string `json:"zone"`
			Type string `json:"type"`
		} `json:"zones"`
	}
	if err := m.doSigned(ctx, http.MethodGet, "/config-dns/v2/zones?showAll=true", nil, &resp); err != nil {
		return nil, err
	}
	zones := make([]dnsmgr.DNSZone, 0, len(resp.Zones))
	for _, z := range resp.Zones {
		zones = append(zones, dnsmgr.DNSZone{Id: z.Zone, Name: z.Zone, Status: z.Type})
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *akamaiDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	var resp struct {
		Recordsets []struct {
			Name  string   `json:"name"`
			Type  string   `json:"type"`
			TTL   int      `json:"ttl"`
			Rdata []string `json:"rdata"`
		} `json:"recordsets"`
	}
	if err := m.doSigned(ctx, http.MethodGet, fmt.Sprintf("/config-dns/v2/zones/%s/recordsets?showAll=true", req.Domain), nil, &resp); err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0, len(resp.Recordsets))
	for _, rs := range resp.Recordsets {
		fullName := dnsmgr.NormalizeDomain(rs.Name)
		records = append(records, dnsmgr.DNSRecord{
			Id:       dnsmgr.MakeSyntheticRecordID(fullName, rs.Type, ""),
			Domain:   req.Domain,
			Name:     dnsmgr.ToRelativeName(fullName, req.Domain),
			FullName: fullName,
			Type:     rs.Type,
			Value:    strings.Join(rs.Rdata, "\n"),
			TTL:      rs.TTL,
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *akamaiDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 300)
	fullName := dnsmgr.ToFullName(req.Name, req.Domain)
	vals := strings.Split(strings.TrimSpace(req.Value), "\n")
	payload := map[string]any{
		"name":  fullName,
		"type":  req.Type,
		"ttl":   ttl,
		"rdata": vals,
	}
	path := fmt.Sprintf("/config-dns/v2/zones/%s/names/%s/types/%s", req.Domain, fullName, req.Type)
	if err := m.doSigned(ctx, http.MethodPost, path, payload, nil); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       dnsmgr.MakeSyntheticRecordID(fullName, req.Type, ""),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: fullName,
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
	}, nil
}

func (m *akamaiDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 300)
	fullName := dnsmgr.ToFullName(req.Name, req.Domain)
	vals := strings.Split(strings.TrimSpace(req.Value), "\n")
	payload := map[string]any{
		"name":  fullName,
		"type":  req.Type,
		"ttl":   ttl,
		"rdata": vals,
	}
	path := fmt.Sprintf("/config-dns/v2/zones/%s/names/%s/types/%s", req.Domain, fullName, req.Type)
	if err := m.doSigned(ctx, http.MethodPut, path, payload, nil); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       dnsmgr.MakeSyntheticRecordID(fullName, req.Type, ""),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: fullName,
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
	}, nil
}

func (m *akamaiDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	fullName := dnsmgr.ToFullName(req.Name, req.Domain)
	path := fmt.Sprintf("/config-dns/v2/zones/%s/names/%s/types/%s", req.Domain, fullName, req.Type)
	return m.doSigned(ctx, http.MethodDelete, path, nil, nil)
}
