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
		domain.AccessProviderTypeDynu,
		dnsmgr.ProviderCapabilities{
			CanListZones:   true,
			SupportsStatus: true,
			Supported:      true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForDynu{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &dynuDNSManager{apiKey: creds.ApiKey, client: dnsmgr.NewHTTPClient(false)}, nil
		},
	)
}

type dynuDNSManager struct {
	apiKey string
	client *http.Client
}

const dynuBaseURL = "https://api.dynu.com/v2"

func (m *dynuDNSManager) headers() map[string]string {
	return map[string]string{"Api-Key": m.apiKey}
}

func (m *dynuDNSManager) resolveDomainID(ctx context.Context, zoneId, domainName string) (string, error) {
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
	return "", fmt.Errorf("domain '%s' not found in dynu", domainName)
}

func (m *dynuDNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	var resp struct {
		Domains []struct {
			ID   int    `json:"id"`
			Name string `json:"name"`
		} `json:"domains"`
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, dynuBaseURL+"/dns", m.headers(), nil, &resp); err != nil {
		return nil, err
	}
	zones := make([]dnsmgr.DNSZone, 0, len(resp.Domains))
	for _, d := range resp.Domains {
		zones = append(zones, dnsmgr.DNSZone{Id: strconv.Itoa(d.ID), Name: d.Name})
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *dynuDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	domainID, err := m.resolveDomainID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Records []struct {
			ID         int    `json:"id"`
			NodeName   string `json:"nodeName"`
			RecordType string `json:"recordType"`
			TextData   string `json:"textData"`
			IPv4       string `json:"ipv4Address"`
			IPv6       string `json:"ipv6Address"`
			Host       string `json:"host"`
			TTL        int    `json:"ttl"`
			State      bool   `json:"state"`
		} `json:"dnsRecords"`
	}
	u := fmt.Sprintf("%s/dns/%s/record", dynuBaseURL, domainID)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodGet, u, m.headers(), nil, &resp); err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0, len(resp.Records))
	for _, r := range resp.Records {
		val := r.TextData
		if val == "" {
			val = r.IPv4
		}
		if val == "" {
			val = r.IPv6
		}
		if val == "" {
			val = r.Host
		}
		name := r.NodeName
		if name == "" {
			name = "@"
		}
		records = append(records, dnsmgr.DNSRecord{
			Id:       strconv.Itoa(r.ID),
			ZoneId:   domainID,
			Domain:   req.Domain,
			Name:     name,
			FullName: dnsmgr.ToFullName(name, req.Domain),
			Type:     r.RecordType,
			Value:    val,
			TTL:      r.TTL,
			Enabled:  dnsmgr.BoolPtr(r.State),
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func dynuRecordBody(name, recType, value string, ttl int, state bool) map[string]any {
	node := name
	if node == "@" {
		node = ""
	}
	body := map[string]any{
		"nodeName":   node,
		"recordType": recType,
		"ttl":        ttl,
		"state":      state,
	}
	switch recType {
	case "A":
		body["ipv4Address"] = value
	case "AAAA":
		body["ipv6Address"] = value
	case "TXT":
		body["textData"] = value
	default:
		body["host"] = value
	}
	return body
}

func (m *dynuDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	domainID, err := m.resolveDomainID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 120)
	var resp struct {
		ID int `json:"id"`
	}
	u := fmt.Sprintf("%s/dns/%s/record", dynuBaseURL, domainID)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPost, u, m.headers(), dynuRecordBody(req.Name, req.Type, req.Value, ttl, true), &resp); err != nil {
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
		Enabled:  dnsmgr.BoolPtr(true),
	}, nil
}

func (m *dynuDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	domainID, err := m.resolveDomainID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 120)
	state := true
	if req.Enabled != nil {
		state = *req.Enabled
	}
	u := fmt.Sprintf("%s/dns/%s/record/%s", dynuBaseURL, domainID, req.RecordId)
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPost, u, m.headers(), dynuRecordBody(req.Name, req.Type, req.Value, ttl, state), nil); err != nil {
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
		Enabled:  dnsmgr.BoolPtr(state),
	}, nil
}

func (m *dynuDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	domainID, err := m.resolveDomainID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return err
	}
	u := fmt.Sprintf("%s/dns/%s/record/%s", dynuBaseURL, domainID, req.RecordId)
	return dnsmgr.DoJSONRequest(ctx, m.client, http.MethodDelete, u, m.headers(), nil, nil)
}
