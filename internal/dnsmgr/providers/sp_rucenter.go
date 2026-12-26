package providers

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeRuCenter,
		dnsmgr.ProviderCapabilities{
			CanListZones: true,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForRuCenter{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &rucenterDNSManager{
				creds:  creds,
				client: dnsmgr.NewHTTPClient(false),
			}, nil
		},
	)
}

type rucenterDNSManager struct {
	creds  domain.AccessConfigForRuCenter
	client *http.Client
}

func (m *rucenterDNSManager) getToken(ctx context.Context) (string, error) {
	form := url.Values{}
	form.Set("grant_type", "password")
	form.Set("username", m.creds.Username)
	form.Set("password", m.creds.Password)
	form.Set("client_id", m.creds.ApplicationId)
	form.Set("client_secret", m.creds.ApplicationToken)
	form.Set("scope", "(GET|PUT|POST|DELETE):/dns-master/.+")

	var resp struct {
		AccessToken string `json:"access_token"`
	}
	status, raw, err := dnsmgr.DoHTTPRequest(ctx, m.client, http.MethodPost, "https://api.nic.ru/oauth/token", map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
		"Accept":       "application/json",
	}, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	if status < 200 || status >= 300 {
		return "", fmt.Errorf("rucenter oauth HTTP %d: %s", status, string(raw))
	}
	if err := jsonUnmarshal(raw, &resp); err != nil {
		return "", err
	}
	if resp.AccessToken == "" {
		return "", fmt.Errorf("rucenter oauth did not return access_token")
	}
	return resp.AccessToken, nil
}

func jsonUnmarshal(raw []byte, out any) error {
	return decodeBytesJSON(raw, out)
}

func decodeBytesJSON(raw []byte, out any) error {
	r := &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(raw))}
	return decodeJSONResponse(r, out)
}

func (m *rucenterDNSManager) doXML(ctx context.Context, tok, method, path string, body []byte, out any) error {
	var reader io.Reader
	if len(body) > 0 {
		reader = bytes.NewReader(body)
	}
	hdrs := map[string]string{
		"Authorization": "Bearer " + tok,
		"Accept":        "text/xml",
	}
	if len(body) > 0 {
		hdrs["Content-Type"] = "text/xml"
	}
	status, raw, err := dnsmgr.DoHTTPRequest(ctx, m.client, method, "https://api.nic.ru/dns-master"+path, hdrs, reader)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("rucenter HTTP %d: %s", status, string(raw))
	}
	if out != nil && len(raw) > 0 {
		return xml.Unmarshal(raw, out)
	}
	return nil
}

func (m *rucenterDNSManager) resolveService(ctx context.Context, tok, domainName string) (string, error) {
	var resp struct {
		Zones []struct {
			Name    string `xml:"name,attr"`
			Service string `xml:"service,attr"`
		} `xml:"data>zone"`
	}
	if err := m.doXML(ctx, tok, http.MethodGet, "/zones", nil, &resp); err != nil {
		return "", err
	}
	target := dnsmgr.NormalizeDomain(domainName)
	for _, z := range resp.Zones {
		if dnsmgr.NormalizeDomain(z.Name) == target {
			return z.Service, nil
		}
	}
	return "", fmt.Errorf("zone '%s' not found in ru-center", domainName)
}

func (m *rucenterDNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	tok, err := m.getToken(ctx)
	if err != nil {
		return nil, err
	}
	var resp struct {
		Zones []struct {
			Name    string `xml:"name,attr"`
			Service string `xml:"service,attr"`
		} `xml:"data>zone"`
	}
	if err := m.doXML(ctx, tok, http.MethodGet, "/zones", nil, &resp); err != nil {
		return nil, err
	}
	zones := make([]dnsmgr.DNSZone, 0, len(resp.Zones))
	for _, z := range resp.Zones {
		zones = append(zones, dnsmgr.DNSZone{Id: z.Service, Name: z.Name})
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *rucenterDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	tok, err := m.getToken(ctx)
	if err != nil {
		return nil, err
	}
	svc := req.ZoneId
	if svc == "" {
		svc, err = m.resolveService(ctx, tok, req.Domain)
		if err != nil {
			return nil, err
		}
	}
	var resp struct {
		Zones []struct {
			RRs []struct {
				ID    string `xml:"id,attr"`
				Name  string `xml:"name"`
				Type  string `xml:"type"`
				TTL   int    `xml:"ttl"`
				A     string `xml:"a"`
				AAAA  string `xml:"aaaa"`
				CName struct {
					Name string `xml:"name"`
				} `xml:"cname"`
				Txt struct {
					String string `xml:"string"`
				} `xml:"txt"`
			} `xml:"rr"`
		} `xml:"data>zone"`
	}
	path := fmt.Sprintf("/services/%s/zones/%s/records", svc, req.Domain)
	if err := m.doXML(ctx, tok, http.MethodGet, path, nil, &resp); err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0)
	for _, z := range resp.Zones {
		for _, r := range z.RRs {
			val := r.A
			if val == "" {
				val = r.AAAA
			}
			if val == "" {
				val = r.CName.Name
			}
			if val == "" {
				val = r.Txt.String
			}
			name := r.Name
			if name == "" {
				name = "@"
			}
			records = append(records, dnsmgr.DNSRecord{
				Id:       r.ID,
				ZoneId:   svc,
				Domain:   req.Domain,
				Name:     name,
				FullName: dnsmgr.ToFullName(name, req.Domain),
				Type:     r.Type,
				Value:    val,
				TTL:      r.TTL,
			})
		}
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func buildRuCenterXML(name, recType, value string, ttl int) string {
	var inner string
	switch strings.ToUpper(recType) {
	case "A":
		inner = fmt.Sprintf("<a>%s</a>", value)
	case "AAAA":
		inner = fmt.Sprintf("<aaaa>%s</aaaa>", value)
	case "CNAME":
		inner = fmt.Sprintf("<cname><name>%s</name></cname>", value)
	case "TXT":
		inner = fmt.Sprintf("<txt><string>%s</string></txt>", value)
	default:
		inner = fmt.Sprintf("<%s>%s</%s>", strings.ToLower(recType), value, strings.ToLower(recType))
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?><request><rr-list><rr><name>%s</name><ttl>%d</ttl><type>%s</type>%s</rr></rr-list></request>`,
		name, ttl, strings.ToUpper(recType), inner)
}

func (m *rucenterDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	tok, err := m.getToken(ctx)
	if err != nil {
		return nil, err
	}
	svc := req.ZoneId
	if svc == "" {
		svc, err = m.resolveService(ctx, tok, req.Domain)
		if err != nil {
			return nil, err
		}
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 600)
	xmlBody := buildRuCenterXML(req.Name, req.Type, req.Value, ttl)
	path := fmt.Sprintf("/services/%s/zones/%s/records", svc, req.Domain)
	if err := m.doXML(ctx, tok, http.MethodPut, path, []byte(xmlBody), nil); err != nil {
		return nil, err
	}
	_ = m.doXML(ctx, tok, http.MethodPost, fmt.Sprintf("/services/%s/zones/%s/commit", svc, req.Domain), nil, nil)
	return &dnsmgr.DNSRecord{
		Id:       dnsmgr.MakeSyntheticRecordID(req.Name, req.Type, req.Value),
		ZoneId:   svc,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
	}, nil
}

func (m *rucenterDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	if err := m.DeleteRecord(ctx, &dnsmgr.DeleteRecordRequest{
		ZoneId:   req.ZoneId,
		Domain:   req.Domain,
		RecordId: req.RecordId,
	}); err != nil {
		return nil, err
	}
	return m.CreateRecord(ctx, &dnsmgr.CreateRecordRequest{
		ZoneId: req.ZoneId,
		Domain: req.Domain,
		Name:   req.Name,
		Type:   req.Type,
		Value:  req.Value,
		TTL:    req.TTL,
	})
}

func (m *rucenterDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	tok, err := m.getToken(ctx)
	if err != nil {
		return err
	}
	svc := req.ZoneId
	if svc == "" {
		svc, err = m.resolveService(ctx, tok, req.Domain)
		if err != nil {
			return err
		}
	}
	path := fmt.Sprintf("/services/%s/zones/%s/records/%s", svc, req.Domain, req.RecordId)
	if err := m.doXML(ctx, tok, http.MethodDelete, path, nil, nil); err != nil {
		return err
	}
	_ = m.doXML(ctx, tok, http.MethodPost, fmt.Sprintf("/services/%s/zones/%s/commit", svc, req.Domain), nil, nil)
	return nil
}
