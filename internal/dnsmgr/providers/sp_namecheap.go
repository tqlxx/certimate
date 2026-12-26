package providers

import (
	"context"
	"encoding/xml"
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
		domain.AccessProviderTypeNamecheap,
		dnsmgr.ProviderCapabilities{
			CanListZones: true,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForNamecheap{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &namecheapDNSManager{
				username: creds.Username,
				apiKey:   creds.ApiKey,
				client:   dnsmgr.NewHTTPClient(false),
			}, nil
		},
	)
}

type namecheapDNSManager struct {
	username string
	apiKey   string
	client   *http.Client
}

const namecheapBaseURL = "https://api.namecheap.com/xml.response"

func (m *namecheapDNSManager) splitDomain(domainName string) (sld, tld string, err error) {
	parts := strings.Split(dnsmgr.NormalizeDomain(domainName), ".")
	if len(parts) < 2 {
		return "", "", fmt.Errorf("invalid domain for namecheap: %s", domainName)
	}
	return strings.Join(parts[:len(parts)-1], "."), parts[len(parts)-1], nil
}

func (m *namecheapDNSManager) getClientIP(ctx context.Context) string {
	_, body, err := dnsmgr.DoHTTPRequest(ctx, m.client, http.MethodGet, "https://dynamicdns.park-your-domain.com/getip", nil, nil)
	if err == nil {
		ip := strings.TrimSpace(string(body))
		if ip != "" {
			return ip
		}
	}
	return "127.0.0.1"
}

func (m *namecheapDNSManager) baseParams(ctx context.Context, cmd string) url.Values {
	q := url.Values{}
	q.Set("ApiUser", m.username)
	q.Set("ApiKey", m.apiKey)
	q.Set("UserName", m.username)
	q.Set("Command", cmd)
	q.Set("ClientIp", m.getClientIP(ctx))
	return q
}

func (m *namecheapDNSManager) doXML(ctx context.Context, q url.Values, out any) error {
	status, raw, err := dnsmgr.DoHTTPRequest(ctx, m.client, http.MethodGet, namecheapBaseURL+"?"+q.Encode(), nil, nil)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("namecheap HTTP %d: %s", status, string(raw))
	}
	var errWrap struct {
		Status string `xml:"Status,attr"`
		Errors []struct {
			Message string `xml:",chardata"`
		} `xml:"Errors>Error"`
	}
	_ = xml.Unmarshal(raw, &errWrap)
	if strings.EqualFold(errWrap.Status, "ERROR") && len(errWrap.Errors) > 0 {
		return fmt.Errorf("namecheap api error: %s", errWrap.Errors[0].Message)
	}
	if out != nil {
		return xml.Unmarshal(raw, out)
	}
	return nil
}

func (m *namecheapDNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	q := m.baseParams(ctx, "namecheap.domains.getList")
	q.Set("PageSize", "100")
	var resp struct {
		Domains []struct {
			ID   string `xml:"ID,attr"`
			Name string `xml:"Name,attr"`
		} `xml:"CommandResponse>DomainGetListResult>Domain"`
	}
	if err := m.doXML(ctx, q, &resp); err != nil {
		return nil, err
	}
	zones := make([]dnsmgr.DNSZone, 0, len(resp.Domains))
	for _, d := range resp.Domains {
		zones = append(zones, dnsmgr.DNSZone{Id: d.ID, Name: d.Name})
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

type ncHost struct {
	HostId  string `xml:"HostId,attr"`
	Name    string `xml:"Name,attr"`
	Type    string `xml:"Type,attr"`
	Address string `xml:"Address,attr"`
	MXPref  int    `xml:"MXPref,attr"`
	TTL     int    `xml:"TTL,attr"`
}

func (m *namecheapDNSManager) getHosts(ctx context.Context, domainName string) ([]ncHost, error) {
	sld, tld, err := m.splitDomain(domainName)
	if err != nil {
		return nil, err
	}
	q := m.baseParams(ctx, "namecheap.domains.dns.getHosts")
	q.Set("SLD", sld)
	q.Set("TLD", tld)
	var resp struct {
		Hosts []ncHost `xml:"CommandResponse>DomainDNSGetHostsResult>host"`
	}
	if err := m.doXML(ctx, q, &resp); err != nil {
		return nil, err
	}
	return resp.Hosts, nil
}

func (m *namecheapDNSManager) setHosts(ctx context.Context, domainName string, hosts []ncHost) error {
	sld, tld, err := m.splitDomain(domainName)
	if err != nil {
		return err
	}
	q := m.baseParams(ctx, "namecheap.domains.dns.setHosts")
	q.Set("SLD", sld)
	q.Set("TLD", tld)
	for i, h := range hosts {
		idx := strconv.Itoa(i + 1)
		q.Set("HostName"+idx, h.Name)
		q.Set("RecordType"+idx, h.Type)
		q.Set("Address"+idx, h.Address)
		if h.TTL > 0 {
			q.Set("TTL"+idx, strconv.Itoa(h.TTL))
		}
		if strings.EqualFold(h.Type, "MX") {
			pref := h.MXPref
			if pref <= 0 {
				pref = 10
			}
			q.Set("MXPref"+idx, strconv.Itoa(pref))
		}
	}
	return m.doXML(ctx, q, nil)
}

func (m *namecheapDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	hosts, err := m.getHosts(ctx, req.Domain)
	if err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0, len(hosts))
	for _, h := range hosts {
		records = append(records, dnsmgr.DNSRecord{
			Id:       h.HostId,
			Domain:   req.Domain,
			Name:     h.Name,
			FullName: dnsmgr.ToFullName(h.Name, req.Domain),
			Type:     h.Type,
			Value:    h.Address,
			TTL:      h.TTL,
			Priority: h.MXPref,
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *namecheapDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	hosts, err := m.getHosts(ctx, req.Domain)
	if err != nil {
		return nil, err
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 1800)
	hosts = append(hosts, ncHost{
		Name:    req.Name,
		Type:    req.Type,
		Address: req.Value,
		MXPref:  req.Priority,
		TTL:     ttl,
	})
	if err := m.setHosts(ctx, req.Domain, hosts); err != nil {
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
		Priority: req.Priority,
	}, nil
}

func (m *namecheapDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	hosts, err := m.getHosts(ctx, req.Domain)
	if err != nil {
		return nil, err
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 1800)
	updated := false
	for i := range hosts {
		if hosts[i].HostId == req.RecordId || (hosts[i].Name == req.OldName && strings.EqualFold(hosts[i].Type, req.OldType) && hosts[i].Address == req.OldValue) {
			hosts[i].Name = req.Name
			hosts[i].Type = req.Type
			hosts[i].Address = req.Value
			hosts[i].MXPref = req.Priority
			hosts[i].TTL = ttl
			updated = true
			break
		}
	}
	if !updated {
		return nil, fmt.Errorf("record '%s' not found in namecheap", req.RecordId)
	}
	if err := m.setHosts(ctx, req.Domain, hosts); err != nil {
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
		Priority: req.Priority,
	}, nil
}

func (m *namecheapDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	hosts, err := m.getHosts(ctx, req.Domain)
	if err != nil {
		return err
	}
	filtered := make([]ncHost, 0, len(hosts))
	for _, h := range hosts {
		if h.HostId == req.RecordId || (req.Name != "" && h.Name == req.Name && strings.EqualFold(h.Type, req.Type) && h.Address == req.Value) {
			continue
		}
		filtered = append(filtered, h)
	}
	return m.setHosts(ctx, req.Domain, filtered)
}
