package providers

import (
	"context"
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
		domain.AccessProviderTypeDuckDNS,
		dnsmgr.ProviderCapabilities{
			CanListZones: false,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForDuckDNS{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &duckdnsDNSManager{token: creds.Token, client: dnsmgr.NewHTTPClient(false)}, nil
		},
	)
}

type duckdnsDNSManager struct {
	token  string
	client *http.Client
}

func (m *duckdnsDNSManager) subdomain(domainName string) string {
	d := dnsmgr.NormalizeDomain(domainName)
	return strings.TrimSuffix(d, ".duckdns.org")
}

func (m *duckdnsDNSManager) ListZones(_ context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	return &dnsmgr.ListZonesResult{Zones: []dnsmgr.DNSZone{}}, nil
}

func (m *duckdnsDNSManager) ListRecords(_ context.Context, _ *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	// DuckDNS API does not provide a list/read endpoint for current records.
	return &dnsmgr.ListRecordsResult{Records: []dnsmgr.DNSRecord{}}, nil
}

func (m *duckdnsDNSManager) updateDuck(ctx context.Context, domainName, recType, value string, clear bool) error {
	q := url.Values{}
	q.Set("domains", m.subdomain(domainName))
	q.Set("token", m.token)
	switch strings.ToUpper(recType) {
	case "A":
		if clear {
			q.Set("clear", "true")
		} else {
			q.Set("ip", value)
		}
	case "AAAA":
		if clear {
			q.Set("clear", "true")
		} else {
			q.Set("ipv6", value)
		}
	case "TXT":
		if clear {
			q.Set("clear", "true")
		} else {
			q.Set("txt", value)
		}
	default:
		return fmt.Errorf("duckdns only supports A, AAAA, TXT records")
	}
	status, body, err := dnsmgr.DoHTTPRequest(ctx, m.client, http.MethodGet, "https://www.duckdns.org/update?"+q.Encode(), nil, nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK || strings.TrimSpace(string(body)) != "OK" {
		return fmt.Errorf("duckdns update failed (HTTP %d): %s", status, string(body))
	}
	return nil
}

func (m *duckdnsDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	if err := m.updateDuck(ctx, req.Domain, req.Type, req.Value, false); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       dnsmgr.MakeSyntheticRecordID("@", req.Type, req.Value),
		Domain:   req.Domain,
		Name:     "@",
		FullName: req.Domain,
		Type:     req.Type,
		Value:    req.Value,
		TTL:      60,
	}, nil
}

func (m *duckdnsDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	return m.CreateRecord(ctx, &dnsmgr.CreateRecordRequest{
		Domain: req.Domain,
		Name:   "@",
		Type:   req.Type,
		Value:  req.Value,
	})
}

func (m *duckdnsDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	return m.updateDuck(ctx, req.Domain, req.Type, "", true)
}
