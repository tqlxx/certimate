package providers

import (
	"context"
	"fmt"
	"strings"

	"gopkg.in/ns1/ns1-go.v2/rest"
	"gopkg.in/ns1/ns1-go.v2/rest/model/dns"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeNS1,
		dnsmgr.ProviderCapabilities{
			CanListZones: true,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForNS1{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			client := rest.NewClient(dnsmgr.NewHTTPClient(false), rest.SetAPIKey(creds.ApiKey))
			return &ns1DNSManager{client: client}, nil
		},
	)
}

type ns1DNSManager struct {
	client *rest.Client
}

func (m *ns1DNSManager) ListZones(_ context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	zonesRaw, _, err := m.client.Zones.List()
	if err != nil {
		return nil, err
	}
	zones := make([]dnsmgr.DNSZone, 0, len(zonesRaw))
	for _, z := range zonesRaw {
		zones = append(zones, dnsmgr.DNSZone{Id: z.Zone, Name: z.Zone})
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *ns1DNSManager) ListRecords(_ context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	zone, _, err := m.client.Zones.Get(req.Domain, false)
	if err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0, len(zone.Records))
	for _, r := range zone.Records {
		fullName := dnsmgr.NormalizeDomain(r.Domain)
		records = append(records, dnsmgr.DNSRecord{
			Id:       r.ID,
			Domain:   req.Domain,
			Name:     dnsmgr.ToRelativeName(fullName, req.Domain),
			FullName: fullName,
			Type:     r.Type,
			Value:    strings.Join(r.ShortAns, "\n"),
			TTL:      r.TTL,
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func buildNS1Answers(value string) []*dns.Answer {
	lines := strings.Split(value, "\n")
	out := make([]*dns.Answer, 0, len(lines))
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		out = append(out, &dns.Answer{Rdata: []string{l}})
	}
	if len(out) == 0 {
		out = append(out, &dns.Answer{Rdata: []string{value}})
	}
	return out
}

func (m *ns1DNSManager) CreateRecord(_ context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 300)
	fullName := dnsmgr.ToFullName(req.Name, req.Domain)
	rec := dns.NewRecord(req.Domain, fullName, req.Type, nil, nil)
	rec.TTL = ttl
	rec.Answers = buildNS1Answers(req.Value)
	if _, err := m.client.Records.Create(rec); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       fmt.Sprintf("%s|%s", fullName, req.Type),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: fullName,
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
	}, nil
}

func (m *ns1DNSManager) UpdateRecord(_ context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 300)
	fullName := dnsmgr.ToFullName(req.Name, req.Domain)
	rec := dns.NewRecord(req.Domain, fullName, req.Type, nil, nil)
	rec.TTL = ttl
	rec.Answers = buildNS1Answers(req.Value)
	if _, err := m.client.Records.Update(rec); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       fmt.Sprintf("%s|%s", fullName, req.Type),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: fullName,
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
	}, nil
}

func (m *ns1DNSManager) DeleteRecord(_ context.Context, req *dnsmgr.DeleteRecordRequest) error {
	fullName := dnsmgr.ToFullName(req.Name, req.Domain)
	_, err := m.client.Records.Delete(req.Domain, fullName, req.Type)
	return err
}
