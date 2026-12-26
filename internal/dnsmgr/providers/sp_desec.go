package providers

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/nrdcg/desec"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeDeSEC,
		dnsmgr.ProviderCapabilities{
			CanListZones: true,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForDeSEC{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			opts := desec.NewDefaultClientOptions()
			opts.HTTPClient = dnsmgr.NewHTTPClient(false)
			return &desecDNSManager{client: desec.New(creds.Token, opts)}, nil
		},
	)
}

type desecDNSManager struct {
	client *desec.Client
}

func (m *desecDNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	domains, err := m.client.Domains.GetAll(ctx)
	if err != nil {
		return nil, err
	}
	zones := make([]dnsmgr.DNSZone, 0, len(domains))
	for _, d := range domains {
		zones = append(zones, dnsmgr.DNSZone{Id: d.Name, Name: d.Name})
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *desecDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	rrsets, err := m.client.Records.GetAll(ctx, req.Domain, nil)
	if err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0, len(rrsets))
	for _, rs := range rrsets {
		sub := rs.SubName
		if sub == "" {
			sub = "@"
		}
		records = append(records, dnsmgr.DNSRecord{
			Id:       dnsmgr.MakeSyntheticRecordID(sub, rs.Type, ""),
			Domain:   req.Domain,
			Name:     sub,
			FullName: dnsmgr.ToFullName(sub, req.Domain),
			Type:     rs.Type,
			Value:    strings.Join(rs.Records, "\n"),
			TTL:      rs.TTL,
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func splitDeSECValues(recType, value string) []string {
	lines := strings.Split(value, "\n")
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
		return []string{value}
	}
	return out
}

func (m *desecDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	sub := req.Name
	if sub == "@" {
		sub = ""
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 3600)
	vals := splitDeSECValues(req.Type, req.Value)
	if _, err := m.client.Records.Create(ctx, desec.RRSet{
		Domain:  req.Domain,
		SubName: sub,
		Type:    req.Type,
		TTL:     ttl,
		Records: vals,
	}); err != nil {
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

func (m *desecDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	sub := req.Name
	if sub == "@" {
		sub = ""
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 3600)
	vals := splitDeSECValues(req.Type, req.Value)
	if _, err := m.client.Records.Update(ctx, req.Domain, sub, req.Type, desec.RRSet{
		TTL:     ttl,
		Records: vals,
	}); err != nil {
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

func (m *desecDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	sub := req.Name
	if sub == "@" {
		sub = ""
	}
	err := m.client.Records.Delete(ctx, req.Domain, sub, req.Type)
	if err != nil && !strings.Contains(err.Error(), fmt.Sprintf("%d", http.StatusNotFound)) {
		return err
	}
	return nil
}
