package providers

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeRFC2136,
		dnsmgr.ProviderCapabilities{
			CanListZones: false,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForRFC2136{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			port := creds.Port
			if port == 0 {
				port = 53
			}
			alg := creds.TsigAlgorithm
			if alg != "" && !strings.HasSuffix(alg, ".") {
				alg += "."
			}
			return &rfc2136DNSManager{
				addr:          net.JoinHostPort(creds.Host, strconv.Itoa(int(port))),
				tsigAlgorithm: alg,
				tsigKey:       creds.TsigKey,
				tsigSecret:    creds.TsigSecret,
			}, nil
		},
	)
}

type rfc2136DNSManager struct {
	addr          string
	tsigAlgorithm string
	tsigKey       string
	tsigSecret    string
}

func (m *rfc2136DNSManager) tsigFQDN() string {
	if m.tsigKey == "" {
		return ""
	}
	return dns.Fqdn(m.tsigKey)
}

func (m *rfc2136DNSManager) ListZones(_ context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	return &dnsmgr.ListZonesResult{Zones: []dnsmgr.DNSZone{}}, nil
}

func (m *rfc2136DNSManager) ListRecords(_ context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	tr := new(dns.Transfer)
	if m.tsigKey != "" && m.tsigSecret != "" {
		tr.TsigSecret = map[string]string{m.tsigFQDN(): m.tsigSecret}
	}
	msg := new(dns.Msg)
	msg.SetAxfr(dns.Fqdn(req.Domain))
	if m.tsigKey != "" && m.tsigSecret != "" {
		msg.SetTsig(m.tsigFQDN(), m.tsigAlgorithm, 300, time.Now().Unix())
	}
	ch, err := tr.In(msg, m.addr)
	if err != nil {
		return nil, fmt.Errorf("rfc2136 AXFR failed (ensure AXFR is allowed on server): %w", err)
	}
	records := make([]dnsmgr.DNSRecord, 0)
	for env := range ch {
		if env.Error != nil {
			return nil, fmt.Errorf("rfc2136 AXFR error: %w", env.Error)
		}
		for _, rr := range env.RR {
			hdr := rr.Header()
			rt := dns.TypeToString[hdr.Rrtype]
			fullName := dnsmgr.NormalizeDomain(hdr.Name)
			val := strings.TrimSpace(strings.TrimPrefix(rr.String(), hdr.String()))
			records = append(records, dnsmgr.DNSRecord{
				Id:       dnsmgr.MakeSyntheticRecordID(fullName, rt, val),
				Domain:   req.Domain,
				Name:     dnsmgr.ToRelativeName(fullName, req.Domain),
				FullName: fullName,
				Type:     rt,
				Value:    val,
				TTL:      int(hdr.Ttl),
			})
		}
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *rfc2136DNSManager) buildRR(name, zone, recType, value string, ttl int) (dns.RR, error) {
	fqdn := dnsmgr.ToFQDN(name, zone)
	if strings.EqualFold(recType, "TXT") && !strings.HasPrefix(value, "\"") {
		value = `"` + value + `"`
	}
	line := fmt.Sprintf("%s %d IN %s %s", fqdn, ttl, strings.ToUpper(recType), value)
	return dns.NewRR(line)
}

func (m *rfc2136DNSManager) sendUpdate(zone string, insert, remove []dns.RR) error {
	msg := new(dns.Msg)
	msg.SetUpdate(dns.Fqdn(zone))
	if len(remove) > 0 {
		msg.Remove(remove)
	}
	if len(insert) > 0 {
		msg.Insert(insert)
	}
	client := &dns.Client{Timeout: 15 * time.Second}
	if m.tsigKey != "" && m.tsigSecret != "" {
		alg := m.tsigAlgorithm
		if alg == "" {
			alg = dns.HmacSHA256
		}
		msg.SetTsig(m.tsigFQDN(), alg, 300, time.Now().Unix())
		client.TsigSecret = map[string]string{m.tsigFQDN(): m.tsigSecret}
	}
	reply, _, err := client.Exchange(msg, m.addr)
	if err != nil {
		return err
	}
	if reply.Rcode != dns.RcodeSuccess {
		return fmt.Errorf("rfc2136 update rejected: %s", dns.RcodeToString[reply.Rcode])
	}
	return nil
}

func (m *rfc2136DNSManager) CreateRecord(_ context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 300)
	rr, err := m.buildRR(req.Name, req.Domain, req.Type, req.Value, ttl)
	if err != nil {
		return nil, err
	}
	if err := m.sendUpdate(req.Domain, []dns.RR{rr}, nil); err != nil {
		return nil, err
	}
	fullName := dnsmgr.ToFullName(req.Name, req.Domain)
	return &dnsmgr.DNSRecord{
		Id:       dnsmgr.MakeSyntheticRecordID(fullName, req.Type, req.Value),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: fullName,
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
	}, nil
}

func (m *rfc2136DNSManager) UpdateRecord(_ context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 300)
	var removes []dns.RR
	if req.OldValue != "" {
		if oldRR, err := m.buildRR(req.OldName, req.Domain, req.OldType, req.OldValue, dnsmgr.DefaultTTL(req.OldTTL, 300)); err == nil {
			removes = append(removes, oldRR)
		}
	}
	newRR, err := m.buildRR(req.Name, req.Domain, req.Type, req.Value, ttl)
	if err != nil {
		return nil, err
	}
	if err := m.sendUpdate(req.Domain, []dns.RR{newRR}, removes); err != nil {
		return nil, err
	}
	fullName := dnsmgr.ToFullName(req.Name, req.Domain)
	return &dnsmgr.DNSRecord{
		Id:       dnsmgr.MakeSyntheticRecordID(fullName, req.Type, req.Value),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: fullName,
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
	}, nil
}

func (m *rfc2136DNSManager) DeleteRecord(_ context.Context, req *dnsmgr.DeleteRecordRequest) error {
	rr, err := m.buildRR(req.Name, req.Domain, req.Type, req.Value, dnsmgr.DefaultTTL(req.TTL, 300))
	if err != nil {
		return err
	}
	return m.sendUpdate(req.Domain, nil, []dns.RR{rr})
}
