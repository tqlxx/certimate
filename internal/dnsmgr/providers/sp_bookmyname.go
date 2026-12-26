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
		domain.AccessProviderTypeBookMyName,
		dnsmgr.ProviderCapabilities{
			CanListZones: false,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForBookMyName{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &bookmynameDNSManager{
				username: creds.Username,
				password: creds.Password,
				client:   dnsmgr.NewHTTPClient(false),
			}, nil
		},
	)
}

type bookmynameDNSManager struct {
	username string
	password string
	client   *http.Client
}

func (m *bookmynameDNSManager) action(ctx context.Context, do, hostname, recType, value string, ttl int) error {
	u, _ := url.Parse("https://www.bookmyname.com/dyndns/")
	u.User = url.UserPassword(m.username, m.password)
	q := url.Values{}
	q.Set("do", do)
	q.Set("hostname", hostname)
	q.Set("type", recType)
	q.Set("value", value)
	if ttl > 0 {
		q.Set("ttl", fmt.Sprintf("%d", ttl))
	}
	u.RawQuery = q.Encode()
	status, raw, err := dnsmgr.DoHTTPRequest(ctx, m.client, http.MethodGet, u.String(), nil, nil)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("bookmyname HTTP %d: %s", status, string(raw))
	}
	body := strings.TrimSpace(string(raw))
	if !strings.HasPrefix(body, "good: update done") && !strings.HasPrefix(body, "good: remove done") {
		return fmt.Errorf("bookmyname unexpected response: %s", body)
	}
	return nil
}

func (m *bookmynameDNSManager) ListZones(_ context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	return &dnsmgr.ListZonesResult{Zones: []dnsmgr.DNSZone{}}, nil
}

func (m *bookmynameDNSManager) ListRecords(_ context.Context, _ *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	return &dnsmgr.ListRecordsResult{Records: []dnsmgr.DNSRecord{}}, nil
}

func (m *bookmynameDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	fullName := dnsmgr.ToFullName(req.Name, req.Domain)
	ttl := dnsmgr.DefaultTTL(req.TTL, 300)
	if err := m.action(ctx, "add", fullName, req.Type, req.Value, ttl); err != nil {
		return nil, err
	}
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

func (m *bookmynameDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	if req.OldValue != "" {
		_ = m.action(ctx, "remove", dnsmgr.ToFullName(req.OldName, req.Domain), req.OldType, req.OldValue, 0)
	}
	return m.CreateRecord(ctx, &dnsmgr.CreateRecordRequest{
		Domain: req.Domain,
		Name:   req.Name,
		Type:   req.Type,
		Value:  req.Value,
		TTL:    req.TTL,
	})
}

func (m *bookmynameDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	return m.action(ctx, "remove", dnsmgr.ToFullName(req.Name, req.Domain), req.Type, req.Value, 0)
}
