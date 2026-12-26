package providers

import (
	"context"
	"fmt"
	"strconv"

	"github.com/ovh/go-ovh/ovh"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeOVHcloud,
		dnsmgr.ProviderCapabilities{
			CanListZones: true,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForOVHcloud{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			endpoint := creds.Endpoint
			if endpoint == "" {
				endpoint = "ovh-eu"
			}
			var client *ovh.Client
			var err error
			if creds.AuthMethod == "oauth2" || (creds.ClientId != "" && creds.ClientSecret != "" && creds.ApplicationKey == "") {
				client, err = ovh.NewOAuth2Client(endpoint, creds.ClientId, creds.ClientSecret)
			} else {
				client, err = ovh.NewClient(endpoint, creds.ApplicationKey, creds.ApplicationSecret, creds.ConsumerKey)
			}
			if err != nil {
				return nil, err
			}
			return &ovhcloudDNSManager{client: client}, nil
		},
	)
}

type ovhcloudDNSManager struct {
	client *ovh.Client
}

func (m *ovhcloudDNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	var names []string
	if err := m.client.GetWithContext(ctx, "/domain/zone", &names); err != nil {
		return nil, err
	}
	zones := make([]dnsmgr.DNSZone, 0, len(names))
	for _, n := range names {
		zones = append(zones, dnsmgr.DNSZone{Id: n, Name: n})
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *ovhcloudDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	var ids []int64
	if err := m.client.GetWithContext(ctx, fmt.Sprintf("/domain/zone/%s/record", req.Domain), &ids); err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0, len(ids))
	for _, id := range ids {
		var r struct {
			ID        int64  `json:"id"`
			FieldType string `json:"fieldType"`
			SubDomain string `json:"subDomain"`
			Target    string `json:"target"`
			TTL       int    `json:"ttl"`
		}
		if err := m.client.GetWithContext(ctx, fmt.Sprintf("/domain/zone/%s/record/%d", req.Domain, id), &r); err != nil {
			continue
		}
		sub := r.SubDomain
		if sub == "" {
			sub = "@"
		}
		records = append(records, dnsmgr.DNSRecord{
			Id:       strconv.FormatInt(r.ID, 10),
			Domain:   req.Domain,
			Name:     sub,
			FullName: dnsmgr.ToFullName(sub, req.Domain),
			Type:     r.FieldType,
			Value:    r.Target,
			TTL:      r.TTL,
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *ovhcloudDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	sub := req.Name
	if sub == "@" {
		sub = ""
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 600)
	var out struct {
		ID int64 `json:"id"`
	}
	if err := m.client.PostWithContext(ctx, fmt.Sprintf("/domain/zone/%s/record", req.Domain), map[string]any{
		"fieldType": req.Type,
		"subDomain": sub,
		"target":    req.Value,
		"ttl":       ttl,
	}, &out); err != nil {
		return nil, err
	}
	_ = m.client.PostWithContext(ctx, fmt.Sprintf("/domain/zone/%s/refresh", req.Domain), nil, nil)
	return &dnsmgr.DNSRecord{
		Id:       strconv.FormatInt(out.ID, 10),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
	}, nil
}

func (m *ovhcloudDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	sub := req.Name
	if sub == "@" {
		sub = ""
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 600)
	if err := m.client.PutWithContext(ctx, fmt.Sprintf("/domain/zone/%s/record/%s", req.Domain, req.RecordId), map[string]any{
		"subDomain": sub,
		"target":    req.Value,
		"ttl":       ttl,
	}, nil); err != nil {
		return nil, err
	}
	_ = m.client.PostWithContext(ctx, fmt.Sprintf("/domain/zone/%s/refresh", req.Domain), nil, nil)
	return &dnsmgr.DNSRecord{
		Id:       req.RecordId,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
	}, nil
}

func (m *ovhcloudDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	if err := m.client.DeleteWithContext(ctx, fmt.Sprintf("/domain/zone/%s/record/%s", req.Domain, req.RecordId), nil); err != nil {
		return err
	}
	_ = m.client.PostWithContext(ctx, fmt.Sprintf("/domain/zone/%s/refresh", req.Domain), nil, nil)
	return nil
}
