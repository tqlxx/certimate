package providers

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/samber/lo"
	"github.com/volcengine/volc-sdk-golang/base"
	volc "github.com/volcengine/volc-sdk-golang/service/dns"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeVolcEngine,
		dnsmgr.ProviderCapabilities{
			CanListZones:   true,
			SupportsLine:   true,
			SupportsStatus: true,
			SupportsRemark: true,
			Supported:      true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForVolcEngine{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			serviceInfo := &base.ServiceInfo{
				Timeout: 30 * time.Second,
				Host:    "open.volcengineapi.com",
				Header:  http.Header{"Accept": []string{"application/json"}},
				Scheme:  "https",
				Credentials: base.Credentials{
					Service:         volc.ServiceName,
					Region:          volc.DefaultRegion,
					AccessKeyID:     creds.AccessKeyId,
					SecretAccessKey: creds.SecretAccessKey,
				},
			}
			baseClient := base.NewClient(serviceInfo, nil)
			caller := &volc.VolcCaller{Volc: baseClient}
			caller.Volc.SetAccessKey(creds.AccessKeyId)
			caller.Volc.SetSecretKey(creds.SecretAccessKey)
			caller.Volc.SetHost(serviceInfo.Host)
			caller.Volc.SetScheme(serviceInfo.Scheme)
			caller.Volc.SetTimeout(serviceInfo.Timeout)
			return &volcengineDNSManager{client: volc.NewClient(caller)}, nil
		},
	)
}

type volcengineDNSManager struct {
	client *volc.Client
}

func (m *volcengineDNSManager) resolveZID(ctx context.Context, zoneId, domainName string) (int64, error) {
	if zoneId != "" {
		if zid, err := strconv.ParseInt(zoneId, 10, 64); err == nil {
			return zid, nil
		}
	}
	resp, err := m.client.ListZones(ctx, &volc.ListZonesRequest{
		Key:        lo.ToPtr(domainName),
		SearchMode: lo.ToPtr("exact"),
	})
	if err != nil {
		return 0, err
	}
	for _, z := range resp.Zones {
		if dnsmgr.NormalizeDomain(lo.FromPtr(z.ZoneName)) == dnsmgr.NormalizeDomain(domainName) {
			return lo.FromPtr(z.ZID), nil
		}
	}
	return 0, fmt.Errorf("zone '%s' not found in volcengine", domainName)
}

func (m *volcengineDNSManager) ListZones(ctx context.Context, req *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	zones := make([]dnsmgr.DNSZone, 0)
	page := 1
	const pageSize = 100
	for {
		r := &volc.ListZonesRequest{
			PageNumber: lo.ToPtr(strconv.Itoa(page)),
			PageSize:   lo.ToPtr(strconv.Itoa(pageSize)),
		}
		if req.Keyword != "" {
			r.Key = lo.ToPtr(req.Keyword)
		}
		resp, err := m.client.ListZones(ctx, r)
		if err != nil {
			return nil, err
		}
		for _, z := range resp.Zones {
			zones = append(zones, dnsmgr.DNSZone{
				Id:          strconv.FormatInt(lo.FromPtr(z.ZID), 10),
				Name:        lo.FromPtr(z.ZoneName),
				RecordCount: int(lo.FromPtr(z.RecordCount)),
			})
		}
		if int64(len(zones)) >= lo.FromPtr(resp.Total) || len(resp.Zones) < pageSize {
			break
		}
		page++
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *volcengineDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	zid, err := m.resolveZID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0)
	page := 1
	const pageSize = 500
	for {
		r := &volc.ListRecordsRequest{
			ZID:        lo.ToPtr(strconv.FormatInt(zid, 10)),
			PageNumber: lo.ToPtr(strconv.Itoa(page)),
			PageSize:   lo.ToPtr(strconv.Itoa(pageSize)),
		}
		if req.Type != "" {
			r.Type = lo.ToPtr(req.Type)
		}
		resp, err := m.client.ListRecords(ctx, r)
		if err != nil {
			return nil, err
		}
		for _, rec := range resp.Records {
			host := lo.FromPtr(rec.Host)
			records = append(records, dnsmgr.DNSRecord{
				Id:       lo.FromPtr(rec.RecordID),
				ZoneId:   strconv.FormatInt(zid, 10),
				Domain:   req.Domain,
				Name:     host,
				FullName: dnsmgr.ToFullName(host, req.Domain),
				Type:     lo.FromPtr(rec.Type),
				Value:    lo.FromPtr(rec.Value),
				TTL:      int(lo.FromPtr(rec.TTL)),
				Weight:   int(lo.FromPtr(rec.Weight)),
				Line:     lo.FromPtr(rec.Line),
				Enabled:  dnsmgr.BoolPtr(lo.FromPtr(rec.Enable)),
			})
		}
		if int64(len(records)) >= lo.FromPtr(resp.TotalCount) || len(resp.Records) < pageSize {
			break
		}
		page++
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *volcengineDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	zid, err := m.resolveZID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	ttl := int64(dnsmgr.DefaultTTL(req.TTL, 600))
	r := &volc.CreateRecordRequest{
		ZID:   lo.ToPtr(zid),
		Host:  lo.ToPtr(req.Name),
		Type:  lo.ToPtr(req.Type),
		Value: lo.ToPtr(req.Value),
		TTL:   lo.ToPtr(ttl),
	}
	if req.Line != "" {
		r.Line = lo.ToPtr(req.Line)
	}
	if req.Remark != "" {
		r.Remark = lo.ToPtr(req.Remark)
	}
	resp, err := m.client.CreateRecord(ctx, r)
	if err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       lo.FromPtr(resp.RecordID),
		ZoneId:   strconv.FormatInt(zid, 10),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      int(ttl),
		Line:     req.Line,
		Enabled:  dnsmgr.BoolPtr(true),
		Remark:   req.Remark,
	}, nil
}

func (m *volcengineDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := int64(dnsmgr.DefaultTTL(req.TTL, 600))
	line := req.Line
	if line == "" {
		line = "default"
	}
	r := &volc.UpdateRecordRequest{
		RecordID: req.RecordId,
		Host:     req.Name,
		Line:     line,
		Type:     lo.ToPtr(req.Type),
		Value:    lo.ToPtr(req.Value),
		TTL:      lo.ToPtr(ttl),
	}
	if _, err := m.client.UpdateRecord(ctx, r); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       req.RecordId,
		ZoneId:   req.ZoneId,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      int(ttl),
		Line:     line,
		Enabled:  req.Enabled,
	}, nil
}

func (m *volcengineDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	return m.client.DeleteRecord(ctx, &volc.DeleteRecordRequest{
		RecordID: lo.ToPtr(req.RecordId),
	})
}
