package providers

import (
	"context"
	"fmt"
	"strings"

	openapi "github.com/alibabacloud-go/darabonba-openapi/v2/client"
	"github.com/alibabacloud-go/tea/dara"
	alidns "github.com/go-acme/alidns-20150109/v5/client"
	"github.com/samber/lo"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeAliyun,
		dnsmgr.ProviderCapabilities{
			CanListZones:   true,
			SupportsLine:   true,
			SupportsStatus: true,
			SupportsRemark: true,
			Supported:      true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForAliyun{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			cfg := &openapi.Config{
				AccessKeyId:     dara.String(creds.AccessKeyId),
				AccessKeySecret: dara.String(creds.AccessKeySecret),
				RegionId:        dara.String("cn-hangzhou"),
			}
			client, err := alidns.NewClient(cfg)
			if err != nil {
				return nil, err
			}
			return &aliyunDNSManager{client: client, resourceGroupId: creds.ResourceGroupId}, nil
		},
	)
}

type aliyunDNSManager struct {
	client          *alidns.Client
	resourceGroupId string
}

func (m *aliyunDNSManager) ListZones(_ context.Context, req *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	zones := make([]dnsmgr.DNSZone, 0)
	page := int64(1)
	const pageSize = int64(100)
	for {
		r := &alidns.DescribeDomainsRequest{
			PageNumber: dara.Int64(page),
			PageSize:   dara.Int64(pageSize),
		}
		if req.Keyword != "" {
			r.KeyWord = dara.String(req.Keyword)
		}
		if m.resourceGroupId != "" {
			r.ResourceGroupId = dara.String(m.resourceGroupId)
		}
		resp, err := alidns.DescribeDomains(m.client, r)
		if err != nil {
			return nil, err
		}
		if resp.Body == nil || resp.Body.Domains == nil {
			break
		}
		for _, d := range resp.Body.Domains.Domain {
			if d == nil {
				continue
			}
			zones = append(zones, dnsmgr.DNSZone{
				Id:          dara.StringValue(d.DomainId),
				Name:        dara.StringValue(d.DomainName),
				RecordCount: int(dara.Int64Value(d.RecordCount)),
			})
		}
		total := dara.Int64Value(resp.Body.TotalCount)
		if int64(len(zones)) >= total || len(resp.Body.Domains.Domain) < int(pageSize) {
			break
		}
		page++
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *aliyunDNSManager) ListRecords(_ context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	records := make([]dnsmgr.DNSRecord, 0)
	page := int64(1)
	const pageSize = int64(500)
	for {
		r := &alidns.DescribeDomainRecordsRequest{
			DomainName: dara.String(req.Domain),
			PageNumber: dara.Int64(page),
			PageSize:   dara.Int64(pageSize),
		}
		if req.Type != "" {
			r.Type = dara.String(req.Type)
		}
		resp, err := alidns.DescribeDomainRecords(m.client, r)
		if err != nil {
			return nil, err
		}
		if resp.Body == nil || resp.Body.DomainRecords == nil {
			break
		}
		for _, rec := range resp.Body.DomainRecords.Record {
			if rec == nil {
				continue
			}
			rr := dara.StringValue(rec.RR)
			enabled := strings.EqualFold(dara.StringValue(rec.Status), "ENABLE")
			records = append(records, dnsmgr.DNSRecord{
				Id:       dara.StringValue(rec.RecordId),
				Domain:   req.Domain,
				Name:     rr,
				FullName: dnsmgr.ToFullName(rr, req.Domain),
				Type:     dara.StringValue(rec.Type),
				Value:    dara.StringValue(rec.Value),
				TTL:      int(dara.Int64Value(rec.TTL)),
				Priority: int(dara.Int64Value(rec.Priority)),
				Weight:   int(dara.Int32Value(rec.Weight)),
				Line:     dara.StringValue(rec.Line),
				Enabled:  dnsmgr.BoolPtr(enabled),
				Remark:   dara.StringValue(rec.Remark),
			})
		}
		total := dara.Int64Value(resp.Body.TotalCount)
		if int64(len(records)) >= total || len(resp.Body.DomainRecords.Record) < int(pageSize) {
			break
		}
		page++
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *aliyunDNSManager) CreateRecord(_ context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := int64(dnsmgr.DefaultTTL(req.TTL, 600))
	r := &alidns.AddDomainRecordRequest{
		DomainName: dara.String(req.Domain),
		RR:         dara.String(req.Name),
		Type:       dara.String(req.Type),
		Value:      dara.String(req.Value),
		TTL:        dara.Int64(ttl),
	}
	if req.Line != "" {
		r.Line = dara.String(req.Line)
	}
	if req.Priority > 0 || strings.EqualFold(req.Type, "MX") {
		r.Priority = dara.Int64(int64(lo.Ternary(req.Priority > 0, req.Priority, 10)))
	}
	resp, err := alidns.AddDomainRecord(m.client, r)
	if err != nil {
		return nil, err
	}
	recordId := ""
	if resp.Body != nil {
		recordId = dara.StringValue(resp.Body.RecordId)
	}
	if req.Remark != "" && recordId != "" {
		_, _ = alidns.UpdateDomainRecordRemark(m.client, &alidns.UpdateDomainRecordRemarkRequest{
			RecordId: dara.String(recordId),
			Remark:   dara.String(req.Remark),
		})
	}
	return &dnsmgr.DNSRecord{
		Id:       recordId,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      int(ttl),
		Priority: req.Priority,
		Line:     req.Line,
		Enabled:  dnsmgr.BoolPtr(true),
		Remark:   req.Remark,
	}, nil
}

func (m *aliyunDNSManager) UpdateRecord(_ context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	if req.RecordId == "" {
		return nil, fmt.Errorf("recordId is required")
	}
	ttl := int64(dnsmgr.DefaultTTL(req.TTL, 600))
	r := &alidns.UpdateDomainRecordRequest{
		RecordId: dara.String(req.RecordId),
		RR:       dara.String(req.Name),
		Type:     dara.String(req.Type),
		Value:    dara.String(req.Value),
		TTL:      dara.Int64(ttl),
	}
	if req.Line != "" {
		r.Line = dara.String(req.Line)
	}
	if req.Priority > 0 || strings.EqualFold(req.Type, "MX") {
		r.Priority = dara.Int64(int64(lo.Ternary(req.Priority > 0, req.Priority, 10)))
	}
	if _, err := alidns.UpdateDomainRecord(m.client, r); err != nil {
		// Aliyun returns DomainRecordDuplicate if nothing changed except remark/status.
		if !strings.Contains(err.Error(), "DomainRecordDuplicate") {
			return nil, err
		}
	}
	if req.Enabled != nil {
		status := "Disable"
		if *req.Enabled {
			status = "Enable"
		}
		if _, err := alidns.SetDomainRecordStatus(m.client, &alidns.SetDomainRecordStatusRequest{
			RecordId: dara.String(req.RecordId),
			Status:   dara.String(status),
		}); err != nil {
			return nil, err
		}
	}
	if req.Remark != "" {
		_, _ = alidns.UpdateDomainRecordRemark(m.client, &alidns.UpdateDomainRecordRemarkRequest{
			RecordId: dara.String(req.RecordId),
			Remark:   dara.String(req.Remark),
		})
	}
	return &dnsmgr.DNSRecord{
		Id:       req.RecordId,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      int(ttl),
		Priority: req.Priority,
		Line:     req.Line,
		Enabled:  req.Enabled,
		Remark:   req.Remark,
	}, nil
}

func (m *aliyunDNSManager) DeleteRecord(_ context.Context, req *dnsmgr.DeleteRecordRequest) error {
	if req.RecordId == "" {
		return fmt.Errorf("recordId is required")
	}
	_, err := alidns.DeleteDomainRecord(m.client, &alidns.DeleteDomainRecordRequest{
		RecordId: dara.String(req.RecordId),
	})
	return err
}
