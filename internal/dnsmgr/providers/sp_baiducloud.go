package providers

import (
	"context"
	"fmt"
	"strconv"

	baidudns "github.com/baidubce/bce-sdk-go/services/dns"
	"github.com/samber/lo"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeBaiduCloud,
		dnsmgr.ProviderCapabilities{
			CanListZones:   true,
			SupportsLine:   true,
			SupportsRemark: true,
			Supported:      true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForBaiduCloud{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			client, err := baidudns.NewClient(creds.AccessKeyId, creds.SecretAccessKey, "")
			if err != nil {
				return nil, err
			}
			return &baiducloudDNSManager{client: client}, nil
		},
	)
}

type baiducloudDNSManager struct {
	client *baidudns.Client
}

func (m *baiducloudDNSManager) ListZones(_ context.Context, req *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	zones := make([]dnsmgr.DNSZone, 0)
	marker := ""
	for {
		r := &baidudns.ListZoneRequest{
			Marker: marker,
			Name:   req.Keyword,
		}
		resp, err := m.client.ListZone(r)
		if err != nil {
			return nil, err
		}
		for _, z := range resp.Zones {
			zones = append(zones, dnsmgr.DNSZone{
				Id:     z.Id,
				Name:   z.Name,
				Status: z.Status,
			})
		}
		if !resp.IsTruncated || resp.NextMarker == "" {
			break
		}
		marker = resp.NextMarker
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *baiducloudDNSManager) ListRecords(_ context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	records := make([]dnsmgr.DNSRecord, 0)
	marker := ""
	for {
		r := &baidudns.ListRecordRequest{
			Marker: marker,
		}
		resp, err := m.client.ListRecord(req.Domain, r)
		if err != nil {
			return nil, err
		}
		for _, rec := range resp.Records {
			records = append(records, dnsmgr.DNSRecord{
				Id:       rec.Id,
				Domain:   req.Domain,
				Name:     rec.Rr,
				FullName: dnsmgr.ToFullName(rec.Rr, req.Domain),
				Type:     rec.Type,
				Value:    rec.Value,
				TTL:      int(rec.Ttl),
				Priority: int(rec.Priority),
				Line:     rec.Line,
				Remark:   rec.Description,
			})
		}
		if !resp.IsTruncated || resp.NextMarker == "" {
			break
		}
		marker = resp.NextMarker
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *baiducloudDNSManager) CreateRecord(_ context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := int32(dnsmgr.DefaultTTL(req.TTL, 300))
	crr := &baidudns.CreateRecordRequest{
		Rr:          req.Name,
		Type:        req.Type,
		Value:       req.Value,
		Ttl:         lo.ToPtr(ttl),
		Description: lo.ToPtr(req.Remark),
	}
	if req.Line != "" {
		crr.Line = lo.ToPtr(req.Line)
	}
	if req.Priority > 0 {
		crr.Priority = lo.ToPtr(int32(req.Priority))
	}
	if err := m.client.CreateRecord(req.Domain, crr, ""); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       dnsmgr.MakeSyntheticRecordID(req.Name, req.Type, req.Value),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      int(ttl),
		Priority: req.Priority,
		Line:     req.Line,
		Remark:   req.Remark,
	}, nil
}

func (m *baiducloudDNSManager) UpdateRecord(_ context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	if req.RecordId == "" {
		return nil, fmt.Errorf("recordId is required")
	}
	ttl := int32(dnsmgr.DefaultTTL(req.TTL, 300))
	urr := &baidudns.UpdateRecordRequest{
		Rr:          req.Name,
		Type:        req.Type,
		Value:       req.Value,
		Ttl:         lo.ToPtr(ttl),
		Description: lo.ToPtr(req.Remark),
	}
	if req.Priority > 0 {
		urr.Priority = lo.ToPtr(int32(req.Priority))
	}
	if err := m.client.UpdateRecord(req.Domain, req.RecordId, urr, ""); err != nil {
		return nil, err
	}
	_ = strconv.Itoa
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
		Remark:   req.Remark,
	}, nil
}

func (m *baiducloudDNSManager) DeleteRecord(_ context.Context, req *dnsmgr.DeleteRecordRequest) error {
	return m.client.DeleteRecord(req.Domain, req.RecordId, "")
}
