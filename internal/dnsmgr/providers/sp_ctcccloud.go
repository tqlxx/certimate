package providers

import (
	"context"
	"fmt"
	"strconv"

	"github.com/samber/lo"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	ctyundns "github.com/certimate-go/certimate/pkg/sdk3rd/ctyun/dns"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeCTCCCloud,
		dnsmgr.ProviderCapabilities{
			CanListZones:   false,
			SupportsLine:   true,
			SupportsStatus: true,
			SupportsRemark: true,
			Supported:      true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForCTCCCloud{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			client, err := ctyundns.NewClient(ctyundns.WithAkSk(creds.AccessKeyId, creds.SecretAccessKey))
			if err != nil {
				return nil, err
			}
			return &ctcccloudDNSManager{client: client}, nil
		},
	)
}

type ctcccloudDNSManager struct {
	client *ctyundns.Client
}

func (m *ctcccloudDNSManager) ListZones(_ context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	return &dnsmgr.ListZonesResult{Zones: []dnsmgr.DNSZone{}}, nil
}

func (m *ctcccloudDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	r := &ctyundns.QueryRecordListRequest{
		Domain: lo.ToPtr(req.Domain),
	}
	if req.Type != "" {
		r.Type = lo.ToPtr(req.Type)
	}
	resp, err := m.client.QueryRecordListWithContext(ctx, r)
	if err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0)
	if resp.ReturnObj != nil {
		for _, rec := range resp.ReturnObj.Records {
			if rec == nil {
				continue
			}
			records = append(records, dnsmgr.DNSRecord{
				Id:       strconv.Itoa(int(rec.RecordId)),
				Domain:   req.Domain,
				Name:     rec.Host,
				FullName: dnsmgr.ToFullName(rec.Host, req.Domain),
				Type:     rec.Type,
				Value:    rec.Value,
				TTL:      int(rec.TTL),
				Line:     rec.LineCode,
				Enabled:  dnsmgr.BoolPtr(rec.State == 1),
				Remark:   rec.Remark,
			})
		}
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *ctcccloudDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	line := req.Line
	if line == "" {
		line = "Default"
	}
	ttl := int32(dnsmgr.DefaultTTL(req.TTL, 600))
	resp, err := m.client.AddRecordWithContext(ctx, &ctyundns.AddRecordRequest{
		Domain:   lo.ToPtr(req.Domain),
		Host:     lo.ToPtr(req.Name),
		Type:     lo.ToPtr(req.Type),
		LineCode: lo.ToPtr(line),
		Value:    lo.ToPtr(req.Value),
		TTL:      lo.ToPtr(ttl),
		State:    lo.ToPtr(int32(1)),
		Remark:   lo.ToPtr(req.Remark),
	})
	if err != nil {
		return nil, err
	}
	id := ""
	if resp.ReturnObj != nil {
		id = strconv.Itoa(int(resp.ReturnObj.RecordId))
	}
	return &dnsmgr.DNSRecord{
		Id:       id,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      int(ttl),
		Line:     line,
		Enabled:  dnsmgr.BoolPtr(true),
		Remark:   req.Remark,
	}, nil
}

func (m *ctcccloudDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	rid, err := strconv.ParseInt(req.RecordId, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("invalid recordId: %w", err)
	}
	line := req.Line
	if line == "" {
		line = "Default"
	}
	state := int32(1)
	if req.Enabled != nil && !*req.Enabled {
		state = 0
	}
	ttl := int32(dnsmgr.DefaultTTL(req.TTL, 600))
	if _, err := m.client.UpdateRecordWithContext(ctx, &ctyundns.UpdateRecordRequest{
		RecordId: lo.ToPtr(int32(rid)),
		Domain:   lo.ToPtr(req.Domain),
		Host:     lo.ToPtr(req.Name),
		Type:     lo.ToPtr(req.Type),
		LineCode: lo.ToPtr(line),
		Value:    lo.ToPtr(req.Value),
		TTL:      lo.ToPtr(ttl),
		State:    lo.ToPtr(state),
		Remark:   lo.ToPtr(req.Remark),
	}); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       req.RecordId,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      int(ttl),
		Line:     line,
		Enabled:  dnsmgr.BoolPtr(state == 1),
		Remark:   req.Remark,
	}, nil
}

func (m *ctcccloudDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	rid, err := strconv.ParseInt(req.RecordId, 10, 32)
	if err != nil {
		return fmt.Errorf("invalid recordId: %w", err)
	}
	_, err = m.client.DeleteRecordWithContext(ctx, &ctyundns.DeleteRecordRequest{
		RecordId: lo.ToPtr(int32(rid)),
	})
	return err
}
