package providers

import (
	"context"
	"fmt"
	"strings"

	"github.com/samber/lo"
	"gitlab.ecloud.com/ecloud/ecloudsdkcloudcore/config"
	"gitlab.ecloud.com/ecloud/ecloudsdkclouddns"
	"gitlab.ecloud.com/ecloud/ecloudsdkclouddns/model"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeCMCCCloud,
		dnsmgr.ProviderCapabilities{
			CanListZones:   true,
			SupportsLine:   true,
			SupportsStatus: true,
			SupportsRemark: true,
			Supported:      true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForCMCCCloud{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			client := ecloudsdkclouddns.NewClient(&config.Config{
				AccessKey:      creds.AccessKeyId,
				SecretKey:      creds.AccessKeySecret,
				PoolId:         "CIDC-CORE-00",
				ReadTimeOut:    30,
				ConnectTimeout: 30,
			})
			return &cmcccloudDNSManager{client: client}, nil
		},
	)
}

type cmcccloudDNSManager struct {
	client *ecloudsdkclouddns.Client
}

func (m *cmcccloudDNSManager) ListZones(_ context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	zones := make([]dnsmgr.DNSZone, 0)
	page := int32(0)
	const pageSize = int32(100)
	for {
		resp, err := m.client.ListDomainForOpenapi(&model.ListDomainForOpenapiRequest{
			ListDomainForOpenapiQuery: &model.ListDomainForOpenapiQuery{
				Page:     lo.ToPtr(page),
				PageSize: lo.ToPtr(pageSize),
			},
		})
		if err != nil {
			return nil, err
		}
		if resp.Body == nil || resp.Body.Data == nil || len(*resp.Body.Data) == 0 {
			break
		}
		for _, d := range *resp.Body.Data {
			zones = append(zones, dnsmgr.DNSZone{
				Id:          d.DomainId,
				Name:        d.DomainName,
				Status:      d.State,
				RecordCount: int(lo.FromPtr(d.RecordNum)),
			})
		}
		totalPages := lo.FromPtr(resp.Body.TotalPages)
		page++
		if page >= totalPages || len(*resp.Body.Data) < int(pageSize) {
			break
		}
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *cmcccloudDNSManager) ListRecords(_ context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	records := make([]dnsmgr.DNSRecord, 0)
	page := int32(0)
	const pageSize = int32(100)
	for {
		resp, err := m.client.ListRecordOpenapi(&model.ListRecordOpenapiRequest{
			ListRecordOpenapiQuery: &model.ListRecordOpenapiQuery{
				Page:     lo.ToPtr(page),
				PageSize: lo.ToPtr(pageSize),
			},
			ListRecordOpenapiBody: &model.ListRecordOpenapiBody{
				DomainName: req.Domain,
			},
		})
		if err != nil {
			return nil, err
		}
		if resp.Body == nil || resp.Body.Data == nil || len(*resp.Body.Data) == 0 {
			break
		}
		for _, rec := range *resp.Body.Data {
			enabled := rec.State == model.ListRecordOpenapiResponseDataStateEnumEnabled
			records = append(records, dnsmgr.DNSRecord{
				Id:       rec.RecordId,
				Domain:   req.Domain,
				Name:     rec.Rr,
				FullName: dnsmgr.ToFullName(rec.Rr, req.Domain),
				Type:     string(rec.Type),
				Value:    rec.Value,
				TTL:      int(lo.FromPtr(rec.Ttl)),
				Priority: int(lo.FromPtr(rec.MxPri)),
				Weight:   int(lo.FromPtr(rec.Weight)),
				Line:     rec.LineId,
				Enabled:  dnsmgr.BoolPtr(enabled),
				Remark:   rec.Description,
			})
		}
		totalPages := lo.FromPtr(resp.Body.TotalPages)
		page++
		if page >= totalPages || len(*resp.Body.Data) < int(pageSize) {
			break
		}
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *cmcccloudDNSManager) CreateRecord(_ context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	lineId := req.Line
	if lineId == "" {
		lineId = "0"
	}
	ttl := int32(dnsmgr.DefaultTTL(req.TTL, 600))
	body := &model.CreateRecordOpenapiBody{
		DomainName:  req.Domain,
		Rr:          req.Name,
		Type:        model.CreateRecordOpenapiBodyTypeEnum(strings.ToUpper(req.Type)),
		Value:       req.Value,
		LineId:      lineId,
		Ttl:         lo.ToPtr(ttl),
		Description: req.Remark,
	}
	if req.Priority > 0 {
		body.MxPri = lo.ToPtr(int32(req.Priority))
	}
	resp, err := m.client.CreateRecordOpenapi(&model.CreateRecordOpenapiRequest{CreateRecordOpenapiBody: body})
	if err != nil {
		return nil, err
	}
	if resp.State != model.CreateRecordOpenapiResponseStateEnumOk {
		return nil, fmt.Errorf("cmcccloud create record failed: %s %s", resp.ErrorCode, resp.ErrorMessage)
	}
	id := ""
	if resp.Body != nil {
		id = resp.Body.RecordId
	}
	return &dnsmgr.DNSRecord{
		Id:       id,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      int(ttl),
		Priority: req.Priority,
		Line:     lineId,
		Enabled:  dnsmgr.BoolPtr(true),
		Remark:   req.Remark,
	}, nil
}

func (m *cmcccloudDNSManager) UpdateRecord(_ context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	lineId := req.Line
	if lineId == "" {
		lineId = "0"
	}
	ttl := int32(dnsmgr.DefaultTTL(req.TTL, 600))
	body := &model.ModifyRecordOpenapiBody{
		RecordId:    req.RecordId,
		DomainName:  req.Domain,
		Rr:          req.Name,
		Type:        model.ModifyRecordOpenapiBodyTypeEnum(strings.ToUpper(req.Type)),
		Value:       req.Value,
		LineId:      lineId,
		Ttl:         lo.ToPtr(ttl),
		Description: req.Remark,
	}
	if req.Priority > 0 {
		body.MxPri = lo.ToPtr(int32(req.Priority))
	}
	resp, err := m.client.ModifyRecordOpenapi(&model.ModifyRecordOpenapiRequest{ModifyRecordOpenapiBody: body})
	if err != nil {
		return nil, err
	}
	if resp.State != model.ModifyRecordOpenapiResponseStateEnumOk {
		return nil, fmt.Errorf("cmcccloud update record failed: %s %s", resp.ErrorCode, resp.ErrorMessage)
	}
	if req.Enabled != nil {
		op := model.ControlRecordOpenapiBodyOperateEnumDisable
		if *req.Enabled {
			op = model.ControlRecordOpenapiBodyOperateEnumEnable
		}
		_, _ = m.client.ControlRecordOpenapi(&model.ControlRecordOpenapiRequest{
			ControlRecordOpenapiBody: &model.ControlRecordOpenapiBody{
				DomainName:   req.Domain,
				Operate:      op,
				RecordIdList: []string{req.RecordId},
			},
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
		Line:     lineId,
		Enabled:  req.Enabled,
		Remark:   req.Remark,
	}, nil
}

func (m *cmcccloudDNSManager) DeleteRecord(_ context.Context, req *dnsmgr.DeleteRecordRequest) error {
	resp, err := m.client.DeleteRecordOpenapi(&model.DeleteRecordOpenapiRequest{
		DeleteRecordOpenapiBody: &model.DeleteRecordOpenapiBody{
			RecordIdList: []string{req.RecordId},
		},
	})
	if err != nil {
		return err
	}
	if resp.State != model.DeleteRecordOpenapiResponseStateEnumOk {
		return fmt.Errorf("cmcccloud delete record failed: %s %s", resp.ErrorCode, resp.ErrorMessage)
	}
	return nil
}
