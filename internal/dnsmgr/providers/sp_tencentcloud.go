package providers

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	dnspod "github.com/go-acme/tencentclouddnspod/v20210323"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common"
	"github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/common/profile"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeTencentCloud,
		dnsmgr.ProviderCapabilities{
			CanListZones:   true,
			SupportsLine:   true,
			SupportsStatus: true,
			SupportsRemark: true,
			Supported:      true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForTencentCloud{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			cred := common.NewCredential(creds.SecretId, creds.SecretKey)
			cpf := profile.NewClientProfile()
			cpf.HttpProfile.Endpoint = "dnspod.tencentcloudapi.com"
			client, err := dnspod.NewClient(cred, "", cpf)
			if err != nil {
				return nil, err
			}
			return &tencentcloudDNSManager{client: client, projectId: creds.ProjectId}, nil
		},
	)
}

type tencentcloudDNSManager struct {
	client    *dnspod.Client
	projectId int64
}

func (m *tencentcloudDNSManager) ListZones(ctx context.Context, req *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	zones := make([]dnsmgr.DNSZone, 0)
	offset := int64(0)
	const limit = int64(100)
	for {
		r := dnspod.NewDescribeDomainListRequest()
		r.Offset = common.Int64Ptr(offset)
		r.Limit = common.Int64Ptr(limit)
		if req.Keyword != "" {
			r.Keyword = common.StringPtr(req.Keyword)
		}
		resp, err := dnspod.DescribeDomainListWithContext(ctx, m.client, r)
		if err != nil {
			return nil, err
		}
		if resp.Response == nil {
			break
		}
		for _, d := range resp.Response.DomainList {
			if d == nil {
				continue
			}
			id := ""
			if d.DomainId != nil {
				id = strconv.FormatUint(*d.DomainId, 10)
			}
			name := ""
			if d.Name != nil {
				name = *d.Name
			}
			status := ""
			if d.Status != nil {
				status = *d.Status
			}
			rc := 0
			if d.RecordCount != nil {
				rc = int(*d.RecordCount)
			}
			zones = append(zones, dnsmgr.DNSZone{
				Id:          id,
				Name:        name,
				Status:      status,
				RecordCount: rc,
			})
		}
		if len(resp.Response.DomainList) < int(limit) {
			break
		}
		offset += limit
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *tencentcloudDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	records := make([]dnsmgr.DNSRecord, 0)
	offset := uint64(0)
	const limit = uint64(1000)
	for {
		r := dnspod.NewDescribeRecordListRequest()
		r.Domain = common.StringPtr(req.Domain)
		r.Offset = common.Uint64Ptr(offset)
		r.Limit = common.Uint64Ptr(limit)
		if req.Type != "" {
			r.RecordType = common.StringPtr(req.Type)
		}
		resp, err := dnspod.DescribeRecordListWithContext(ctx, m.client, r)
		if err != nil {
			if strings.Contains(err.Error(), "NoDataOfRecord") {
				break
			}
			return nil, err
		}
		if resp.Response == nil {
			break
		}
		for _, rec := range resp.Response.RecordList {
			if rec == nil {
				continue
			}
			id := ""
			if rec.RecordId != nil {
				id = strconv.FormatUint(*rec.RecordId, 10)
			}
			sub := ""
			if rec.Name != nil {
				sub = *rec.Name
			}
			val := ""
			if rec.Value != nil {
				val = *rec.Value
			}
			rt := ""
			if rec.Type != nil {
				rt = *rec.Type
			}
			ttl := 600
			if rec.TTL != nil {
				ttl = int(*rec.TTL)
			}
			mx := 0
			if rec.MX != nil {
				mx = int(*rec.MX)
			}
			weight := 0
			if rec.Weight != nil {
				weight = int(*rec.Weight)
			}
			line := ""
			if rec.Line != nil {
				line = *rec.Line
			}
			enabled := true
			if rec.Status != nil {
				enabled = strings.EqualFold(*rec.Status, "ENABLE")
			}
			remark := ""
			if rec.Remark != nil {
				remark = *rec.Remark
			}
			records = append(records, dnsmgr.DNSRecord{
				Id:       id,
				Domain:   req.Domain,
				Name:     sub,
				FullName: dnsmgr.ToFullName(sub, req.Domain),
				Type:     rt,
				Value:    val,
				TTL:      ttl,
				Priority: mx,
				Weight:   weight,
				Line:     line,
				Enabled:  dnsmgr.BoolPtr(enabled),
				Remark:   remark,
			})
		}
		if len(resp.Response.RecordList) < int(limit) {
			break
		}
		offset += limit
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *tencentcloudDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	line := req.Line
	if line == "" {
		line = "默认"
	}
	ttl := uint64(dnsmgr.DefaultTTL(req.TTL, 600))
	r := dnspod.NewCreateRecordRequest()
	r.Domain = common.StringPtr(req.Domain)
	r.SubDomain = common.StringPtr(req.Name)
	r.RecordType = common.StringPtr(req.Type)
	r.RecordLine = common.StringPtr(line)
	r.Value = common.StringPtr(req.Value)
	r.TTL = common.Uint64Ptr(ttl)
	if req.Priority > 0 || strings.EqualFold(req.Type, "MX") {
		p := uint64(req.Priority)
		if p == 0 {
			p = 10
		}
		r.MX = common.Uint64Ptr(p)
	}
	if req.Remark != "" {
		r.Remark = common.StringPtr(req.Remark)
	}
	resp, err := dnspod.CreateRecordWithContext(ctx, m.client, r)
	if err != nil {
		return nil, err
	}
	id := ""
	if resp.Response != nil && resp.Response.RecordId != nil {
		id = strconv.FormatUint(*resp.Response.RecordId, 10)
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
		Line:     line,
		Enabled:  dnsmgr.BoolPtr(true),
		Remark:   req.Remark,
	}, nil
}

func (m *tencentcloudDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	rid, err := strconv.ParseUint(req.RecordId, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("invalid recordId: %w", err)
	}
	line := req.Line
	if line == "" {
		line = "默认"
	}
	ttl := uint64(dnsmgr.DefaultTTL(req.TTL, 600))
	r := dnspod.NewModifyRecordRequest()
	r.Domain = common.StringPtr(req.Domain)
	r.RecordId = common.Uint64Ptr(rid)
	r.SubDomain = common.StringPtr(req.Name)
	r.RecordType = common.StringPtr(req.Type)
	r.RecordLine = common.StringPtr(line)
	r.Value = common.StringPtr(req.Value)
	r.TTL = common.Uint64Ptr(ttl)
	if req.Priority > 0 || strings.EqualFold(req.Type, "MX") {
		p := uint64(req.Priority)
		if p == 0 {
			p = 10
		}
		r.MX = common.Uint64Ptr(p)
	}
	if req.Remark != "" {
		r.Remark = common.StringPtr(req.Remark)
	}
	if req.Enabled != nil {
		if *req.Enabled {
			r.Status = common.StringPtr("ENABLE")
		} else {
			r.Status = common.StringPtr("DISABLE")
		}
	}
	if _, err := dnspod.ModifyRecordWithContext(ctx, m.client, r); err != nil {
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
		Priority: req.Priority,
		Line:     line,
		Enabled:  req.Enabled,
		Remark:   req.Remark,
	}, nil
}

func (m *tencentcloudDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	rid, err := strconv.ParseUint(req.RecordId, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid recordId: %w", err)
	}
	r := dnspod.NewDeleteRecordRequest()
	r.Domain = common.StringPtr(req.Domain)
	r.RecordId = common.Uint64Ptr(rid)
	_, err = dnspod.DeleteRecordWithContext(ctx, m.client, r)
	return err
}
