package providers

import (
	"context"
	"fmt"
	"strings"

	hwauthbasic "github.com/huaweicloud/huaweicloud-sdk-go-v3/core/auth/basic"
	hwconfig "github.com/huaweicloud/huaweicloud-sdk-go-v3/core/config"
	hwdns "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/dns/v2"
	hwmodel "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/dns/v2/model"
	hwregion "github.com/huaweicloud/huaweicloud-sdk-go-v3/services/dns/v2/region"
	"github.com/samber/lo"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeHuaweiCloud,
		dnsmgr.ProviderCapabilities{
			CanListZones:   true,
			SupportsRemark: true,
			Supported:      true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForHuaweiCloud{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			auth, err := hwauthbasic.NewCredentialsBuilder().
				WithAk(creds.AccessKeyId).
				WithSk(creds.SecretAccessKey).
				SafeBuild()
			if err != nil {
				return nil, err
			}
			reg, err := hwregion.SafeValueOf("cn-north-1")
			if err != nil {
				return nil, err
			}
			client, err := hwdns.DnsClientBuilder().
				WithHttpConfig(hwconfig.DefaultHttpConfig()).
				WithRegion(reg).
				WithCredential(auth).
				SafeBuild()
			if err != nil {
				return nil, err
			}
			return &huaweicloudDNSManager{client: hwdns.NewDnsClient(client)}, nil
		},
	)
}

type huaweicloudDNSManager struct {
	client *hwdns.DnsClient
}

func (m *huaweicloudDNSManager) resolveZoneID(zoneId, domainName string) (string, error) {
	if zoneId != "" {
		return zoneId, nil
	}
	name := dnsmgr.ToFQDN(domainName, domainName)
	resp, err := m.client.ListPublicZones(&hwmodel.ListPublicZonesRequest{
		Name:       lo.ToPtr(name),
		SearchMode: lo.ToPtr("equal"),
	})
	if err != nil {
		return "", err
	}
	if resp.Zones != nil {
		for _, z := range *resp.Zones {
			if dnsmgr.NormalizeDomain(lo.FromPtr(z.Name)) == dnsmgr.NormalizeDomain(domainName) {
				return lo.FromPtr(z.Id), nil
			}
		}
	}
	return "", fmt.Errorf("zone '%s' not found in huaweicloud", domainName)
}

func (m *huaweicloudDNSManager) ListZones(_ context.Context, req *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	zones := make([]dnsmgr.DNSZone, 0)
	offset := int32(0)
	const limit = int32(500)
	for {
		r := &hwmodel.ListPublicZonesRequest{
			Limit:  lo.ToPtr(limit),
			Offset: lo.ToPtr(offset),
		}
		if req.Keyword != "" {
			r.Name = lo.ToPtr(req.Keyword)
		}
		resp, err := m.client.ListPublicZones(r)
		if err != nil {
			return nil, err
		}
		if resp.Zones == nil || len(*resp.Zones) == 0 {
			break
		}
		for _, z := range *resp.Zones {
			zones = append(zones, dnsmgr.DNSZone{
				Id:          lo.FromPtr(z.Id),
				Name:        dnsmgr.NormalizeDomain(lo.FromPtr(z.Name)),
				Status:      lo.FromPtr(z.Status),
				RecordCount: int(lo.FromPtr(z.RecordNum)),
			})
		}
		if len(*resp.Zones) < int(limit) {
			break
		}
		offset += limit
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *huaweicloudDNSManager) ListRecords(_ context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	zoneID, err := m.resolveZoneID(req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0)
	offset := int32(0)
	const limit = int32(500)
	for {
		r := &hwmodel.ListRecordSetsByZoneRequest{
			ZoneId: zoneID,
			Limit:  lo.ToPtr(limit),
			Offset: lo.ToPtr(offset),
		}
		if req.Type != "" {
			r.Type = lo.ToPtr(req.Type)
		}
		resp, err := m.client.ListRecordSetsByZone(r)
		if err != nil {
			return nil, err
		}
		if resp.Recordsets == nil || len(*resp.Recordsets) == 0 {
			break
		}
		for _, rs := range *resp.Recordsets {
			vals := lo.FromPtr(rs.Records)
			val := strings.Join(vals, "\n")
			fullName := dnsmgr.NormalizeDomain(lo.FromPtr(rs.Name))
			records = append(records, dnsmgr.DNSRecord{
				Id:       lo.FromPtr(rs.Id),
				ZoneId:   zoneID,
				Domain:   req.Domain,
				Name:     dnsmgr.ToRelativeName(fullName, req.Domain),
				FullName: fullName,
				Type:     lo.FromPtr(rs.Type),
				Value:    val,
				TTL:      int(lo.FromPtr(rs.Ttl)),
				Remark:   lo.FromPtr(rs.Description),
			})
		}
		if len(*resp.Recordsets) < int(limit) {
			break
		}
		offset += limit
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func splitRecordValues(recType, val string) []string {
	lines := strings.Split(val, "\n")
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
		return []string{val}
	}
	return out
}

func (m *huaweicloudDNSManager) CreateRecord(_ context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	zoneID, err := m.resolveZoneID(req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	ttl := int32(dnsmgr.DefaultTTL(req.TTL, 300))
	fqdn := dnsmgr.ToFQDN(req.Name, req.Domain)
	vals := splitRecordValues(req.Type, req.Value)
	resp, err := m.client.CreateRecordSet(&hwmodel.CreateRecordSetRequest{
		ZoneId: zoneID,
		Body: &hwmodel.CreateRecordSetRequestBody{
			Name:        fqdn,
			Type:        req.Type,
			Records:     vals,
			Ttl:         lo.ToPtr(ttl),
			Description: lo.Ternary(req.Remark != "", lo.ToPtr(req.Remark), nil),
		},
	})
	if err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       lo.FromPtr(resp.Id),
		ZoneId:   zoneID,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    strings.Join(vals, "\n"),
		TTL:      int(ttl),
		Remark:   req.Remark,
	}, nil
}

func (m *huaweicloudDNSManager) UpdateRecord(_ context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	zoneID, err := m.resolveZoneID(req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	ttl := int32(dnsmgr.DefaultTTL(req.TTL, 300))
	fqdn := dnsmgr.ToFQDN(req.Name, req.Domain)
	vals := splitRecordValues(req.Type, req.Value)
	_, err = m.client.UpdateRecordSet(&hwmodel.UpdateRecordSetRequest{
		ZoneId:      zoneID,
		RecordsetId: req.RecordId,
		Body: &hwmodel.UpdateRecordSetReq{
			Name:        lo.ToPtr(fqdn),
			Type:        lo.ToPtr(req.Type),
			Records:     &vals,
			Ttl:         lo.ToPtr(ttl),
			Description: lo.ToPtr(req.Remark),
		},
	})
	if err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       req.RecordId,
		ZoneId:   zoneID,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    strings.Join(vals, "\n"),
		TTL:      int(ttl),
		Remark:   req.Remark,
	}, nil
}

func (m *huaweicloudDNSManager) DeleteRecord(_ context.Context, req *dnsmgr.DeleteRecordRequest) error {
	zoneID, err := m.resolveZoneID(req.ZoneId, req.Domain)
	if err != nil {
		return err
	}
	_, err = m.client.DeleteRecordSet(&hwmodel.DeleteRecordSetRequest{
		ZoneId:      zoneID,
		RecordsetId: req.RecordId,
	})
	return err
}
