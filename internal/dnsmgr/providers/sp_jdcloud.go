package providers

import (
	"context"
	"fmt"
	"strconv"

	"github.com/go-acme/jdcloud-sdk-go/core"
	jdapis "github.com/go-acme/jdcloud-sdk-go/services/domainservice/apis"
	jdclient "github.com/go-acme/jdcloud-sdk-go/services/domainservice/client"
	jdmodels "github.com/go-acme/jdcloud-sdk-go/services/domainservice/models"
	"github.com/samber/lo"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeJDCloud,
		dnsmgr.ProviderCapabilities{
			CanListZones: true,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForJDCloud{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			cred := core.NewCredentials(creds.AccessKeyId, creds.AccessKeySecret)
			return &jdcloudDNSManager{client: jdclient.NewDomainserviceClient(cred)}, nil
		},
	)
}

type jdcloudDNSManager struct {
	client *jdclient.DomainserviceClient
}

const jdcloudRegion = "cn-north-1"

func (m *jdcloudDNSManager) resolveDomainID(zoneId, domainName string) (string, error) {
	if zoneId != "" {
		return zoneId, nil
	}
	req := jdapis.NewDescribeDomainsRequest(jdcloudRegion, 1, 100)
	req.SetDomainName(domainName)
	resp, err := jdclient.DescribeDomains(m.client, req)
	if err != nil {
		return "", err
	}
	for _, d := range resp.Result.DataList {
		if dnsmgr.NormalizeDomain(d.DomainName) == dnsmgr.NormalizeDomain(domainName) {
			return strconv.Itoa(d.Id), nil
		}
	}
	return "", fmt.Errorf("zone '%s' not found in jdcloud", domainName)
}

func (m *jdcloudDNSManager) ListZones(_ context.Context, req *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	zones := make([]dnsmgr.DNSZone, 0)
	page := 1
	const pageSize = 100
	for {
		r := jdapis.NewDescribeDomainsRequest(jdcloudRegion, page, pageSize)
		if req.Keyword != "" {
			r.SetDomainName(req.Keyword)
		}
		resp, err := jdclient.DescribeDomains(m.client, r)
		if err != nil {
			return nil, err
		}
		for _, d := range resp.Result.DataList {
			zones = append(zones, dnsmgr.DNSZone{
				Id:   strconv.Itoa(d.Id),
				Name: d.DomainName,
			})
		}
		if len(zones) >= resp.Result.TotalCount || len(resp.Result.DataList) < pageSize {
			break
		}
		page++
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *jdcloudDNSManager) ListRecords(_ context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	domainID, err := m.resolveDomainID(req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0)
	page := 1
	const pageSize = 100
	for {
		r := jdapis.NewDescribeResourceRecordRequest(jdcloudRegion, domainID)
		r.SetPageNumber(page)
		r.SetPageSize(pageSize)
		resp, err := jdclient.DescribeResourceRecord(m.client, r)
		if err != nil {
			return nil, err
		}
		for _, rec := range resp.Result.DataList {
			line := ""
			if len(rec.ViewValue) > 0 {
				line = strconv.Itoa(rec.ViewValue[0])
			}
			records = append(records, dnsmgr.DNSRecord{
				Id:       strconv.Itoa(rec.Id),
				ZoneId:   domainID,
				Domain:   req.Domain,
				Name:     rec.HostRecord,
				FullName: dnsmgr.ToFullName(rec.HostRecord, req.Domain),
				Type:     rec.Type,
				Value:    rec.HostValue,
				TTL:      rec.Ttl,
				Priority: rec.MxPriority,
				Weight:   rec.Weight,
				Line:     line,
			})
		}
		if len(records) >= resp.Result.TotalCount || len(resp.Result.DataList) < pageSize {
			break
		}
		page++
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *jdcloudDNSManager) CreateRecord(_ context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	domainID, err := m.resolveDomainID(req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 600)
	rr := &jdmodels.AddRR{
		HostRecord: req.Name,
		HostValue:  req.Value,
		Type:       req.Type,
		Ttl:        ttl,
		ViewValue:  -1,
	}
	if req.Priority > 0 {
		rr.MxPriority = lo.ToPtr(req.Priority)
	}
	if req.Weight > 0 {
		rr.Weight = lo.ToPtr(req.Weight)
	}
	r := jdapis.NewCreateResourceRecordRequest(jdcloudRegion, domainID, rr)
	resp, err := jdclient.CreateResourceRecord(m.client, r)
	if err != nil {
		return nil, err
	}
	id := ""
	if resp.Result.DataList.Id != 0 {
		id = strconv.Itoa(resp.Result.DataList.Id)
	}
	return &dnsmgr.DNSRecord{
		Id:       id,
		ZoneId:   domainID,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
		Priority: req.Priority,
		Weight:   req.Weight,
	}, nil
}

func (m *jdcloudDNSManager) UpdateRecord(_ context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	domainID, err := m.resolveDomainID(req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 600)
	rr := &jdmodels.UpdateRR{
		DomainName: req.Domain,
		HostRecord: req.Name,
		HostValue:  req.Value,
		Type:       req.Type,
		Ttl:        ttl,
		ViewValue:  -1,
	}
	if req.Priority > 0 {
		rr.MxPriority = lo.ToPtr(req.Priority)
	}
	if req.Weight > 0 {
		rr.Weight = lo.ToPtr(req.Weight)
	}
	r := jdapis.NewModifyResourceRecordRequest(jdcloudRegion, domainID, req.RecordId, rr)
	if _, err := jdclient.ModifyResourceRecord(m.client, r); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       req.RecordId,
		ZoneId:   domainID,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
		Priority: req.Priority,
		Weight:   req.Weight,
	}, nil
}

func (m *jdcloudDNSManager) DeleteRecord(_ context.Context, req *dnsmgr.DeleteRecordRequest) error {
	domainID, err := m.resolveDomainID(req.ZoneId, req.Domain)
	if err != nil {
		return err
	}
	r := jdapis.NewDeleteResourceRecordRequest(jdcloudRegion, domainID, req.RecordId)
	_, err = jdclient.DeleteResourceRecord(m.client, r)
	return err
}
