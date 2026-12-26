package providers

import (
	"context"
	"fmt"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/cloud"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/to"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/resourcemanager/dns/armdns"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeAzure,
		dnsmgr.ProviderCapabilities{
			CanListZones: true,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForAzure{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			envCfg := cloud.AzurePublic
			switch strings.ToLower(creds.CloudName) {
			case "china", "azurechinacloud":
				envCfg = cloud.AzureChina
			case "usgovernment", "azureusgovernment":
				envCfg = cloud.AzureGovernment
			}
			cred, err := azidentity.NewClientSecretCredential(creds.TenantId, creds.ClientId, creds.ClientSecret, &azidentity.ClientSecretCredentialOptions{
				ClientOptions: azcore.ClientOptions{Cloud: envCfg},
			})
			if err != nil {
				return nil, err
			}
			clientFactory, err := armdns.NewClientFactory(creds.SubscriptionId, cred, nil)
			if err != nil {
				return nil, err
			}
			return &azureDNSManager{
				zonesClient:   clientFactory.NewZonesClient(),
				recordsClient: clientFactory.NewRecordSetsClient(),
				resourceGroup: creds.ResourceGroupName,
			}, nil
		},
	)
}

type azureDNSManager struct {
	zonesClient   *armdns.ZonesClient
	recordsClient *armdns.RecordSetsClient
	resourceGroup string
}

func (m *azureDNSManager) resolveResourceGroup(ctx context.Context, domainName string) (string, error) {
	if m.resourceGroup != "" {
		return m.resourceGroup, nil
	}
	pager := m.zonesClient.NewListPager(nil)
	target := dnsmgr.NormalizeDomain(domainName)
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return "", err
		}
		for _, z := range page.Value {
			if z.Name != nil && dnsmgr.NormalizeDomain(*z.Name) == target && z.ID != nil {
				return extractAzureResourceGroup(*z.ID), nil
			}
		}
	}
	return "", fmt.Errorf("zone '%s' not found in azure dns", domainName)
}

func extractAzureResourceGroup(id string) string {
	parts := strings.Split(id, "/")
	for i := 0; i < len(parts)-1; i++ {
		if strings.EqualFold(parts[i], "resourceGroups") {
			return parts[i+1]
		}
	}
	return ""
}

func (m *azureDNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	zones := make([]dnsmgr.DNSZone, 0)
	if m.resourceGroup != "" {
		pager := m.zonesClient.NewListByResourceGroupPager(m.resourceGroup, nil)
		for pager.More() {
			page, err := pager.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, z := range page.Value {
				rc := 0
				if z.Properties != nil && z.Properties.NumberOfRecordSets != nil {
					rc = int(*z.Properties.NumberOfRecordSets)
				}
				zones = append(zones, dnsmgr.DNSZone{
					Id:          toString(z.Name),
					Name:        toString(z.Name),
					RecordCount: rc,
				})
			}
		}
	} else {
		pager := m.zonesClient.NewListPager(nil)
		for pager.More() {
			page, err := pager.NextPage(ctx)
			if err != nil {
				return nil, err
			}
			for _, z := range page.Value {
				rc := 0
				if z.Properties != nil && z.Properties.NumberOfRecordSets != nil {
					rc = int(*z.Properties.NumberOfRecordSets)
				}
				zones = append(zones, dnsmgr.DNSZone{
					Id:          toString(z.Name),
					Name:        toString(z.Name),
					RecordCount: rc,
				})
			}
		}
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func toString(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func (m *azureDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	rg, err := m.resolveResourceGroup(ctx, req.Domain)
	if err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0)
	pager := m.recordsClient.NewListByDNSZonePager(rg, req.Domain, nil)
	for pager.More() {
		page, err := pager.NextPage(ctx)
		if err != nil {
			return nil, err
		}
		for _, rs := range page.Value {
			recType := ""
			if rs.Type != nil {
				parts := strings.Split(*rs.Type, "/")
				recType = parts[len(parts)-1]
			}
			name := toString(rs.Name)
			ttl := 0
			vals := []string{}
			if rs.Properties != nil {
				if rs.Properties.TTL != nil {
					ttl = int(*rs.Properties.TTL)
				}
				switch strings.ToUpper(recType) {
				case "A":
					for _, r := range rs.Properties.ARecords {
						vals = append(vals, toString(r.IPv4Address))
					}
				case "AAAA":
					for _, r := range rs.Properties.AaaaRecords {
						vals = append(vals, toString(r.IPv6Address))
					}
				case "CNAME":
					if rs.Properties.CnameRecord != nil {
						vals = append(vals, toString(rs.Properties.CnameRecord.Cname))
					}
				case "TXT":
					for _, r := range rs.Properties.TxtRecords {
						vals = append(vals, strings.Join(strSliceDeref(r.Value), ""))
					}
				case "MX":
					for _, r := range rs.Properties.MxRecords {
						vals = append(vals, fmt.Sprintf("%d %s", derefInt32(r.Preference), toString(r.Exchange)))
					}
				case "NS":
					for _, r := range rs.Properties.NsRecords {
						vals = append(vals, toString(r.Nsdname))
					}
				case "PTR":
					for _, r := range rs.Properties.PtrRecords {
						vals = append(vals, toString(r.Ptrdname))
					}
				}
			}
			records = append(records, dnsmgr.DNSRecord{
				Id:       dnsmgr.MakeSyntheticRecordID(name, recType, ""),
				Domain:   req.Domain,
				Name:     name,
				FullName: dnsmgr.ToFullName(name, req.Domain),
				Type:     recType,
				Value:    strings.Join(vals, "\n"),
				TTL:      ttl,
			})
		}
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func strSliceDeref(in []*string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		out = append(out, toString(s))
	}
	return out
}

func derefInt32(p *int32) int32 {
	if p == nil {
		return 0
	}
	return *p
}

func buildAzureRecordSet(recType, value string, ttl int64, priority int) (armdns.RecordType, armdns.RecordSet, error) {
	props := &armdns.RecordSetProperties{TTL: to.Ptr(ttl)}
	lines := strings.Split(value, "\n")
	clean := make([]string, 0, len(lines))
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l != "" {
			clean = append(clean, l)
		}
	}
	if len(clean) == 0 {
		clean = []string{value}
	}
	rt := strings.ToUpper(recType)
	switch rt {
	case "A":
		for _, v := range clean {
			props.ARecords = append(props.ARecords, &armdns.ARecord{IPv4Address: to.Ptr(v)})
		}
	case "AAAA":
		for _, v := range clean {
			props.AaaaRecords = append(props.AaaaRecords, &armdns.AaaaRecord{IPv6Address: to.Ptr(v)})
		}
	case "CNAME":
		props.CnameRecord = &armdns.CnameRecord{Cname: to.Ptr(clean[0])}
	case "TXT":
		for _, v := range clean {
			props.TxtRecords = append(props.TxtRecords, &armdns.TxtRecord{Value: []*string{to.Ptr(v)}})
		}
	case "MX":
		for _, v := range clean {
			pref := int32(priority)
			if pref == 0 {
				pref = 10
			}
			ex := v
			if fields := strings.Fields(v); len(fields) == 2 {
				fmt.Sscanf(fields[0], "%d", &pref)
				ex = fields[1]
			}
			props.MxRecords = append(props.MxRecords, &armdns.MxRecord{Preference: to.Ptr(pref), Exchange: to.Ptr(ex)})
		}
	case "NS":
		for _, v := range clean {
			props.NsRecords = append(props.NsRecords, &armdns.NsRecord{Nsdname: to.Ptr(v)})
		}
	case "PTR":
		for _, v := range clean {
			props.PtrRecords = append(props.PtrRecords, &armdns.PtrRecord{Ptrdname: to.Ptr(v)})
		}
	default:
		return "", armdns.RecordSet{}, fmt.Errorf("unsupported record type for azure dns: %s", recType)
	}
	return armdns.RecordType(rt), armdns.RecordSet{Properties: props}, nil
}

func (m *azureDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	rg, err := m.resolveResourceGroup(ctx, req.Domain)
	if err != nil {
		return nil, err
	}
	ttl := int64(dnsmgr.DefaultTTL(req.TTL, 300))
	rt, rs, err := buildAzureRecordSet(req.Type, req.Value, ttl, req.Priority)
	if err != nil {
		return nil, err
	}
	_, err = m.recordsClient.CreateOrUpdate(ctx, rg, req.Domain, req.Name, rt, rs, nil)
	if err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       dnsmgr.MakeSyntheticRecordID(req.Name, req.Type, ""),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      int(ttl),
	}, nil
}

func (m *azureDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	rg, err := m.resolveResourceGroup(ctx, req.Domain)
	if err != nil {
		return nil, err
	}
	if req.OldName != "" && req.OldType != "" && (req.OldName != req.Name || !strings.EqualFold(req.OldType, req.Type)) {
		_, _ = m.recordsClient.Delete(ctx, rg, req.Domain, req.OldName, armdns.RecordType(strings.ToUpper(req.OldType)), nil)
	}
	ttl := int64(dnsmgr.DefaultTTL(req.TTL, 300))
	rt, rs, err := buildAzureRecordSet(req.Type, req.Value, ttl, req.Priority)
	if err != nil {
		return nil, err
	}
	_, err = m.recordsClient.CreateOrUpdate(ctx, rg, req.Domain, req.Name, rt, rs, nil)
	if err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       dnsmgr.MakeSyntheticRecordID(req.Name, req.Type, ""),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      int(ttl),
	}, nil
}

func (m *azureDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	rg, err := m.resolveResourceGroup(ctx, req.Domain)
	if err != nil {
		return err
	}
	_, err = m.recordsClient.Delete(ctx, rg, req.Domain, req.Name, armdns.RecordType(strings.ToUpper(req.Type)), nil)
	return err
}
