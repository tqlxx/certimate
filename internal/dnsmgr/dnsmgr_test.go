package dnsmgr_test

import (
	"testing"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	_ "github.com/certimate-go/certimate/internal/dnsmgr/providers"
	"github.com/certimate-go/certimate/internal/domain"
)

func TestDomainHelpers(t *testing.T) {
	if got := dnsmgr.NormalizeDomain("  Example.COM. "); got != "example.com" {
		t.Fatalf("NormalizeDomain = %q", got)
	}
	if got := dnsmgr.ToRelativeName("www.example.com.", "example.com"); got != "www" {
		t.Fatalf("ToRelativeName = %q", got)
	}
	if got := dnsmgr.ToRelativeName("example.com.", "example.com"); got != "@" {
		t.Fatalf("ToRelativeName root = %q", got)
	}
	if got := dnsmgr.ToFullName("@", "example.com"); got != "example.com" {
		t.Fatalf("ToFullName root = %q", got)
	}
	if got := dnsmgr.ToFullName("api", "example.com"); got != "api.example.com" {
		t.Fatalf("ToFullName sub = %q", got)
	}
	if got := dnsmgr.ToFQDN("api", "example.com"); got != "api.example.com." {
		t.Fatalf("ToFQDN sub = %q", got)
	}
}

func TestFilterRecordsAndZones(t *testing.T) {
	zones := []dnsmgr.DNSZone{
		{Id: "1", Name: "alpha.com"},
		{Id: "2", Name: "beta.org"},
	}
	if got := dnsmgr.FilterZones(zones, "BETA"); len(got) != 1 || got[0].Name != "beta.org" {
		t.Fatalf("FilterZones unexpected: %+v", got)
	}

	records := []dnsmgr.DNSRecord{
		{Name: "www", FullName: "www.alpha.com", Type: "A", Value: "1.2.3.4"},
		{Name: "@", FullName: "alpha.com", Type: "TXT", Value: "hello"},
	}
	if got := dnsmgr.FilterRecords(records, "1.2.", "A"); len(got) != 1 || got[0].Name != "www" {
		t.Fatalf("FilterRecords unexpected: %+v", got)
	}
}

func TestAllDNSProvidersRegistered(t *testing.T) {
	allDNSProviders := []domain.AccessProviderType{
		domain.AccessProviderType35cn,
		domain.AccessProviderType51DNScom,
		domain.AccessProviderTypeACMEDNS,
		domain.AccessProviderTypeACMEHttpReq,
		domain.AccessProviderTypeAkamai,
		domain.AccessProviderTypeAliyun,
		domain.AccessProviderTypeAnyns,
		domain.AccessProviderTypeArvanCloud,
		domain.AccessProviderTypeAWS,
		domain.AccessProviderTypeAzure,
		domain.AccessProviderTypeBaiduCloud,
		domain.AccessProviderTypeBeget,
		domain.AccessProviderTypeBookMyName,
		domain.AccessProviderTypeBunny,
		domain.AccessProviderTypeBytePlus,
		domain.AccessProviderTypeCloudflare,
		domain.AccessProviderTypeClouDNS,
		domain.AccessProviderTypeCMCCCloud,
		domain.AccessProviderTypeConoHaVPS,
		domain.AccessProviderTypeConstellix,
		domain.AccessProviderTypeCPanel,
		domain.AccessProviderTypeCTCCCloud,
		domain.AccessProviderTypeDeSEC,
		domain.AccessProviderTypeDigitalOcean,
		domain.AccessProviderTypeDNSExit,
		domain.AccessProviderTypeDNSLA,
		domain.AccessProviderTypeDNSMadeEasy,
		domain.AccessProviderTypeDuckDNS,
		domain.AccessProviderTypeDynadot,
		domain.AccessProviderTypeDynu,
		domain.AccessProviderTypeDynv6,
		domain.AccessProviderTypeGandinet,
		domain.AccessProviderTypeGcore,
		domain.AccessProviderTypeGname,
		domain.AccessProviderTypeGoDaddy,
		domain.AccessProviderTypeGoogleCloud,
		domain.AccessProviderTypeHetzner,
		domain.AccessProviderTypeHostingde,
		domain.AccessProviderTypeHostinger,
		domain.AccessProviderTypeHuaweiCloud,
		domain.AccessProviderTypeInfomaniak,
		domain.AccessProviderTypeIONOS,
		domain.AccessProviderTypeJDCloud,
		domain.AccessProviderTypeLinode,
		domain.AccessProviderTypeLuaDNS,
		domain.AccessProviderTypeNamecheap,
		domain.AccessProviderTypeNameDotCom,
		domain.AccessProviderTypeNameSilo,
		domain.AccessProviderTypeNetcup,
		domain.AccessProviderTypeNetlify,
		domain.AccessProviderTypeNS1,
		domain.AccessProviderTypeOracleCloud,
		domain.AccessProviderTypeOVHcloud,
		domain.AccessProviderTypePorkbun,
		domain.AccessProviderTypePowerDNS,
		domain.AccessProviderTypeQingCloud,
		domain.AccessProviderTypeRainYun,
		domain.AccessProviderTypeRegru,
		domain.AccessProviderTypeRFC2136,
		domain.AccessProviderTypeRuCenter,
		domain.AccessProviderTypeSimplyCom,
		domain.AccessProviderTypeSpaceship,
		domain.AccessProviderTypeTechnitiumDNS,
		domain.AccessProviderTypeTencentCloud,
		domain.AccessProviderTypeTodayNIC,
		domain.AccessProviderTypeUCloud,
		domain.AccessProviderTypeVercel,
		domain.AccessProviderTypeVolcEngine,
		domain.AccessProviderTypeVultr,
		domain.AccessProviderTypeWestcn,
		domain.AccessProviderTypeXinnet,
		domain.AccessProviderTypeYandexCloud,
	}

	if len(allDNSProviders) != 72 {
		t.Fatalf("expected 72 DNS providers in test list, got %d", len(allDNSProviders))
	}

	for _, p := range allDNSProviders {
		if _, err := dnsmgr.Registries.Get(p); err != nil {
			t.Errorf("DNS provider %q is NOT registered: %v", p, err)
		}
	}

	caps := dnsmgr.Registries.ListCapabilities()
	if len(caps) != 72 {
		t.Fatalf("expected 72 registered capabilities, got %d", len(caps))
	}
}
