package providers

import (
	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
)

func init() {
	const reason = "AnyNS 当前授权为 ACME Token 模式（仅支持 /api/dns/acme/present & cleanup），不支持通用 DNS 记录管理"
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeAnyns,
		dnsmgr.ProviderCapabilities{
			Supported:         false,
			UnsupportedReason: reason,
		},
		func(_ *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			return &dnsmgr.UnsupportedDNSManager{
				Provider: string(domain.AccessProviderTypeAnyns),
				Reason:   reason,
			}, nil
		},
	)
}
