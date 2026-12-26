package providers

import (
	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
)

func init() {
	const reason = "acme-dns 仅支持 ACME DNS-01 TXT 验证，不支持通用 DNS 记录管理"
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeACMEDNS,
		dnsmgr.ProviderCapabilities{
			Supported:         false,
			UnsupportedReason: reason,
		},
		func(_ *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			return &dnsmgr.UnsupportedDNSManager{
				Provider: string(domain.AccessProviderTypeACMEDNS),
				Reason:   reason,
			}, nil
		},
	)
}
