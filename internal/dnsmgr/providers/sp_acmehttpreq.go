package providers

import (
	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
)

func init() {
	const reason = "ACME HTTP Request 仅支持 ACME 验证回调，不支持通用 DNS 记录管理"
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeACMEHttpReq,
		dnsmgr.ProviderCapabilities{
			Supported:         false,
			UnsupportedReason: reason,
		},
		func(_ *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			return &dnsmgr.UnsupportedDNSManager{
				Provider: string(domain.AccessProviderTypeACMEHttpReq),
				Reason:   reason,
			}, nil
		},
	)
}
