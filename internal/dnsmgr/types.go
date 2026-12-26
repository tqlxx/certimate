package dnsmgr

import (
	"context"
	"fmt"
	"sync"

	"github.com/certimate-go/certimate/internal/domain"
)

type DNSZone struct {
	Id          string `json:"id"`
	Name        string `json:"name"`
	Status      string `json:"status,omitempty"`
	RecordCount int    `json:"recordCount,omitempty"`
}

type DNSRecord struct {
	Id       string `json:"id"`
	ZoneId   string `json:"zoneId,omitempty"`
	Domain   string `json:"domain"`
	Name     string `json:"name"`
	FullName string `json:"fullName"`
	Type     string `json:"type"`
	Value    string `json:"value"`
	TTL      int    `json:"ttl"`
	Priority int    `json:"priority,omitempty"`
	Weight   int    `json:"weight,omitempty"`
	Line     string `json:"line,omitempty"`
	Proxied  *bool  `json:"proxied,omitempty"`
	Enabled  *bool  `json:"enabled,omitempty"`
	Remark   string `json:"remark,omitempty"`
}

type ListZonesRequest struct {
	Keyword string `json:"keyword,omitempty"`
}

type ListZonesResult struct {
	Zones []DNSZone `json:"zones"`
}

type ListRecordsRequest struct {
	ZoneId  string `json:"zoneId,omitempty"`
	Domain  string `json:"domain"`
	Keyword string `json:"keyword,omitempty"`
	Type    string `json:"type,omitempty"`
}

type ListRecordsResult struct {
	Records []DNSRecord `json:"records"`
}

type CreateRecordRequest struct {
	ZoneId   string `json:"zoneId,omitempty"`
	Domain   string `json:"domain"`
	Name     string `json:"name"`
	Type     string `json:"type"`
	Value    string `json:"value"`
	TTL      int    `json:"ttl,omitempty"`
	Priority int    `json:"priority,omitempty"`
	Weight   int    `json:"weight,omitempty"`
	Line     string `json:"line,omitempty"`
	Proxied  *bool  `json:"proxied,omitempty"`
	Remark   string `json:"remark,omitempty"`
}

type UpdateRecordRequest struct {
	ZoneId      string `json:"zoneId,omitempty"`
	Domain      string `json:"domain"`
	RecordId    string `json:"recordId"`
	Name        string `json:"name"`
	Type        string `json:"type"`
	Value       string `json:"value"`
	TTL         int    `json:"ttl,omitempty"`
	Priority    int    `json:"priority,omitempty"`
	Weight      int    `json:"weight,omitempty"`
	Line        string `json:"line,omitempty"`
	Proxied     *bool  `json:"proxied,omitempty"`
	Enabled     *bool  `json:"enabled,omitempty"`
	Remark      string `json:"remark,omitempty"`
	OldName     string `json:"oldName,omitempty"`
	OldType     string `json:"oldType,omitempty"`
	OldValue    string `json:"oldValue,omitempty"`
	OldTTL      int    `json:"oldTTL,omitempty"`
	OldPriority int    `json:"oldPriority,omitempty"`
}

type DeleteRecordRequest struct {
	ZoneId   string `json:"zoneId,omitempty"`
	Domain   string `json:"domain"`
	RecordId string `json:"recordId"`
	Name     string `json:"name,omitempty"`
	Type     string `json:"type,omitempty"`
	Value    string `json:"value,omitempty"`
	TTL      int    `json:"ttl,omitempty"`
	Priority int    `json:"priority,omitempty"`
}

type ProviderCapabilities struct {
	CanListZones      bool   `json:"canListZones"`
	SupportsProxy     bool   `json:"supportsProxy"`
	SupportsLine      bool   `json:"supportsLine"`
	SupportsStatus    bool   `json:"supportsStatus"`
	SupportsRemark    bool   `json:"supportsRemark"`
	Supported         bool   `json:"supported"`
	UnsupportedReason string `json:"unsupportedReason,omitempty"`
}

type DNSManager interface {
	ListZones(ctx context.Context, req *ListZonesRequest) (*ListZonesResult, error)
	ListRecords(ctx context.Context, req *ListRecordsRequest) (*ListRecordsResult, error)
	CreateRecord(ctx context.Context, req *CreateRecordRequest) (*DNSRecord, error)
	UpdateRecord(ctx context.Context, req *UpdateRecordRequest) (*DNSRecord, error)
	DeleteRecord(ctx context.Context, req *DeleteRecordRequest) error
}

type ProviderFactoryOptions struct {
	ProviderAccessConfig map[string]any
}

type ProviderFactoryFunc func(options *ProviderFactoryOptions) (DNSManager, error)

type ProviderRegistration struct {
	Capabilities ProviderCapabilities
	Factory      ProviderFactoryFunc
}

type Registry struct {
	mu      sync.RWMutex
	entries map[domain.AccessProviderType]ProviderRegistration
}

func NewRegistry() *Registry {
	return &Registry{
		entries: make(map[domain.AccessProviderType]ProviderRegistration),
	}
}

func (r *Registry) Register(providerType domain.AccessProviderType, caps ProviderCapabilities, factory ProviderFactoryFunc) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.entries[providerType]; exists {
		return fmt.Errorf("dns provider '%v' already registered", providerType)
	}
	r.entries[providerType] = ProviderRegistration{
		Capabilities: caps,
		Factory:      factory,
	}
	return nil
}

func (r *Registry) MustRegister(providerType domain.AccessProviderType, caps ProviderCapabilities, factory ProviderFactoryFunc) {
	if err := r.Register(providerType, caps, factory); err != nil {
		panic(err)
	}
}

func (r *Registry) Get(providerType domain.AccessProviderType) (ProviderRegistration, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	entry, exists := r.entries[providerType]
	if !exists {
		return ProviderRegistration{}, fmt.Errorf("dns provider '%v' not registered", providerType)
	}
	return entry, nil
}

func (r *Registry) ListCapabilities() map[string]ProviderCapabilities {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make(map[string]ProviderCapabilities, len(r.entries))
	for k, v := range r.entries {
		out[string(k)] = v.Capabilities
	}
	return out
}

var Registries = NewRegistry()
