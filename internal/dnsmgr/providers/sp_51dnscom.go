package providers

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderType51DNScom,
		dnsmgr.ProviderCapabilities{
			CanListZones:   true,
			SupportsRemark: true,
			Supported:      true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigFor51DNScom{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &dns51DNSManager{
				apiKey:    creds.ApiKey,
				apiSecret: creds.ApiSecret,
				client:    dnsmgr.NewHTTPClient(false),
			}, nil
		},
	)
}

type dns51DNSManager struct {
	apiKey    string
	apiSecret string
	client    *http.Client
}

const dns51BaseURL = "https://www.51dns.com/api/"

func (m *dns51DNSManager) signedPost(ctx context.Context, path string, params url.Values, out any) error {
	params.Set("apiKey", m.apiKey)
	params.Set("timestamp", strconv.FormatInt(time.Now().UTC().Unix(), 10))
	unesc, _ := url.QueryUnescape(params.Encode())
	sum := md5.Sum([]byte(unesc + m.apiSecret))
	params.Set("hash", hex.EncodeToString(sum[:]))

	payload := make(map[string]any, len(params))
	for k, v := range params {
		if len(v) > 0 {
			payload[k] = v[0]
		}
	}
	var wrap struct {
		Code    int             `json:"code"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPost, dns51BaseURL+path, nil, payload, &wrap); err != nil {
		return err
	}
	if wrap.Code != 0 {
		return fmt.Errorf("51dns api error %d: %s", wrap.Code, wrap.Message)
	}
	if out != nil && len(wrap.Data) > 0 {
		return json.Unmarshal(wrap.Data, out)
	}
	return nil
}

func (m *dns51DNSManager) resolveDomainID(ctx context.Context, zoneId, domainName string) (int64, error) {
	if zoneId != "" {
		if id, err := strconv.ParseInt(zoneId, 10, 64); err == nil {
			return id, nil
		}
	}
	res, err := m.ListZones(ctx, &dnsmgr.ListZonesRequest{})
	if err != nil {
		return 0, err
	}
	target := dnsmgr.NormalizeDomain(domainName)
	for _, z := range res.Zones {
		if dnsmgr.NormalizeDomain(z.Name) == target {
			return strconv.ParseInt(z.Id, 10, 64)
		}
	}
	return 0, fmt.Errorf("domain '%s' not found in 51dns", domainName)
}

func (m *dns51DNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	zones := make([]dnsmgr.DNSZone, 0)
	page := 1
	for {
		q := url.Values{}
		q.Set("page", strconv.Itoa(page))
		q.Set("pageSize", "100")
		var data struct {
			Data []struct {
				DomainID int64  `json:"domainID"`
				Domain   string `json:"domains"`
			} `json:"data"`
			PageCount int `json:"pageCount"`
		}
		if err := m.signedPost(ctx, "domain/list", q, &data); err != nil {
			return nil, err
		}
		for _, d := range data.Data {
			zones = append(zones, dnsmgr.DNSZone{Id: strconv.FormatInt(d.DomainID, 10), Name: d.Domain})
		}
		if page >= data.PageCount || len(data.Data) == 0 {
			break
		}
		page++
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *dns51DNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	domainID, err := m.resolveDomainID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0)
	page := 1
	for {
		q := url.Values{}
		q.Set("domainID", strconv.FormatInt(domainID, 10))
		q.Set("page", strconv.Itoa(page))
		q.Set("pageSize", "100")
		var data struct {
			Data []struct {
				RecordID int64  `json:"recordID"`
				Host     string `json:"host"`
				Type     string `json:"type"`
				Value    string `json:"value"`
				TTL      int    `json:"ttl"`
				MX       int    `json:"mx"`
				State    int    `json:"state"`
				Remark   string `json:"remark"`
			} `json:"data"`
			PageCount int `json:"pageCount"`
		}
		if err := m.signedPost(ctx, "record/list", q, &data); err != nil {
			return nil, err
		}
		for _, r := range data.Data {
			records = append(records, dnsmgr.DNSRecord{
				Id:       strconv.FormatInt(r.RecordID, 10),
				ZoneId:   strconv.FormatInt(domainID, 10),
				Domain:   req.Domain,
				Name:     r.Host,
				FullName: dnsmgr.ToFullName(r.Host, req.Domain),
				Type:     r.Type,
				Value:    r.Value,
				TTL:      r.TTL,
				Priority: r.MX,
				Enabled:  dnsmgr.BoolPtr(r.State == 1),
				Remark:   r.Remark,
			})
		}
		if page >= data.PageCount || len(data.Data) == 0 {
			break
		}
		page++
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *dns51DNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	domainID, err := m.resolveDomainID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 600)
	q := url.Values{}
	q.Set("domainID", strconv.FormatInt(domainID, 10))
	q.Set("host", req.Name)
	q.Set("type", req.Type)
	q.Set("value", req.Value)
	q.Set("ttl", strconv.Itoa(ttl))
	if req.Priority > 0 {
		q.Set("mx", strconv.Itoa(req.Priority))
	}
	if req.Remark != "" {
		q.Set("remark", req.Remark)
	}
	var data struct {
		RecordID int64 `json:"recordID"`
	}
	if err := m.signedPost(ctx, "record/create", q, &data); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       strconv.FormatInt(data.RecordID, 10),
		ZoneId:   strconv.FormatInt(domainID, 10),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
		Priority: req.Priority,
		Remark:   req.Remark,
	}, nil
}

func (m *dns51DNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	domainID, err := m.resolveDomainID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return nil, err
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 600)
	q := url.Values{}
	q.Set("domainID", strconv.FormatInt(domainID, 10))
	q.Set("recordID", req.RecordId)
	q.Set("host", req.Name)
	q.Set("type", req.Type)
	q.Set("value", req.Value)
	q.Set("ttl", strconv.Itoa(ttl))
	if req.Priority > 0 {
		q.Set("mx", strconv.Itoa(req.Priority))
	}
	if req.Remark != "" {
		q.Set("remark", req.Remark)
	}
	if err := m.signedPost(ctx, "record/edit", q, nil); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       req.RecordId,
		ZoneId:   strconv.FormatInt(domainID, 10),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
		Priority: req.Priority,
		Remark:   req.Remark,
	}, nil
}

func (m *dns51DNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	domainID, err := m.resolveDomainID(ctx, req.ZoneId, req.Domain)
	if err != nil {
		return err
	}
	q := url.Values{}
	q.Set("domainID", strconv.FormatInt(domainID, 10))
	q.Set("recordID", req.RecordId)
	return m.signedPost(ctx, "record/remove", q, nil)
}
