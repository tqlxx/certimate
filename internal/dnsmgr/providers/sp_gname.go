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
	"strings"
	"time"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeGname,
		dnsmgr.ProviderCapabilities{
			CanListZones: false,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForGname{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &gnameDNSManager{
				appId:  creds.AppId,
				appKey: creds.AppKey,
				client: dnsmgr.NewHTTPClient(false),
			}, nil
		},
	)
}

type gnameDNSManager struct {
	appId  string
	appKey string
	client *http.Client
}

const gnameBaseURL = "https://api.gname.com"

func (m *gnameDNSManager) post(ctx context.Context, path string, values url.Values, out any) error {
	values.Set("appid", m.appId)
	values.Set("gntime", strconv.FormatInt(time.Now().UTC().Unix(), 10))
	sum := md5.Sum([]byte(values.Encode() + m.appKey))
	values.Set("gntoken", strings.ToUpper(hex.EncodeToString(sum[:])))

	status, body, err := dnsmgr.DoHTTPRequest(ctx, m.client, http.MethodPost, gnameBaseURL+path, map[string]string{
		"Content-Type": "application/x-www-form-urlencoded",
		"Accept":       "application/json",
	}, strings.NewReader(values.Encode()))
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("gname HTTP %d: %s", status, string(body))
	}
	var wrap struct {
		Code    int             `json:"code"`
		Message string          `json:"msg"`
		Data    json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &wrap); err != nil {
		return err
	}
	if wrap.Code != 1 {
		return fmt.Errorf("gname api error %d: %s", wrap.Code, wrap.Message)
	}
	if out != nil && len(wrap.Data) > 0 {
		return json.Unmarshal(wrap.Data, out)
	}
	return nil
}

func (m *gnameDNSManager) ListZones(_ context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	return &dnsmgr.ListZonesResult{Zones: []dnsmgr.DNSZone{}}, nil
}

func (m *gnameDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	v := url.Values{}
	v.Set("ym", req.Domain)
	v.Set("page", "1")
	v.Set("limit", "100")
	var data []struct {
		ID    int    `json:"id"`
		ZJ    string `json:"zj"`
		LX    string `json:"lx"`
		JLZ   string `json:"jlz"`
		TTL   int    `json:"ttl"`
		MX    int    `json:"mx"`
		ZT    int    `json:"zt"`
		BZ    string `json:"bz"`
	}
	if err := m.post(ctx, "/api/resolution/list", v, &data); err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0, len(data))
	for _, r := range data {
		records = append(records, dnsmgr.DNSRecord{
			Id:       strconv.Itoa(r.ID),
			Domain:   req.Domain,
			Name:     r.ZJ,
			FullName: dnsmgr.ToFullName(r.ZJ, req.Domain),
			Type:     r.LX,
			Value:    r.JLZ,
			TTL:      r.TTL,
			Priority: r.MX,
			Enabled:  dnsmgr.BoolPtr(r.ZT == 1),
			Remark:   r.BZ,
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *gnameDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 600)
	v := url.Values{}
	v.Set("ym", req.Domain)
	v.Set("zj", req.Name)
	v.Set("lx", req.Type)
	v.Set("jlz", req.Value)
	v.Set("ttl", strconv.Itoa(ttl))
	if req.Priority > 0 {
		v.Set("mx", strconv.Itoa(req.Priority))
	}
	var id int
	if err := m.post(ctx, "/api/resolution/add", v, &id); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       strconv.Itoa(id),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
		Priority: req.Priority,
	}, nil
}

func (m *gnameDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 600)
	v := url.Values{}
	v.Set("ym", req.Domain)
	v.Set("id", req.RecordId)
	v.Set("zj", req.Name)
	v.Set("lx", req.Type)
	v.Set("jlz", req.Value)
	v.Set("ttl", strconv.Itoa(ttl))
	if req.Priority > 0 {
		v.Set("mx", strconv.Itoa(req.Priority))
	}
	if err := m.post(ctx, "/api/resolution/edit", v, nil); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       req.RecordId,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
		Priority: req.Priority,
	}, nil
}

func (m *gnameDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	v := url.Values{}
	v.Set("ym", req.Domain)
	v.Set("id", req.RecordId)
	return m.post(ctx, "/api/resolution/delete", v, nil)
}
