package providers

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"golang.org/x/text/encoding/simplifiedchinese"
	"golang.org/x/text/transform"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeWestcn,
		dnsmgr.ProviderCapabilities{
			CanListZones: true,
			SupportsLine: true,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForWestcn{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return newWestcnLikeManager("https://api.west.cn/api/v2", creds.Username, creds.ApiPassword), nil
		},
	)
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderType35cn,
		dnsmgr.ProviderCapabilities{
			CanListZones: true,
			SupportsLine: true,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigFor35cn{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return newWestcnLikeManager("https://api.35.cn/api/v2", creds.Username, creds.ApiPassword), nil
		},
	)
}

type westcnDNSManager struct {
	baseURL  string
	username string
	password string
	client   *http.Client
}

func newWestcnLikeManager(baseURL, username, password string) *westcnDNSManager {
	return &westcnDNSManager{
		baseURL:  baseURL,
		username: username,
		password: password,
		client:   dnsmgr.NewHTTPClient(false),
	}
}

func (m *westcnDNSManager) doGet(ctx context.Context, q url.Values, out any) error {
	m.authParams(q)
	status, raw, err := dnsmgr.DoHTTPRequest(ctx, m.client, http.MethodGet, m.baseURL+"/domain/?"+q.Encode(), nil, nil)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("westcn HTTP %d: %s", status, string(raw))
	}
	return json.NewDecoder(transform.NewReader(bytes.NewReader(raw), simplifiedchinese.GBK.NewDecoder())).Decode(out)
}

func (m *westcnDNSManager) authParams(q url.Values) url.Values {
	ts := strconv.FormatInt(time.Now().UnixMilli(), 10)
	sum := md5.Sum([]byte(m.username + m.password + ts))
	q.Set("username", m.username)
	q.Set("time", ts)
	q.Set("token", hex.EncodeToString(sum[:]))
	return q
}

func (m *westcnDNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	q := m.authParams(url.Values{})
	q.Set("act", "getdomains")
	q.Set("limit", "100")
	var resp struct {
		Result int    `json:"result"`
		Msg    string `json:"msg"`
		Data   struct {
			Items []struct {
				Domain string `json:"domain"`
			} `json:"items"`
		} `json:"data"`
	}
	if err := m.doGet(ctx, q, &resp); err != nil {
		return nil, err
	}
	if resp.Result != 200 {
		return nil, fmt.Errorf("westcn api error %d: %s", resp.Result, resp.Msg)
	}
	zones := make([]dnsmgr.DNSZone, 0, len(resp.Data.Items))
	for _, it := range resp.Data.Items {
		zones = append(zones, dnsmgr.DNSZone{Id: it.Domain, Name: it.Domain})
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *westcnDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	q := m.authParams(url.Values{})
	q.Set("act", "getdnsrecord")
	q.Set("domain", req.Domain)
	q.Set("limit", "1000")
	var resp struct {
		Result int    `json:"result"`
		Msg    string `json:"msg"`
		Data   struct {
			Items []struct {
				ID    int    `json:"id"`
				Item  string `json:"item"`
				Type  string `json:"type"`
				Value string `json:"value"`
				TTL   int    `json:"ttl"`
				Level int    `json:"level"`
				Line  string `json:"line"`
				Pause int    `json:"pause"`
			} `json:"items"`
		} `json:"data"`
	}
	if err := m.doGet(ctx, q, &resp); err != nil {
		return nil, err
	}
	if resp.Result != 200 {
		return nil, fmt.Errorf("westcn api error %d: %s", resp.Result, resp.Msg)
	}
	records := make([]dnsmgr.DNSRecord, 0, len(resp.Data.Items))
	for _, it := range resp.Data.Items {
		records = append(records, dnsmgr.DNSRecord{
			Id:       strconv.Itoa(it.ID),
			Domain:   req.Domain,
			Name:     it.Item,
			FullName: dnsmgr.ToFullName(it.Item, req.Domain),
			Type:     it.Type,
			Value:    it.Value,
			TTL:      it.TTL,
			Priority: it.Level,
			Line:     it.Line,
			Enabled:  dnsmgr.BoolPtr(it.Pause == 0),
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *westcnDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 600)
	q := m.authParams(url.Values{})
	q.Set("act", "adddnsrecord")
	q.Set("domain", req.Domain)
	q.Set("host", req.Name)
	q.Set("type", req.Type)
	q.Set("value", req.Value)
	q.Set("ttl", strconv.Itoa(ttl))
	if req.Line != "" {
		q.Set("line", req.Line)
	}
	if req.Priority > 0 {
		q.Set("level", strconv.Itoa(req.Priority))
	}
	var resp struct {
		Result int    `json:"result"`
		Msg    string `json:"msg"`
		Data   struct {
			ID int `json:"id"`
		} `json:"data"`
	}
	if err := m.doGet(ctx, q, &resp); err != nil {
		return nil, err
	}
	if resp.Result != 200 {
		return nil, fmt.Errorf("westcn api error %d: %s", resp.Result, resp.Msg)
	}
	return &dnsmgr.DNSRecord{
		Id:       strconv.Itoa(resp.Data.ID),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
		Priority: req.Priority,
		Line:     req.Line,
		Enabled:  dnsmgr.BoolPtr(true),
	}, nil
}

func (m *westcnDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 600)
	q := m.authParams(url.Values{})
	q.Set("act", "moddnsrecord")
	q.Set("domain", req.Domain)
	q.Set("id", req.RecordId)
	q.Set("host", req.Name)
	q.Set("type", req.Type)
	q.Set("value", req.Value)
	q.Set("ttl", strconv.Itoa(ttl))
	if req.Line != "" {
		q.Set("line", req.Line)
	}
	if req.Priority > 0 {
		q.Set("level", strconv.Itoa(req.Priority))
	}
	var resp struct {
		Result int    `json:"result"`
		Msg    string `json:"msg"`
	}
	if err := m.doGet(ctx, q, &resp); err != nil {
		return nil, err
	}
	if resp.Result != 200 {
		return nil, fmt.Errorf("westcn api error %d: %s", resp.Result, resp.Msg)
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
		Line:     req.Line,
	}, nil
}

func (m *westcnDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	q := m.authParams(url.Values{})
	q.Set("act", "deldnsrecord")
	q.Set("domain", req.Domain)
	q.Set("id", req.RecordId)
	var resp struct {
		Result int    `json:"result"`
		Msg    string `json:"msg"`
	}
	if err := m.doGet(ctx, q, &resp); err != nil {
		return err
	}
	if resp.Result != 200 {
		return fmt.Errorf("westcn api error %d: %s", resp.Result, resp.Msg)
	}
	return nil
}
