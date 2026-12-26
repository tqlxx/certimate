package providers

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	qingcloudsdk "github.com/certimate-go/certimate/pkg/sdk3rd/qingcloud/dns"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeQingCloud,
		dnsmgr.ProviderCapabilities{
			CanListZones: true,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForQingCloud{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			client, err := qingcloudsdk.NewClient(qingcloudsdk.WithAkSk(creds.AccessKeyId, creds.SecretAccessKey))
			if err != nil {
				return nil, err
			}
			return &qingcloudDNSManager{
				sdk:        client,
				ak:         creds.AccessKeyId,
				sk:         creds.SecretAccessKey,
				httpClient: dnsmgr.NewHTTPClient(false),
			}, nil
		},
	)
}

type qingcloudDNSManager struct {
	sdk        *qingcloudsdk.Client
	ak         string
	sk         string
	httpClient *http.Client
}

func (m *qingcloudDNSManager) doSignedJSON(ctx context.Context, method, pathWithQuery string, payload any, out any) error {
	var body io.Reader
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	fullURL := "http://api.routewize.com" + pathWithQuery
	req, err := http.NewRequestWithContext(ctx, method, fullURL, body)
	if err != nil {
		return err
	}
	date := time.Now().UTC().Format(time.RFC1123)
	canon := req.URL.Path
	if req.URL.RawQuery != "" {
		values, _ := url.ParseQuery(req.URL.RawQuery)
		canon += "?" + values.Encode()
	}
	stringToSign := method + "\n" + date + "\n" + canon
	mac := hmac.New(sha256.New, []byte(m.sk))
	mac.Write([]byte(stringToSign))
	sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	req.Header.Set("Date", date)
	req.Header.Set("Authorization", fmt.Sprintf("QC-HMAC-SHA256 %s:%s", m.ak, sig))
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Content-Type", "application/json")

	resp, err := m.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("qingcloud HTTP %d: %s", resp.StatusCode, string(data))
	}
	if out != nil {
		if err := json.Unmarshal(data, out); err != nil {
			return err
		}
	}
	return nil
}

func (m *qingcloudDNSManager) ListZones(ctx context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	var resp struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Zones   []struct {
			ZoneId   any    `json:"zone_id"`
			ZoneName string `json:"zone_name"`
			Name     string `json:"name"`
		} `json:"zones"`
	}
	if err := m.doSignedJSON(ctx, http.MethodGet, "/v1/zone/?limit=100", nil, &resp); err != nil {
		return nil, err
	}
	if resp.Code != 0 {
		return nil, fmt.Errorf("qingcloud api error %d: %s", resp.Code, resp.Message)
	}
	zones := make([]dnsmgr.DNSZone, 0, len(resp.Zones))
	for _, z := range resp.Zones {
		name := z.ZoneName
		if name == "" {
			name = z.Name
		}
		zones = append(zones, dnsmgr.DNSZone{
			Id:   fmt.Sprintf("%v", z.ZoneId),
			Name: dnsmgr.NormalizeDomain(name),
		})
	}
	return &dnsmgr.ListZonesResult{Zones: zones}, nil
}

func (m *qingcloudDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	var resp struct {
		Code    int    `json:"code"`
		Message string `json:"message"`
		Records []struct {
			DomainRecordId int64  `json:"domain_record_id"`
			DomainName     string `json:"domain_name"`
			Type           string `json:"type"`
			Ttl            int    `json:"ttl"`
			Records        []struct {
				Weight int `json:"weight"`
				Values []struct {
					Value  string `json:"value"`
					Status int    `json:"status"`
				} `json:"value"`
			} `json:"records"`
		} `json:"records"`
	}
	q := url.Values{}
	q.Set("zone_name", dnsmgr.ToFQDN(req.Domain, req.Domain))
	q.Set("limit", "100")
	if err := m.doSignedJSON(ctx, http.MethodGet, "/v1/record/?"+q.Encode(), nil, &resp); err != nil {
		return nil, err
	}
	if resp.Code != 0 {
		return nil, fmt.Errorf("qingcloud api error %d: %s", resp.Code, resp.Message)
	}
	out := make([]dnsmgr.DNSRecord, 0)
	for _, r := range resp.Records {
		vals := make([]string, 0)
		for _, g := range r.Records {
			for _, v := range g.Values {
				vals = append(vals, v.Value)
			}
		}
		fullName := dnsmgr.NormalizeDomain(r.DomainName)
		out = append(out, dnsmgr.DNSRecord{
			Id:       strconv.FormatInt(r.DomainRecordId, 10),
			Domain:   req.Domain,
			Name:     dnsmgr.ToRelativeName(fullName, req.Domain),
			FullName: fullName,
			Type:     r.Type,
			Value:    strings.Join(vals, "\n"),
			TTL:      r.Ttl,
		})
	}
	return &dnsmgr.ListRecordsResult{Records: out}, nil
}

func (m *qingcloudDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	zoneName := dnsmgr.ToFQDN(req.Domain, req.Domain)
	fqdn := dnsmgr.ToFQDN(req.Name, req.Domain)
	ttl := int32(dnsmgr.DefaultTTL(req.TTL, 600))
	status := int32(1)
	zero := int32(0)
	one := int32(1)
	val := req.Value
	rType := req.Type
	resp, err := m.sdk.CreateRecordWithContext(ctx, &qingcloudsdk.CreateRecordRequest{
		ZoneName:   &zoneName,
		DomainName: &fqdn,
		ViewId:     &zero,
		Type:       &rType,
		Ttl:        &ttl,
		Mode:       &one,
		AutoMerge:  &one,
		Records: []*qingcloudsdk.CreateRecordRequestRecord{
			{
				Values: []*qingcloudsdk.CreateRecordRequestRecordValue{
					{Value: &val, Status: &status},
				},
				Weight: &zero,
			},
		},
	})
	if err != nil {
		return nil, err
	}
	id := ""
	if resp.DomainRecordId != nil {
		id = strconv.FormatInt(*resp.DomainRecordId, 10)
	}
	return &dnsmgr.DNSRecord{
		Id:       id,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      int(ttl),
	}, nil
}

func (m *qingcloudDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	if err := m.DeleteRecord(ctx, &dnsmgr.DeleteRecordRequest{
		Domain:   req.Domain,
		RecordId: req.RecordId,
	}); err != nil {
		return nil, err
	}
	return m.CreateRecord(ctx, &dnsmgr.CreateRecordRequest{
		Domain:   req.Domain,
		Name:     req.Name,
		Type:     req.Type,
		Value:    req.Value,
		TTL:      req.TTL,
		Priority: req.Priority,
	})
}

func (m *qingcloudDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	id, err := strconv.ParseInt(req.RecordId, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid qingcloud recordId: %w", err)
	}
	_, err = m.sdk.DeleteRecordWithContext(ctx, []*int64{&id})
	return err
}
