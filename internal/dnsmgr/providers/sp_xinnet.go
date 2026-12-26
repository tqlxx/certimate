package providers

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeXinnet,
		dnsmgr.ProviderCapabilities{
			CanListZones: false,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForXinnet{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &xinnetDNSManager{
				agentId:  creds.AgentId,
				password: creds.ApiPassword,
				client:   dnsmgr.NewHTTPClient(false),
			}, nil
		},
	)
}

type xinnetDNSManager struct {
	agentId  string
	password string
	client   *http.Client
}

const xinnetBaseURL = "https://apiv2.xinnet.com"

func (m *xinnetDNSManager) do(ctx context.Context, path string, payload any, out any) error {
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	ts := time.Now().UTC().Format("20060102T150405Z")
	stringToSign := "HMAC-SHA256\n" + ts + "\nPOST\n" + path + "\n" + string(b)
	mac := hmac.New(sha256.New, []byte(m.password))
	mac.Write([]byte(stringToSign))
	sig := hex.EncodeToString(mac.Sum(nil))
	hdrs := map[string]string{
		"Content-Type":  "application/json",
		"Accept":        "application/json",
		"Timestamp":     ts,
		"Authorization": fmt.Sprintf("HMAC-SHA256 Access=%s, Signature=%s", m.agentId, sig),
	}
	status, data, err := dnsmgr.DoHTTPRequest(ctx, m.client, http.MethodPost, xinnetBaseURL+path, hdrs, bytes.NewReader(b))
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("xinnet HTTP %d: %s", status, string(data))
	}
	var wrap struct {
		Code      string          `json:"code"`
		Message   string          `json:"message"`
		RequestID string          `json:"requestId"`
		Data      json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(data, &wrap); err != nil {
		return err
	}
	if wrap.Code != "0" {
		return fmt.Errorf("xinnet api error %s: %s (%s)", wrap.Code, wrap.Message, wrap.RequestID)
	}
	if out != nil && len(wrap.Data) > 0 {
		return json.Unmarshal(wrap.Data, out)
	}
	return nil
}

func (m *xinnetDNSManager) ListZones(_ context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	return &dnsmgr.ListZonesResult{Zones: []dnsmgr.DNSZone{}}, nil
}

func (m *xinnetDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	var data []struct {
		RecordID int64  `json:"recordId"`
		Host     string `json:"host"`
		Type     string `json:"type"`
		Value    string `json:"value"`
		TTL      int    `json:"ttl"`
		Priority int    `json:"priority"`
		Line     string `json:"line"`
		Remark   string `json:"remark"`
	}
	if err := m.do(ctx, "/api/dns/list/", map[string]any{"domainName": req.Domain}, &data); err != nil {
		return nil, err
	}
	records := make([]dnsmgr.DNSRecord, 0, len(data))
	for _, r := range data {
		records = append(records, dnsmgr.DNSRecord{
			Id:       strconv.FormatInt(r.RecordID, 10),
			Domain:   req.Domain,
			Name:     r.Host,
			FullName: dnsmgr.ToFullName(r.Host, req.Domain),
			Type:     r.Type,
			Value:    r.Value,
			TTL:      r.TTL,
			Priority: r.Priority,
			Line:     r.Line,
			Remark:   r.Remark,
		})
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *xinnetDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	ttl := dnsmgr.DefaultTTL(req.TTL, 600)
	payload := map[string]any{
		"domainName": req.Domain,
		"host":       req.Name,
		"type":       req.Type,
		"value":      req.Value,
		"ttl":        ttl,
	}
	if req.Priority > 0 {
		payload["priority"] = req.Priority
	}
	var id int64
	if err := m.do(ctx, "/api/dns/create/", payload, &id); err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       strconv.FormatInt(id, 10),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		TTL:      ttl,
		Priority: req.Priority,
	}, nil
}

func (m *xinnetDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	rid, err := strconv.ParseInt(req.RecordId, 10, 64)
	if err != nil {
		return nil, fmt.Errorf("invalid xinnet recordId: %w", err)
	}
	ttl := dnsmgr.DefaultTTL(req.TTL, 600)
	payload := map[string]any{
		"domainName": req.Domain,
		"recordId":   rid,
		"host":       req.Name,
		"type":       req.Type,
		"value":      req.Value,
		"ttl":        ttl,
	}
	if req.Priority > 0 {
		payload["priority"] = req.Priority
	}
	if err := m.do(ctx, "/api/dns/update/", payload, nil); err != nil {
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

func (m *xinnetDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	rid, err := strconv.ParseInt(req.RecordId, 10, 64)
	if err != nil {
		return fmt.Errorf("invalid xinnet recordId: %w", err)
	}
	return m.do(ctx, "/api/dns/delete/", map[string]any{
		"domainName": req.Domain,
		"recordId":   rid,
	}, nil)
}
