package dnsmgr

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/certimate-go/certimate/internal/app"
)

func NormalizeDomain(domain string) string {
	d := strings.TrimSpace(domain)
	d = strings.TrimSuffix(d, ".")
	return strings.ToLower(d)
}

func ToRelativeName(name, zone string) string {
	z := NormalizeDomain(zone)
	n := NormalizeDomain(name)
	if n == "" || n == "@" || n == z {
		return "@"
	}
	suffix := "." + z
	if z != "" && strings.HasSuffix(n, suffix) {
		rel := strings.TrimSuffix(n, suffix)
		if rel == "" {
			return "@"
		}
		return rel
	}
	return n
}

func ToFullName(name, zone string) string {
	z := NormalizeDomain(zone)
	n := NormalizeDomain(name)
	if n == "" || n == "@" || n == z {
		return z
	}
	suffix := "." + z
	if z != "" && strings.HasSuffix(n, suffix) {
		return n
	}
	if z == "" {
		return n
	}
	return n + "." + z
}

func ToFQDN(name, zone string) string {
	full := ToFullName(name, zone)
	if full == "" {
		return "."
	}
	return full + "."
}

func FilterZones(zones []DNSZone, keyword string) []DNSZone {
	kw := strings.ToLower(strings.TrimSpace(keyword))
	if kw == "" {
		return zones
	}
	out := make([]DNSZone, 0, len(zones))
	for _, z := range zones {
		if strings.Contains(strings.ToLower(z.Name), kw) || strings.Contains(strings.ToLower(z.Id), kw) {
			out = append(out, z)
		}
	}
	return out
}

func FilterRecords(records []DNSRecord, keyword, recordType string) []DNSRecord {
	kw := strings.ToLower(strings.TrimSpace(keyword))
	rt := strings.ToUpper(strings.TrimSpace(recordType))
	if kw == "" && rt == "" {
		return records
	}
	out := make([]DNSRecord, 0, len(records))
	for _, rec := range records {
		if rt != "" && strings.ToUpper(rec.Type) != rt {
			continue
		}
		if kw != "" {
			if !strings.Contains(strings.ToLower(rec.Name), kw) &&
				!strings.Contains(strings.ToLower(rec.FullName), kw) &&
				!strings.Contains(strings.ToLower(rec.Value), kw) &&
				!strings.Contains(strings.ToLower(rec.Remark), kw) {
				continue
			}
		}
		out = append(out, rec)
	}
	return out
}

func DefaultTTL(ttl, fallback int) int {
	if ttl > 0 {
		return ttl
	}
	if fallback > 0 {
		return fallback
	}
	return 600
}

func BoolPtr(v bool) *bool {
	return &v
}

func MakeSyntheticRecordID(name, recType, value string) string {
	return strings.TrimSpace(name) + "|" + strings.ToUpper(strings.TrimSpace(recType)) + "|" + value
}

func NewHTTPClient(allowInsecure bool) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if allowInsecure {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	}
	return &http.Client{
		Timeout:   30 * time.Second,
		Transport: tr,
	}
}

func DoHTTPRequest(ctx context.Context, client *http.Client, method, targetURL string, headers map[string]string, body io.Reader) (int, []byte, error) {
	if client == nil {
		client = NewHTTPClient(false)
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, body)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("User-Agent", app.AppUserAgent)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, data, nil
}

func DoJSONRequest(ctx context.Context, client *http.Client, method, targetURL string, headers map[string]string, payload any, out any) error {
	var body io.Reader
	hdrs := make(map[string]string, len(headers)+2)
	for k, v := range headers {
		hdrs[k] = v
	}
	if _, ok := hdrs["Accept"]; !ok {
		hdrs["Accept"] = "application/json"
	}
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
		if _, ok := hdrs["Content-Type"]; !ok {
			hdrs["Content-Type"] = "application/json"
		}
	}

	status, data, err := DoHTTPRequest(ctx, client, method, targetURL, hdrs, body)
	if err != nil {
		return err
	}
	if status < 200 || status >= 300 {
		msg := strings.TrimSpace(string(data))
		if len(msg) > 512 {
			msg = msg[:512]
		}
		return fmt.Errorf("HTTP %d: %s", status, msg)
	}
	if out != nil && len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, out); err != nil {
			return fmt.Errorf("failed to parse JSON response: %w (body: %s)", err, truncateStr(string(data), 256))
		}
	}
	return nil
}

func truncateStr(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

func UnsupportedManagerErr(provider, reason string) error {
	if reason == "" {
		return fmt.Errorf("dns provider '%s' does not support generic DNS record management", provider)
	}
	return fmt.Errorf("%s", reason)
}

type UnsupportedDNSManager struct {
	Provider string
	Reason   string
}

func (m *UnsupportedDNSManager) ListZones(_ context.Context, _ *ListZonesRequest) (*ListZonesResult, error) {
	return nil, UnsupportedManagerErr(m.Provider, m.Reason)
}

func (m *UnsupportedDNSManager) ListRecords(_ context.Context, _ *ListRecordsRequest) (*ListRecordsResult, error) {
	return nil, UnsupportedManagerErr(m.Provider, m.Reason)
}

func (m *UnsupportedDNSManager) CreateRecord(_ context.Context, _ *CreateRecordRequest) (*DNSRecord, error) {
	return nil, UnsupportedManagerErr(m.Provider, m.Reason)
}

func (m *UnsupportedDNSManager) UpdateRecord(_ context.Context, _ *UpdateRecordRequest) (*DNSRecord, error) {
	return nil, UnsupportedManagerErr(m.Provider, m.Reason)
}

func (m *UnsupportedDNSManager) DeleteRecord(_ context.Context, _ *DeleteRecordRequest) error {
	return UnsupportedManagerErr(m.Provider, m.Reason)
}
