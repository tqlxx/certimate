package providers

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain"
	xmaps "github.com/certimate-go/certimate/pkg/utils/maps"
)

func init() {
	dnsmgr.Registries.MustRegister(
		domain.AccessProviderTypeNetcup,
		dnsmgr.ProviderCapabilities{
			CanListZones: false,
			Supported:    true,
		},
		func(options *dnsmgr.ProviderFactoryOptions) (dnsmgr.DNSManager, error) {
			creds := domain.AccessConfigForNetcup{}
			if err := xmaps.Populate(options.ProviderAccessConfig, &creds); err != nil {
				return nil, err
			}
			return &netcupDNSManager{
				customerNumber: creds.CustomerNumber,
				apiKey:         creds.ApiKey,
				apiPassword:    creds.ApiPassword,
				client:         dnsmgr.NewHTTPClient(false),
			}, nil
		},
	)
}

type netcupDNSManager struct {
	customerNumber string
	apiKey         string
	apiPassword    string
	client         *http.Client
}

const netcupBaseURL = "https://ccp.netcup.net/run/webservice/servers/endpoint.php?JSON"

func (m *netcupDNSManager) call(ctx context.Context, action string, params map[string]any, out any) error {
	var resp struct {
		Status       string          `json:"status"`
		LongMessage  string          `json:"longmessage"`
		ResponseData json.RawMessage `json:"responsedata"`
	}
	body := map[string]any{
		"action": action,
		"param":  params,
	}
	if err := dnsmgr.DoJSONRequest(ctx, m.client, http.MethodPost, netcupBaseURL, nil, body, &resp); err != nil {
		return err
	}
	if resp.Status != "success" {
		return fmt.Errorf("netcup %s error: %s", action, resp.LongMessage)
	}
	if out != nil && len(resp.ResponseData) > 0 {
		return json.Unmarshal(resp.ResponseData, out)
	}
	return nil
}

func (m *netcupDNSManager) withSession(ctx context.Context, fn func(sessionID string) error) error {
	var loginResp struct {
		APISessionID string `json:"apisessionid"`
	}
	if err := m.call(ctx, "login", map[string]any{
		"customernumber": m.customerNumber,
		"apikey":         m.apiKey,
		"apipassword":    m.apiPassword,
	}, &loginResp); err != nil {
		return err
	}
	defer func() {
		_ = m.call(ctx, "logout", map[string]any{
			"customernumber": m.customerNumber,
			"apikey":         m.apiKey,
			"apisessionid":   loginResp.APISessionID,
		}, nil)
	}()
	return fn(loginResp.APISessionID)
}

func (m *netcupDNSManager) ListZones(_ context.Context, _ *dnsmgr.ListZonesRequest) (*dnsmgr.ListZonesResult, error) {
	return &dnsmgr.ListZonesResult{Zones: []dnsmgr.DNSZone{}}, nil
}

func (m *netcupDNSManager) ListRecords(ctx context.Context, req *dnsmgr.ListRecordsRequest) (*dnsmgr.ListRecordsResult, error) {
	var records []dnsmgr.DNSRecord
	err := m.withSession(ctx, func(sid string) error {
		var data struct {
			DNSRecords []struct {
				ID          string `json:"id"`
				Hostname    string `json:"hostname"`
				Type        string `json:"type"`
				Priority    string `json:"priority"`
				Destination string `json:"destination"`
			} `json:"dnsrecords"`
		}
		if err := m.call(ctx, "infoDnsRecords", map[string]any{
			"domainname":     req.Domain,
			"customernumber": m.customerNumber,
			"apikey":         m.apiKey,
			"apisessionid":   sid,
		}, &data); err != nil {
			return err
		}
		for _, r := range data.DNSRecords {
			prio := 0
			fmt.Sscanf(r.Priority, "%d", &prio)
			records = append(records, dnsmgr.DNSRecord{
				Id:       r.ID,
				Domain:   req.Domain,
				Name:     r.Hostname,
				FullName: dnsmgr.ToFullName(r.Hostname, req.Domain),
				Type:     r.Type,
				Value:    r.Destination,
				Priority: prio,
			})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &dnsmgr.ListRecordsResult{Records: records}, nil
}

func (m *netcupDNSManager) CreateRecord(ctx context.Context, req *dnsmgr.CreateRecordRequest) (*dnsmgr.DNSRecord, error) {
	rec := map[string]any{
		"hostname":    req.Name,
		"type":        req.Type,
		"destination": req.Value,
	}
	if req.Priority > 0 {
		rec["priority"] = fmt.Sprintf("%d", req.Priority)
	}
	err := m.withSession(ctx, func(sid string) error {
		return m.call(ctx, "updateDnsRecords", map[string]any{
			"domainname":     req.Domain,
			"customernumber": m.customerNumber,
			"apikey":         m.apiKey,
			"apisessionid":   sid,
			"dnsrecordset":   map[string]any{"dnsrecords": []map[string]any{rec}},
		}, nil)
	})
	if err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       dnsmgr.MakeSyntheticRecordID(req.Name, req.Type, req.Value),
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		Priority: req.Priority,
	}, nil
}

func (m *netcupDNSManager) UpdateRecord(ctx context.Context, req *dnsmgr.UpdateRecordRequest) (*dnsmgr.DNSRecord, error) {
	rec := map[string]any{
		"id":          req.RecordId,
		"hostname":    req.Name,
		"type":        req.Type,
		"destination": req.Value,
	}
	if req.Priority > 0 {
		rec["priority"] = fmt.Sprintf("%d", req.Priority)
	}
	err := m.withSession(ctx, func(sid string) error {
		return m.call(ctx, "updateDnsRecords", map[string]any{
			"domainname":     req.Domain,
			"customernumber": m.customerNumber,
			"apikey":         m.apiKey,
			"apisessionid":   sid,
			"dnsrecordset":   map[string]any{"dnsrecords": []map[string]any{rec}},
		}, nil)
	})
	if err != nil {
		return nil, err
	}
	return &dnsmgr.DNSRecord{
		Id:       req.RecordId,
		Domain:   req.Domain,
		Name:     req.Name,
		FullName: dnsmgr.ToFullName(req.Name, req.Domain),
		Type:     req.Type,
		Value:    req.Value,
		Priority: req.Priority,
	}, nil
}

func (m *netcupDNSManager) DeleteRecord(ctx context.Context, req *dnsmgr.DeleteRecordRequest) error {
	rec := map[string]any{
		"id":           req.RecordId,
		"hostname":     req.Name,
		"type":         req.Type,
		"destination":  req.Value,
		"deleterecord": true,
	}
	return m.withSession(ctx, func(sid string) error {
		return m.call(ctx, "updateDnsRecords", map[string]any{
			"domainname":     req.Domain,
			"customernumber": m.customerNumber,
			"apikey":         m.apiKey,
			"apisessionid":   sid,
			"dnsrecordset":   map[string]any{"dnsrecords": []map[string]any{rec}},
		}, nil)
	})
}
