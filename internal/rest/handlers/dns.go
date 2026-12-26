package handlers

import (
	"context"

	"github.com/pocketbase/pocketbase/core"
	"github.com/pocketbase/pocketbase/tools/router"

	"github.com/certimate-go/certimate/internal/dnsmgr"
	"github.com/certimate-go/certimate/internal/domain/dtos"
	"github.com/certimate-go/certimate/internal/rest/resp"
)

type dnsService interface {
	ListProviders(ctx context.Context) map[string]dnsmgr.ProviderCapabilities
	ListZones(ctx context.Context, req *dtos.DNSListZonesReq) (*dnsmgr.ListZonesResult, error)
	ListRecords(ctx context.Context, req *dtos.DNSListRecordsReq) (*dnsmgr.ListRecordsResult, error)
	CreateRecord(ctx context.Context, req *dtos.DNSCreateRecordReq) (*dnsmgr.DNSRecord, error)
	UpdateRecord(ctx context.Context, req *dtos.DNSUpdateRecordReq) (*dnsmgr.DNSRecord, error)
	DeleteRecord(ctx context.Context, req *dtos.DNSDeleteRecordReq) error
}

type DNSHandler struct {
	service dnsService
}

func NewDNSHandler(router *router.RouterGroup[*core.RequestEvent], service dnsService) {
	handler := &DNSHandler{
		service: service,
	}

	group := router.Group("/dns")
	group.GET("/providers", handler.listProviders)
	group.POST("/zones/list", handler.listZones)
	group.POST("/records/list", handler.listRecords)
	group.POST("/records/create", handler.createRecord)
	group.POST("/records/update", handler.updateRecord)
	group.POST("/records/delete", handler.deleteRecord)
}

func (handler *DNSHandler) listProviders(e *core.RequestEvent) error {
	return resp.Ok(e, handler.service.ListProviders(e.Request.Context()))
}

func (handler *DNSHandler) listZones(e *core.RequestEvent) error {
	req := &dtos.DNSListZonesReq{}
	if err := e.BindBody(req); err != nil {
		return resp.Err(e, err)
	}

	res, err := handler.service.ListZones(e.Request.Context(), req)
	if err != nil {
		return resp.Err(e, err)
	}

	return resp.Ok(e, res)
}

func (handler *DNSHandler) listRecords(e *core.RequestEvent) error {
	req := &dtos.DNSListRecordsReq{}
	if err := e.BindBody(req); err != nil {
		return resp.Err(e, err)
	}

	res, err := handler.service.ListRecords(e.Request.Context(), req)
	if err != nil {
		return resp.Err(e, err)
	}

	return resp.Ok(e, res)
}

func (handler *DNSHandler) createRecord(e *core.RequestEvent) error {
	req := &dtos.DNSCreateRecordReq{}
	if err := e.BindBody(req); err != nil {
		return resp.Err(e, err)
	}

	res, err := handler.service.CreateRecord(e.Request.Context(), req)
	if err != nil {
		return resp.Err(e, err)
	}

	return resp.Ok(e, res)
}

func (handler *DNSHandler) updateRecord(e *core.RequestEvent) error {
	req := &dtos.DNSUpdateRecordReq{}
	if err := e.BindBody(req); err != nil {
		return resp.Err(e, err)
	}

	res, err := handler.service.UpdateRecord(e.Request.Context(), req)
	if err != nil {
		return resp.Err(e, err)
	}

	return resp.Ok(e, res)
}

func (handler *DNSHandler) deleteRecord(e *core.RequestEvent) error {
	req := &dtos.DNSDeleteRecordReq{}
	if err := e.BindBody(req); err != nil {
		return resp.Err(e, err)
	}

	if err := handler.service.DeleteRecord(e.Request.Context(), req); err != nil {
		return resp.Err(e, err)
	}

	return resp.Ok(e, struct{}{})
}
