package handlers

import (
	"context"
	"net/http"
	"net/url"

	"github.com/pocketbase/pocketbase/core"
	"github.com/pocketbase/pocketbase/tools/router"

	"github.com/certimate-go/certimate/internal/domain/dtos"
	"github.com/certimate-go/certimate/internal/rest/resp"
)

type authService interface {
	GetConfig(req *http.Request) *dtos.CasdoorConfigResp
	BuildAuthorizeURL(req *http.Request) (string, error)
	HandleCallback(ctx context.Context, code, state string) (string, error)
	ExchangeTicket(ticket string) (*dtos.CasdoorExchangeResp, error)
}

type AuthHandler struct {
	service authService
}

func NewAuthHandler(router *router.RouterGroup[*core.RequestEvent], service authService) {
	handler := &AuthHandler{
		service: service,
	}

	group := router.Group("/auth/casdoor")
	group.GET("/config", handler.config)
	group.GET("/login", handler.login)
	group.GET("/callback", handler.callback)
	group.POST("/exchange", handler.exchange)
}

func (handler *AuthHandler) config(e *core.RequestEvent) error {
	return resp.Ok(e, handler.service.GetConfig(e.Request))
}

func (handler *AuthHandler) login(e *core.RequestEvent) error {
	authorizeURL, err := handler.service.BuildAuthorizeURL(e.Request)
	if err != nil {
		return e.Redirect(http.StatusFound, "/#/login?local=1&casdoor_error="+url.QueryEscape(err.Error()))
	}
	return e.Redirect(http.StatusFound, authorizeURL)
}

func (handler *AuthHandler) callback(e *core.RequestEvent) error {
	q := e.Request.URL.Query()
	if errCode := q.Get("error"); errCode != "" {
		errMsg := q.Get("error_description")
		if errMsg == "" {
			errMsg = errCode
		}
		return e.Redirect(http.StatusFound, "/#/login?casdoor_error="+url.QueryEscape(errMsg))
	}

	code := q.Get("code")
	state := q.Get("state")
	ticket, err := handler.service.HandleCallback(e.Request.Context(), code, state)
	if err != nil {
		return e.Redirect(http.StatusFound, "/#/login?casdoor_error="+url.QueryEscape(err.Error()))
	}

	return e.Redirect(http.StatusFound, "/#/login?casdoor_ticket="+url.QueryEscape(ticket))
}

func (handler *AuthHandler) exchange(e *core.RequestEvent) error {
	req := &dtos.CasdoorExchangeReq{}
	if err := e.BindBody(req); err != nil {
		return resp.Err(e, err)
	}

	res, err := handler.service.ExchangeTicket(req.Ticket)
	if err != nil {
		return resp.Err(e, err)
	}

	return resp.Ok(e, res)
}
