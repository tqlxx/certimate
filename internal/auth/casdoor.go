package auth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/pocketbase/pocketbase/core"

	"github.com/certimate-go/certimate/internal/app"
	"github.com/certimate-go/certimate/internal/domain/dtos"
)

const (
	casdoorStateTTL  = 5 * time.Minute
	casdoorTicketTTL = 60 * time.Second
)

type CasdoorConfig struct {
	Enabled       bool
	Endpoint      string
	ClientId      string
	ClientSecret  string
	RedirectUrl   string
	AllowedEmails map[string]struct{}
}

func LoadCasdoorConfigFromEnv() CasdoorConfig {
	endpoint := strings.TrimRight(strings.TrimSpace(os.Getenv("CERTIMATE_CASDOOR_ENDPOINT")), "/")
	clientId := strings.TrimSpace(os.Getenv("CERTIMATE_CASDOOR_CLIENT_ID"))
	clientSecret := strings.TrimSpace(os.Getenv("CERTIMATE_CASDOOR_CLIENT_SECRET"))
	redirectUrl := strings.TrimSpace(os.Getenv("CERTIMATE_CASDOOR_REDIRECT_URL"))

	enabled := endpoint != "" && clientId != "" && clientSecret != ""
	switch strings.TrimSpace(strings.ToLower(os.Getenv("CERTIMATE_CASDOOR_ENABLED"))) {
	case "false", "0":
		enabled = false
	case "true", "1":
		enabled = true
	}

	var allowedEmails map[string]struct{}
	if raw := strings.TrimSpace(os.Getenv("CERTIMATE_CASDOOR_ALLOWED_EMAILS")); raw != "" {
		allowedEmails = make(map[string]struct{})
		for _, part := range strings.Split(raw, ",") {
			if e := strings.ToLower(strings.TrimSpace(part)); e != "" {
				allowedEmails[e] = struct{}{}
			}
		}
	}

	return CasdoorConfig{
		Enabled:       enabled,
		Endpoint:      endpoint,
		ClientId:      clientId,
		ClientSecret:  clientSecret,
		RedirectUrl:   redirectUrl,
		AllowedEmails: allowedEmails,
	}
}

type casdoorStateEntry struct {
	redirectURI string
	expiresAt   time.Time
}

type casdoorTicketEntry struct {
	token     string
	record    any
	expiresAt time.Time
}

type superuserResolverFunc func(ctx context.Context, email string) (token string, record any, err error)

type CasdoorService struct {
	cfg        CasdoorConfig
	httpClient *http.Client
	resolveUsr superuserResolverFunc

	mu      sync.Mutex
	states  map[string]casdoorStateEntry
	tickets map[string]casdoorTicketEntry
}

func NewCasdoorService() *CasdoorService {
	return NewCasdoorServiceWithConfig(LoadCasdoorConfigFromEnv())
}

func NewCasdoorServiceWithConfig(cfg CasdoorConfig) *CasdoorService {
	cfg.Endpoint = strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/")
	svc := &CasdoorService{
		cfg: cfg,
		httpClient: &http.Client{
			Timeout: 15 * time.Second,
		},
		states:  make(map[string]casdoorStateEntry),
		tickets: make(map[string]casdoorTicketEntry),
	}
	svc.resolveUsr = defaultSuperuserResolver
	if cfg.Enabled && len(cfg.AllowedEmails) == 0 {
		slog.Warn("Casdoor SSO is enabled without CERTIMATE_CASDOOR_ALLOWED_EMAILS; Certimate does not support multi-tenancy and SSO login will be blocked until CERTIMATE_CASDOOR_ALLOWED_EMAILS is configured")
	}
	return svc
}

func defaultSuperuserResolver(_ context.Context, email string) (string, any, error) {
	pb := app.GetApp()
	record, err := pb.FindAuthRecordByEmail(core.CollectionNameSuperusers, email)
	if err != nil {
		collection, colErr := pb.FindCollectionByNameOrId(core.CollectionNameSuperusers)
		if colErr != nil {
			return "", nil, fmt.Errorf("failed to find superusers collection: %w", colErr)
		}

		randPwd, pwdErr := generateRandomHex(16)
		if pwdErr != nil {
			return "", nil, fmt.Errorf("failed to generate random password: %w", pwdErr)
		}

		record = core.NewRecord(collection)
		record.Set("email", email)
		record.Set("password", randPwd)
		if saveErr := pb.Save(record); saveErr != nil {
			return "", nil, fmt.Errorf("failed to create superuser record for %s: %w", email, saveErr)
		}
	}

	token, err := record.NewAuthToken()
	if err != nil {
		return "", nil, fmt.Errorf("failed to issue auth token: %w", err)
	}

	return token, record.PublicExport(), nil
}

func (s *CasdoorService) IsEnabled() bool {
	return s.cfg.Enabled
}

func (s *CasdoorService) ResolveRedirectURI(req *http.Request) string {
	if s.cfg.RedirectUrl != "" {
		return s.cfg.RedirectUrl
	}

	scheme := "http"
	if proto := firstHeaderToken(req.Header.Get("X-Forwarded-Proto")); proto != "" {
		scheme = strings.ToLower(proto)
	} else if req.TLS != nil {
		scheme = "https"
	}

	host := req.Host
	if fwdHost := firstHeaderToken(req.Header.Get("X-Forwarded-Host")); fwdHost != "" {
		host = fwdHost
	}

	return fmt.Sprintf("%s://%s/api/auth/casdoor/callback", scheme, host)
}

func firstHeaderToken(v string) string {
	if v == "" {
		return ""
	}
	parts := strings.Split(v, ",")
	return strings.TrimSpace(parts[0])
}

func (s *CasdoorService) GetConfig(req *http.Request) *dtos.CasdoorConfigResp {
	return &dtos.CasdoorConfigResp{
		Enabled:     s.cfg.Enabled,
		RedirectUri: s.ResolveRedirectURI(req),
	}
}

func (s *CasdoorService) BuildAuthorizeURL(req *http.Request) (string, error) {
	if !s.cfg.Enabled {
		return "", fmt.Errorf("casdoor sso is disabled")
	}
	if s.cfg.Endpoint == "" || s.cfg.ClientId == "" || s.cfg.ClientSecret == "" {
		return "", fmt.Errorf("casdoor sso is not properly configured")
	}
	if len(s.cfg.AllowedEmails) == 0 {
		return "", fmt.Errorf("CERTIMATE_CASDOOR_ALLOWED_EMAILS is required: Certimate does not support multi-tenancy and every SSO user receives superuser access")
	}

	state, err := generateRandomHex(32)
	if err != nil {
		return "", fmt.Errorf("failed to generate oauth state: %w", err)
	}

	redirectURI := s.ResolveRedirectURI(req)

	now := time.Now()
	s.mu.Lock()
	s.evictExpiredLocked(now)
	s.states[state] = casdoorStateEntry{
		redirectURI: redirectURI,
		expiresAt:   now.Add(casdoorStateTTL),
	}
	s.mu.Unlock()

	params := url.Values{}
	params.Set("client_id", s.cfg.ClientId)
	params.Set("response_type", "code")
	params.Set("redirect_uri", redirectURI)
	params.Set("scope", "openid profile email")
	params.Set("state", state)

	return s.cfg.Endpoint + "/login/oauth/authorize?" + params.Encode(), nil
}

func (s *CasdoorService) HandleCallback(ctx context.Context, code, state string) (string, error) {
	if !s.cfg.Enabled {
		return "", fmt.Errorf("casdoor sso is disabled")
	}
	if code == "" || state == "" {
		return "", fmt.Errorf("missing authorization code or state")
	}

	now := time.Now()
	s.mu.Lock()
	s.evictExpiredLocked(now)
	entry, ok := s.states[state]
	if ok {
		delete(s.states, state)
	}
	s.mu.Unlock()

	if !ok || now.After(entry.expiresAt) {
		return "", fmt.Errorf("invalid or expired oauth state")
	}

	accessToken, err := s.exchangeCodeForToken(ctx, code, entry.redirectURI)
	if err != nil {
		return "", err
	}

	email, err := s.fetchUserEmail(ctx, accessToken)
	if err != nil {
		return "", err
	}

	if len(s.cfg.AllowedEmails) == 0 {
		return "", fmt.Errorf("CERTIMATE_CASDOOR_ALLOWED_EMAILS is required: Certimate does not support multi-tenancy")
	}
	if _, allowed := s.cfg.AllowedEmails[email]; !allowed {
		return "", fmt.Errorf("user %s is not allowed to sign in", email)
	}

	token, record, err := s.resolveUsr(ctx, email)
	if err != nil {
		return "", err
	}

	ticket, err := generateRandomHex(32)
	if err != nil {
		return "", fmt.Errorf("failed to generate login ticket: %w", err)
	}

	s.mu.Lock()
	s.evictExpiredLocked(time.Now())
	s.tickets[ticket] = casdoorTicketEntry{
		token:     token,
		record:    record,
		expiresAt: time.Now().Add(casdoorTicketTTL),
	}
	s.mu.Unlock()

	return ticket, nil
}

func (s *CasdoorService) ExchangeTicket(ticket string) (*dtos.CasdoorExchangeResp, error) {
	ticket = strings.TrimSpace(ticket)
	if ticket == "" {
		return nil, fmt.Errorf("missing casdoor ticket")
	}

	now := time.Now()
	s.mu.Lock()
	s.evictExpiredLocked(now)
	entry, ok := s.tickets[ticket]
	if ok {
		delete(s.tickets, ticket)
	}
	s.mu.Unlock()

	if !ok || now.After(entry.expiresAt) {
		return nil, fmt.Errorf("invalid or expired casdoor ticket")
	}

	return &dtos.CasdoorExchangeResp{
		Token:  entry.token,
		Record: entry.record,
	}, nil
}

func (s *CasdoorService) exchangeCodeForToken(ctx context.Context, code, redirectURI string) (string, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("client_id", s.cfg.ClientId)
	form.Set("client_secret", s.cfg.ClientSecret)
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)

	tokenURL := s.cfg.Endpoint + "/api/login/oauth/access_token"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", fmt.Errorf("failed to create token request: %w", err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", app.AppUserAgent)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return "", fmt.Errorf("failed to request casdoor token: %w", err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return "", fmt.Errorf("failed to read casdoor token response: %w", err)
	}

	var parsed struct {
		AccessToken      string `json:"access_token"`
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
		Msg              string `json:"msg"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return "", fmt.Errorf("failed to decode casdoor token response (status %d): %w", resp.StatusCode, err)
	}

	if parsed.Error != "" {
		desc := parsed.ErrorDescription
		if desc == "" {
			desc = parsed.Error
		}
		return "", fmt.Errorf("casdoor token error: %s", desc)
	}
	if parsed.AccessToken == "" {
		msg := parsed.Msg
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		return "", fmt.Errorf("casdoor did not return access_token: %s", msg)
	}

	return parsed.AccessToken, nil
}

func (s *CasdoorService) fetchUserEmail(ctx context.Context, accessToken string) (string, error) {
	info, err := s.getJSON(ctx, s.cfg.Endpoint+"/api/userinfo", accessToken)
	if err == nil {
		var u struct {
			Email             string `json:"email"`
			PreferredUsername string `json:"preferred_username"`
			Name              string `json:"name"`
			Sub               string `json:"sub"`
		}
		if json.Unmarshal(info, &u) == nil {
			if email := resolveNormalizedEmail(u.Email, u.PreferredUsername, u.Name, u.Sub); email != "" {
				return email, nil
			}
		}
	}

	acct, acctErr := s.getJSON(ctx, s.cfg.Endpoint+"/api/get-account", accessToken)
	if acctErr != nil {
		if err != nil {
			return "", fmt.Errorf("failed to fetch casdoor user profile: %w", err)
		}
		return "", fmt.Errorf("failed to fetch casdoor account: %w", acctErr)
	}

	var a struct {
		Status string `json:"status"`
		Msg    string `json:"msg"`
		Data   struct {
			Email       string `json:"email"`
			Name        string `json:"name"`
			Id          string `json:"id"`
			Owner       string `json:"owner"`
			DisplayName string `json:"displayName"`
		} `json:"data"`
	}
	if err := json.Unmarshal(acct, &a); err != nil {
		return "", fmt.Errorf("failed to decode casdoor account response: %w", err)
	}

	email := resolveNormalizedEmail(a.Data.Email, a.Data.Name, a.Data.Id, a.Data.DisplayName)
	if email == "" {
		return "", fmt.Errorf("casdoor user profile has no usable identifier")
	}
	return email, nil
}

func (s *CasdoorService) getJSON(ctx context.Context, targetURL, bearerToken string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+bearerToken)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", app.AppUserAgent)

	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("unexpected status %d from %s", resp.StatusCode, targetURL)
	}
	return body, nil
}

func resolveNormalizedEmail(email string, fallbacks ...string) string {
	email = strings.ToLower(strings.TrimSpace(email))
	if isBasicEmail(email) {
		return email
	}

	for _, fb := range fallbacks {
		sanitized := sanitizeIdentifier(fb)
		if sanitized != "" {
			return sanitized + "@casdoor.local"
		}
	}
	return ""
}

func isBasicEmail(s string) bool {
	at := strings.IndexByte(s, '@')
	if at <= 0 || at >= len(s)-1 {
		return false
	}
	domainPart := s[at+1:]
	return strings.Contains(domainPart, ".") && !strings.ContainsAny(s, " \t\r\n")
}

func sanitizeIdentifier(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			b.WriteByte(c)
		}
	}
	return strings.Trim(b.String(), "._-")
}

func (s *CasdoorService) evictExpiredLocked(now time.Time) {
	for k, v := range s.states {
		if now.After(v.expiresAt) {
			delete(s.states, k)
		}
	}
	for k, v := range s.tickets {
		if now.After(v.expiresAt) {
			delete(s.tickets, k)
		}
	}
}

func generateRandomHex(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}
