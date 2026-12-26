package auth

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestResolveRedirectURI(t *testing.T) {
	svc := NewCasdoorServiceWithConfig(CasdoorConfig{
		Enabled:      true,
		Endpoint:     "https://casdoor.example.com",
		ClientId:     "cid",
		ClientSecret: "csec",
	})

	req := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8090/api/auth/casdoor/login", nil)
	if got := svc.ResolveRedirectURI(req); got != "http://127.0.0.1:8090/api/auth/casdoor/callback" {
		t.Fatalf("unexpected local redirect URI: %s", got)
	}

	req2 := httptest.NewRequest(http.MethodGet, "http://internal:8090/api/auth/casdoor/login", nil)
	req2.Header.Set("X-Forwarded-Proto", "https, http")
	req2.Header.Set("X-Forwarded-Host", "cert.example.com, internal:8090")
	if got := svc.ResolveRedirectURI(req2); got != "https://cert.example.com/api/auth/casdoor/callback" {
		t.Fatalf("unexpected forwarded redirect URI: %s", got)
	}

	req3 := httptest.NewRequest(http.MethodGet, "https://direct.example.com/api/auth/casdoor/login", nil)
	req3.TLS = &tls.ConnectionState{}
	if got := svc.ResolveRedirectURI(req3); got != "https://direct.example.com/api/auth/casdoor/callback" {
		t.Fatalf("unexpected tls redirect URI: %s", got)
	}

	svcOverride := NewCasdoorServiceWithConfig(CasdoorConfig{
		Enabled:      true,
		Endpoint:     "https://casdoor.example.com",
		ClientId:     "cid",
		ClientSecret: "csec",
		RedirectUrl:  "https://custom.example.com/cb",
	})
	if got := svcOverride.ResolveRedirectURI(req); got != "https://custom.example.com/cb" {
		t.Fatalf("expected override redirect URI, got: %s", got)
	}
}

func TestCasdoorOAuthFlowAndReplayProtection(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/login/oauth/access_token":
			if err := r.ParseForm(); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if r.Form.Get("code") != "good-code" || r.Form.Get("client_id") != "cid" || r.Form.Get("client_secret") != "csec" {
				http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok-123"})
		case "/api/userinfo":
			if r.Header.Get("Authorization") != "Bearer tok-123" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"email":              "Admin@Example.com",
				"preferred_username": "admin",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mock.Close()

	var resolvedEmail string
	svc := NewCasdoorServiceWithConfig(CasdoorConfig{
		Enabled:       true,
		Endpoint:      mock.URL,
		ClientId:      "cid",
		ClientSecret:  "csec",
		AllowedEmails: map[string]struct{}{"admin@example.com": {}},
	})
	svc.resolveUsr = func(_ context.Context, email string) (string, any, error) {
		resolvedEmail = email
		return "pb-token-xyz", map[string]any{"id": "u1", "email": email}, nil
	}

	req := httptest.NewRequest(http.MethodGet, "https://cert.example.com/api/auth/casdoor/login", nil)
	req.TLS = &tls.ConnectionState{}
	authURLStr, err := svc.BuildAuthorizeURL(req)
	if err != nil {
		t.Fatalf("BuildAuthorizeURL failed: %v", err)
	}
	parsed, err := url.Parse(authURLStr)
	if err != nil {
		t.Fatalf("invalid authorize URL: %v", err)
	}
	state := parsed.Query().Get("state")
	if state == "" {
		t.Fatalf("missing state parameter")
	}

	ticket, err := svc.HandleCallback(context.Background(), "good-code", state)
	if err != nil {
		t.Fatalf("HandleCallback failed: %v", err)
	}
	if resolvedEmail != "admin@example.com" {
		t.Fatalf("expected normalized email admin@example.com, got %s", resolvedEmail)
	}

	// State replay must be rejected.
	if _, err := svc.HandleCallback(context.Background(), "good-code", state); err == nil {
		t.Fatalf("expected state replay error")
	}

	// Ticket exchange succeeds once.
	resp, err := svc.ExchangeTicket(ticket)
	if err != nil {
		t.Fatalf("ExchangeTicket failed: %v", err)
	}
	if resp.Token != "pb-token-xyz" {
		t.Fatalf("unexpected token: %s", resp.Token)
	}

	// Ticket replay must be rejected.
	if _, err := svc.ExchangeTicket(ticket); err == nil {
		t.Fatalf("expected ticket replay error")
	}
}

func TestResolveNormalizedEmail(t *testing.T) {
	if got := resolveNormalizedEmail("User@Domain.COM", "fallback"); got != "user@domain.com" {
		t.Fatalf("got %s", got)
	}
	if got := resolveNormalizedEmail("", "Alice_01"); got != "alice_01@casdoor.local" {
		t.Fatalf("got %s", got)
	}
	if got := resolveNormalizedEmail("not-an-email", "Bob!"); got != "bob@casdoor.local" {
		t.Fatalf("got %s", got)
	}
}

func TestLoadCasdoorConfigFromEnv(t *testing.T) {
	t.Run("empty env disables sso", func(t *testing.T) {
		t.Setenv("CERTIMATE_CASDOOR_ENABLED", "")
		t.Setenv("CERTIMATE_CASDOOR_ENDPOINT", "")
		t.Setenv("CERTIMATE_CASDOOR_CLIENT_ID", "")
		t.Setenv("CERTIMATE_CASDOOR_CLIENT_SECRET", "")
		t.Setenv("CERTIMATE_CASDOOR_REDIRECT_URL", "")
		t.Setenv("CERTIMATE_CASDOOR_ALLOWED_EMAILS", "")

		cfg := LoadCasdoorConfigFromEnv()
		if cfg.Enabled {
			t.Fatalf("expected Enabled=false when env vars are empty")
		}
		if cfg.Endpoint != "" || cfg.ClientId != "" || cfg.ClientSecret != "" {
			t.Fatalf("expected empty credentials, got %+v", cfg)
		}
	})

	t.Run("auto enables when credentials are configured", func(t *testing.T) {
		t.Setenv("CERTIMATE_CASDOOR_ENABLED", "")
		t.Setenv("CERTIMATE_CASDOOR_ENDPOINT", "https://casdoor.example.com/")
		t.Setenv("CERTIMATE_CASDOOR_CLIENT_ID", "demo-client-id")
		t.Setenv("CERTIMATE_CASDOOR_CLIENT_SECRET", "demo-client-secret")

		cfg := LoadCasdoorConfigFromEnv()
		if !cfg.Enabled {
			t.Fatalf("expected Enabled=true when endpoint/clientId/clientSecret are set")
		}
		if cfg.Endpoint != "https://casdoor.example.com" {
			t.Fatalf("expected normalized endpoint without trailing slash, got %s", cfg.Endpoint)
		}
	})

	t.Run("explicit false disables sso even with credentials", func(t *testing.T) {
		t.Setenv("CERTIMATE_CASDOOR_ENABLED", "false")
		t.Setenv("CERTIMATE_CASDOOR_ENDPOINT", "https://casdoor.example.com")
		t.Setenv("CERTIMATE_CASDOOR_CLIENT_ID", "demo-client-id")
		t.Setenv("CERTIMATE_CASDOOR_CLIENT_SECRET", "demo-client-secret")

		cfg := LoadCasdoorConfigFromEnv()
		if cfg.Enabled {
			t.Fatalf("expected Enabled=false when CERTIMATE_CASDOOR_ENABLED=false")
		}
	})
}

func TestCasdoorRequiresAllowedEmails(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/login/oauth/access_token":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "tok-abc"})
		case "/api/userinfo":
			_ = json.NewEncoder(w).Encode(map[string]any{"email": "stranger@example.com"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer mock.Close()

	req := httptest.NewRequest(http.MethodGet, "https://cert.example.com/api/auth/casdoor/login", nil)
	req.TLS = &tls.ConnectionState{}

	t.Run("BuildAuthorizeURL fails when AllowedEmails is empty", func(t *testing.T) {
		svc := NewCasdoorServiceWithConfig(CasdoorConfig{
			Enabled:      true,
			Endpoint:     mock.URL,
			ClientId:     "cid",
			ClientSecret: "csec",
		})
		if _, err := svc.BuildAuthorizeURL(req); err == nil {
			t.Fatalf("expected error when AllowedEmails is empty")
		}
	})

	t.Run("HandleCallback fails when AllowedEmails is empty", func(t *testing.T) {
		svc := NewCasdoorServiceWithConfig(CasdoorConfig{
			Enabled:       true,
			Endpoint:      mock.URL,
			ClientId:      "cid",
			ClientSecret:  "csec",
			AllowedEmails: map[string]struct{}{"admin@example.com": {}},
		})
		authURLStr, err := svc.BuildAuthorizeURL(req)
		if err != nil {
			t.Fatalf("BuildAuthorizeURL failed: %v", err)
		}
		parsed, err := url.Parse(authURLStr)
		if err != nil {
			t.Fatalf("invalid authorize URL: %v", err)
		}
		state := parsed.Query().Get("state")

		svc.cfg.AllowedEmails = nil
		if _, err := svc.HandleCallback(context.Background(), "any-code", state); err == nil {
			t.Fatalf("expected HandleCallback error when AllowedEmails is empty")
		}
	})

	t.Run("HandleCallback rejects email not in AllowedEmails", func(t *testing.T) {
		svc := NewCasdoorServiceWithConfig(CasdoorConfig{
			Enabled:       true,
			Endpoint:      mock.URL,
			ClientId:      "cid",
			ClientSecret:  "csec",
			AllowedEmails: map[string]struct{}{"admin@example.com": {}},
		})
		svc.resolveUsr = func(_ context.Context, email string) (string, any, error) {
			t.Fatalf("resolveUsr must not be called for disallowed email %s", email)
			return "", nil, nil
		}
		authURLStr, err := svc.BuildAuthorizeURL(req)
		if err != nil {
			t.Fatalf("BuildAuthorizeURL failed: %v", err)
		}
		parsed, err := url.Parse(authURLStr)
		if err != nil {
			t.Fatalf("invalid authorize URL: %v", err)
		}
		state := parsed.Query().Get("state")

		if _, err := svc.HandleCallback(context.Background(), "any-code", state); err == nil {
			t.Fatalf("expected error for disallowed email")
		}
	})
}
