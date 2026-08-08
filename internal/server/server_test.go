package server

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/bdobr/oidcgate/internal/authn"
	"github.com/bdobr/oidcgate/internal/browserflow"
	"github.com/bdobr/oidcgate/internal/config"
	"github.com/bdobr/oidcgate/internal/session"
	"github.com/bdobr/oidcgate/pkg/protocol"
)

func TestDevelopmentProxyStripsCredentialsAndIdentity(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"user": r.Header.Get("X-OIDCGate-User"), "authorization": r.Header.Get("Authorization"), "path": r.URL.RequestURI()})
	}))
	defer upstream.Close()
	h := newTestHandler(t, upstream.URL, true)
	r := httptest.NewRequest(http.MethodGet, "http://gate.test/a%2Fb?q=1", nil)
	r.Header.Set("Authorization", "Bearer secret")
	r.Header.Set("X-OIDCGate-User", "forged")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var got map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got["user"] != "" || got["authorization"] != "" {
		t.Fatalf("sensitive headers reached upstream: %#v", got)
	}
	if got["path"] != "/a%2Fb?q=1" {
		t.Fatalf("path not preserved: %q", got["path"])
	}
}

func TestProtectedByDefault(t *testing.T) {
	h := newTestHandler(t, "http://127.0.0.1:1", false)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://gate.test/private", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d", w.Code)
	}
}

func TestProductionModeIsNotReadyUntilAuthenticationIsInitialized(t *testing.T) {
	h := newTestHandler(t, "http://127.0.0.1:1", false)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://gate.test/_oidcgate/health/ready", nil))
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("status=%d", w.Code)
	}
}

func TestPublicMetadataHasStableValidatedSchema(t *testing.T) {
	h := newTestHandler(t, "http://127.0.0.1:1", true)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://gate.test/_oidcgate/config", nil))
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("response=%d headers=%v body=%s", w.Code, w.Header(), w.Body.String())
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(w.Body.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	wantFields := []string{"version", "issuer", "device_client_id", "scopes", "audience", "token_transport", "service_id"}
	if len(raw) != len(wantFields) {
		t.Fatalf("metadata fields=%v", raw)
	}
	for _, field := range wantFields {
		if _, ok := raw[field]; !ok {
			t.Errorf("metadata missing field %q", field)
		}
	}
	var metadata protocol.ServiceMetadata
	if err := json.Unmarshal(w.Body.Bytes(), &metadata); err != nil {
		t.Fatal(err)
	}
	if err := metadata.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestDiscoveryControlsProductionReadiness(t *testing.T) {
	tests := []struct {
		name       string
		status     int
		metadataOK bool
		wantReason string
	}{
		{name: "valid discovery", status: http.StatusOK, metadataOK: true},
		{name: "provider outage", status: http.StatusServiceUnavailable, wantReason: "oidc_discovery_unavailable"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var provider *httptest.Server
			provider = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/keys" {
					writeTestJWKS(t, w, "test-key")
					return
				}
				if !tt.metadataOK {
					http.Error(w, "unavailable", http.StatusServiceUnavailable)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]string{
					"issuer": provider.URL, "authorization_endpoint": provider.URL + "/authorize",
					"token_endpoint": provider.URL + "/token", "jwks_uri": provider.URL + "/keys",
				})
			}))
			defer provider.Close()
			cfg := productionTestConfig("http://127.0.0.1:1", provider.URL)
			h, err := New(context.Background(), cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), provider.Client())
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://gate.test/_oidcgate/health/ready", nil))
			if w.Code != tt.status || !strings.Contains(w.Body.String(), tt.wantReason) {
				t.Fatalf("response = %d %s", w.Code, w.Body.String())
			}
		})
	}
}

func TestReadinessFailsWhenJWKSIsUnavailable(t *testing.T) {
	var provider *httptest.Server
	provider = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/keys" {
			http.Error(w, "unavailable", http.StatusServiceUnavailable)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer": provider.URL, "authorization_endpoint": provider.URL + "/authorize",
			"token_endpoint": provider.URL + "/token", "jwks_uri": provider.URL + "/keys",
		})
	}))
	defer provider.Close()
	cfg := productionTestConfig("http://127.0.0.1:1", provider.URL)
	h, err := New(context.Background(), cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), provider.Client())
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "http://gate.test/_oidcgate/health/ready", nil))
	if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "jwks_unavailable") {
		t.Fatalf("response = %d %s", w.Code, w.Body.String())
	}
}

func TestBrowserLoginInitiation(t *testing.T) {
	var provider *httptest.Server
	provider = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/keys" {
			writeTestJWKS(t, w, "test-key")
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"issuer": provider.URL, "authorization_endpoint": provider.URL + "/authorize", "token_endpoint": provider.URL + "/token", "jwks_uri": provider.URL + "/keys"})
	}))
	defer provider.Close()
	cfg := productionTestConfig("http://127.0.0.1:1", provider.URL)
	cfg.Server.ExternalURL = "https://tool.example"
	cfg.OIDC.BrowserClientID = "browser-client"
	cfg.OIDC.BrowserScopes = []string{"openid", "profile"}
	cfg.Session = config.Session{Keys: []string{base64.StdEncoding.EncodeToString(make([]byte, 32))}, CookieName: "__Host-oidcgate", Lifetime: 8 * time.Hour, LoginTransactionLifetime: 5 * time.Minute, MaxLoginTransactions: 100}
	h, err := New(context.Background(), cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), provider.Client())
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://tool.example/_oidcgate/login?return_to=%2Freports%3Fpage%3D2", nil))
	if w.Code != http.StatusFound {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	location, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	if location.Scheme != "https" || location.Host != strings.TrimPrefix(provider.URL, "https://") || location.Query().Get("state") == "" || location.Query().Get("nonce") == "" || location.Query().Get("code_challenge_method") != "S256" {
		t.Fatalf("unsafe redirect=%s", location)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || !cookies[0].Secure || !cookies[0].HttpOnly || cookies[0].Domain != "" {
		t.Fatalf("cookies=%+v", cookies)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "https://tool.example/_oidcgate/login?return_to=https%3A%2F%2Fevil.test", nil))
	if w.Code != http.StatusBadRequest || w.Header().Get("Location") != "" || len(w.Result().Cookies()) != 0 {
		t.Fatalf("unsafe return response=%d headers=%v", w.Code, w.Header())
	}
}

func TestBrowserCallbackExchangeIntegration(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var expectedNonce, expectedChallenge string
	var provider *httptest.Server
	provider = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/keys":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{rsaPublicJWK(&privateKey.PublicKey, "pipeline-key")}})
		case "/token":
			if user, secret, ok := r.BasicAuth(); !ok || user != "browser-client" || secret != "browser-secret" {
				t.Error("token endpoint client authentication is invalid")
			}
			_ = r.ParseForm()
			if browserflow.PKCEChallenge(r.Form.Get("code_verifier")) != expectedChallenge {
				t.Error("token exchange did not use the reserved PKCE verifier")
			}
			claims := map[string]any{"iss": provider.URL, "aud": "browser-client", "sub": "browser-user", "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Add(-time.Minute).Unix(), "nonce": expectedNonce, "groups": []string{"engineering"}, "preferred_username": "ada"}
			idToken := signPipelineToken(t, privateKey, claims)
			_ = json.NewEncoder(w).Encode(map[string]string{"id_token": idToken, "access_token": "opaque-access-token", "token_type": "Bearer", "scope": "openid oidcgate.access"})
		default:
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": provider.URL, "authorization_endpoint": provider.URL + "/authorize", "token_endpoint": provider.URL + "/token", "jwks_uri": provider.URL + "/keys"})
		}
	}))
	defer provider.Close()
	cfg := productionTestConfig("http://127.0.0.1:1", provider.URL)
	cfg.Server.ExternalURL = "https://tool.example"
	cfg.OIDC.BrowserClientID = "browser-client"
	cfg.OIDC.BrowserClientSecret = "browser-secret"
	cfg.OIDC.BrowserScopes = []string{"openid", "oidcgate.access"}
	cfg.Authorization.AllowedGroups = []string{"engineering"}
	cfg.Session = config.Session{Keys: []string{base64.StdEncoding.EncodeToString(make([]byte, 32))}, CookieName: "__Host-oidcgate", Lifetime: 8 * time.Hour, LoginTransactionLifetime: 5 * time.Minute, MaxLoginTransactions: 100}
	h, err := New(context.Background(), cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), provider.Client())
	if err != nil {
		t.Fatal(err)
	}
	login := httptest.NewRecorder()
	h.ServeHTTP(login, httptest.NewRequest(http.MethodGet, "https://tool.example/_oidcgate/login?return_to=%2Freports%3Fpage%3D2", nil))
	authorizationURL, _ := url.Parse(login.Header().Get("Location"))
	expectedNonce = authorizationURL.Query().Get("nonce")
	expectedChallenge = authorizationURL.Query().Get("code_challenge")
	loginCookie := login.Result().Cookies()[0]
	callbackRequest := httptest.NewRequest(http.MethodGet, "https://tool.example/_oidcgate/callback?code=code-1&state="+url.QueryEscape(authorizationURL.Query().Get("state")), nil)
	callbackRequest.AddCookie(loginCookie)
	callback := httptest.NewRecorder()
	h.ServeHTTP(callback, callbackRequest)
	if callback.Code != http.StatusSeeOther || callback.Header().Get("Location") != "/reports?page=2" {
		t.Fatalf("callback=%d location=%q body=%s", callback.Code, callback.Header().Get("Location"), callback.Body.String())
	}
	callbackCookies := callback.Result().Cookies()
	if len(callbackCookies) != 2 || callbackCookies[0].MaxAge != -1 || callbackCookies[0].Name != "__Host-oidcgate-login" || callbackCookies[1].Name != "__Host-oidcgate" || !callbackCookies[1].Secure || !callbackCookies[1].HttpOnly || callbackCookies[1].Domain != "" || strings.Contains(callbackCookies[1].Value, "browser-user") || strings.Contains(callbackCookies[1].Value, "opaque-access-token") {
		t.Fatalf("callback cookies=%+v", callbackCookies)
	}
	userRequest := httptest.NewRequest(http.MethodGet, "https://tool.example/_oidcgate/user", nil)
	userRequest.AddCookie(callbackCookies[1])
	user := httptest.NewRecorder()
	h.ServeHTTP(user, userRequest)
	if user.Code != http.StatusOK || !strings.Contains(user.Body.String(), `"subject":"browser-user"`) || !strings.Contains(user.Body.String(), `"auth_method":"browser"`) {
		t.Fatalf("user=%d %s", user.Code, user.Body.String())
	}
	testSessions, err := session.New(session.Options{Keys: cfg.Session.Keys, CookieName: cfg.Session.CookieName, Lifetime: cfg.Session.Lifetime, MaxListItems: cfg.OIDC.MaxListItems, MaxValueSize: cfg.OIDC.MaxClaimValueSize})
	if err != nil {
		t.Fatal(err)
	}
	deniedCookie, err := testSessions.NewCookie(authn.Principal{Subject: "browser-user", Issuer: provider.URL, Groups: []string{"finance"}, Scopes: []string{"openid", "oidcgate.access"}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil {
		t.Fatal(err)
	}
	deniedRequest := httptest.NewRequest(http.MethodGet, "https://tool.example/_oidcgate/user", nil)
	deniedRequest.AddCookie(deniedCookie)
	denied := httptest.NewRecorder()
	h.ServeHTTP(denied, deniedRequest)
	if denied.Code != http.StatusForbidden || !strings.Contains(denied.Body.String(), "group_not_allowed") {
		t.Fatalf("restored authorization=%d %s", denied.Code, denied.Body.String())
	}
	logoutRequest := httptest.NewRequest(http.MethodGet, "https://tool.example/_oidcgate/logout", nil)
	logoutRequest.AddCookie(callbackCookies[1])
	logout := httptest.NewRecorder()
	h.ServeHTTP(logout, logoutRequest)
	logoutCookies := logout.Result().Cookies()
	if logout.Code != http.StatusSeeOther || logout.Header().Get("Location") != "/" || len(logoutCookies) != 1 || logoutCookies[0].Name != "__Host-oidcgate" || logoutCookies[0].MaxAge != -1 || !logoutCookies[0].Secure || !logoutCookies[0].HttpOnly || logoutCookies[0].Domain != "" {
		t.Fatalf("logout=%d headers=%v cookies=%+v", logout.Code, logout.Header(), logoutCookies)
	}
	replay := httptest.NewRecorder()
	h.ServeHTTP(replay, callbackRequest)
	if replay.Code != http.StatusBadRequest || !strings.Contains(replay.Body.String(), "login_transaction_invalid") {
		t.Fatalf("replay=%d %s", replay.Code, replay.Body.String())
	}
}

func writeTestJWKS(t *testing.T, w http.ResponseWriter, kid string) {
	t.Helper()
	if err := json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{"kid": kid, "kty": "RSA", "n": "x", "e": "AQAB"}}}); err != nil {
		t.Error(err)
	}
}

func newTestHandler(t *testing.T, upstream string, dev bool) http.Handler {
	t.Helper()
	cfg := config.Config{
		Upstream: config.Upstream{URL: upstream}, Development: config.Development{AllowUnauthenticated: dev},
		OIDC: config.OIDC{Issuer: "https://issuer.example", Audience: "api://oidcgate", DeviceClientID: "device-client", DeviceScopes: []string{"openid"}, ServiceID: "test-service"},
	}
	h, err := New(context.Background(), cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), http.DefaultClient)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func productionTestConfig(upstream, issuer string) config.Config {
	return config.Config{
		Upstream: config.Upstream{URL: upstream},
		OIDC: config.OIDC{
			Issuer:                   issuer,
			Audience:                 "api://oidcgate",
			DeviceClientID:           "device-client",
			DeviceScopes:             []string{"openid", "oidcgate.access"},
			ServiceID:                "test-service",
			DiscoveryTimeout:         time.Second,
			AllowedSigningAlgorithms: []string{"RS256"},
			ClockSkew:                30 * time.Second,
			MaxTokenSize:             16 << 10,
			MaxClaimsSize:            12 << 10,
			MaxClaimValueSize:        4 << 10,
			MaxListItems:             100,
		},
		Authorization: config.Authorization{RequiredScopes: []string{"oidcgate.access"}, GroupClaim: "groups", GroupMatch: "any"},
		Headers: config.Headers{
			Subject: "X-OIDCGate-Subject", User: "X-OIDCGate-User", Email: "X-OIDCGate-Email",
			Groups: "X-OIDCGate-Groups", AuthMethod: "X-OIDCGate-Auth-Method",
		},
	}
}
