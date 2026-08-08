package server

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bdobr/oidcgate/internal/config"
)

func TestBearerAuthenticationAndGlobalAuthorizationPipeline(t *testing.T) {
	privateKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var upstreamRequests atomic.Int32
	upstreamHeaders := make(chan http.Header, 2)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		upstreamRequests.Add(1)
		upstreamHeaders <- request.Header.Clone()
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()

	var provider *httptest.Server
	provider = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/keys" {
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{rsaPublicJWK(&privateKey.PublicKey, "pipeline-key")}})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer": provider.URL, "authorization_endpoint": provider.URL + "/authorize",
			"token_endpoint": provider.URL + "/token", "jwks_uri": provider.URL + "/keys",
		})
	}))
	defer provider.Close()

	cfg := productionTestConfig(upstream.URL, provider.URL)
	cfg.Authorization.RequiredScopes = nil
	cfg.Authorization.AllowedGroups = nil
	cfg.Authorization.Default.RequiredScopes = []string{"oidcgate.access"}
	cfg.Authorization.Default.AllowedGroups = []string{"engineering"}
	cfg.Authorization.Routes = []config.Route{
		{PathPrefix: "/admin/", Methods: []string{"GET", "POST"}, Policy: config.Policy{RequiredScopes: []string{"oidcgate.admin"}, AllowedGroups: []string{"platform-admins"}}},
		{PathPrefix: "/api/read/", Methods: []string{"GET"}, Policy: config.Policy{RequiredScopes: []string{"oidcgate.read"}}},
	}
	var logs bytes.Buffer
	handler, err := New(context.Background(), cfg, slog.New(slog.NewJSONHandler(&logs, nil)), provider.Client())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	validClaims := func() map[string]any {
		return map[string]any{
			"iss": provider.URL, "aud": "api://oidcgate", "sub": "user-123",
			"exp": now.Add(time.Hour).Unix(), "iat": now.Add(-time.Minute).Unix(),
			"scp": []string{"oidcgate.access"}, "groups": []string{"engineering"},
			"preferred_username": "ada", "email": "ada@example.test",
		}
	}
	tests := []struct {
		name       string
		token      func() string
		path       string
		method     string
		wantStatus int
		wantCode   string
		wantGroup  string
		reaches    bool
	}{
		{name: "default route", token: func() string { return signPipelineToken(t, privateKey, validClaims()) }, path: "/private", wantStatus: http.StatusNoContent, reaches: true},
		{name: "admin route", token: func() string {
			claims := validClaims()
			claims["scp"] = []string{"oidcgate.admin"}
			claims["groups"] = []string{"platform-admins"}
			return signPipelineToken(t, privateKey, claims)
		}, path: "/admin/users", wantStatus: http.StatusNoContent, wantGroup: "platform-admins", reaches: true},
		{name: "admin route denies default principal", token: func() string { return signPipelineToken(t, privateKey, validClaims()) }, path: "/admin/users", wantStatus: http.StatusForbidden, wantCode: "missing_scope"},
		{name: "read GET route", token: func() string {
			claims := validClaims()
			claims["scp"] = []string{"oidcgate.read"}
			return signPipelineToken(t, privateKey, claims)
		}, path: "/api/read/items", method: http.MethodGet, wantStatus: http.StatusNoContent, reaches: true},
		{name: "read POST falls back to default", token: func() string { return signPipelineToken(t, privateKey, validClaims()) }, path: "/api/read/items", method: http.MethodPost, wantStatus: http.StatusNoContent, reaches: true},
		{name: "malformed bearer", token: func() string { return "not-a-jwt" }, wantStatus: http.StatusUnauthorized, wantCode: "invalid_bearer_token"},
		{name: "expired", token: func() string {
			claims := validClaims()
			claims["exp"] = now.Add(-time.Minute).Unix()
			return signPipelineToken(t, privateKey, claims)
		}, wantStatus: http.StatusUnauthorized, wantCode: "token_expired"},
		{name: "wrong issuer", token: func() string {
			claims := validClaims()
			claims["iss"] = "https://attacker.example"
			return signPipelineToken(t, privateKey, claims)
		}, wantStatus: http.StatusUnauthorized, wantCode: "invalid_issuer"},
		{name: "wrong audience", token: func() string {
			claims := validClaims()
			claims["aud"] = "api://another-service"
			return signPipelineToken(t, privateKey, claims)
		}, wantStatus: http.StatusUnauthorized, wantCode: "invalid_audience"},
		{name: "missing scope", token: func() string {
			claims := validClaims()
			claims["scp"] = []string{"openid"}
			return signPipelineToken(t, privateKey, claims)
		}, wantStatus: http.StatusForbidden, wantCode: "missing_scope"},
		{name: "disallowed group", token: func() string {
			claims := validClaims()
			claims["groups"] = []string{"finance"}
			return signPipelineToken(t, privateKey, claims)
		}, wantStatus: http.StatusForbidden, wantCode: "group_not_allowed"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			before := upstreamRequests.Load()
			method, path := test.method, test.path
			if method == "" {
				method = http.MethodGet
			}
			if path == "" {
				path = "/private"
			}
			request := httptest.NewRequest(method, "http://gate.test"+path, nil)
			request.Header.Set("Authorization", "Bearer "+test.token())
			request.AddCookie(&http.Cookie{Name: "oidcgate_session", Value: "must-not-be-used"})
			response := httptest.NewRecorder()
			handler.ServeHTTP(response, request)
			if response.Code != test.wantStatus {
				t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
			}
			if test.wantCode != "" {
				var body map[string]string
				if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
					t.Fatal(err)
				}
				if body["error"] != test.wantCode {
					t.Fatalf("error=%q body=%s", body["error"], response.Body.String())
				}
			}
			gotReach := upstreamRequests.Load() == before+1
			if gotReach != test.reaches {
				t.Fatalf("upstream reached=%v, want %v", gotReach, test.reaches)
			}
			if test.reaches {
				headers := <-upstreamHeaders
				wantGroup := test.wantGroup
				if wantGroup == "" {
					wantGroup = "engineering"
				}
				if headers.Get("Authorization") != "" {
					t.Fatal("bearer credential reached upstream")
				}
				if headers.Get("X-OIDCGate-Subject") != "user-123" ||
					headers.Get("X-OIDCGate-User") != "ada" ||
					headers.Get("X-OIDCGate-Email") != "ada@example.test" ||
					headers.Get("X-OIDCGate-Groups") != wantGroup ||
					headers.Get("X-OIDCGate-Auth-Method") != "bearer" {
					t.Fatalf("normalized identity headers=%v", headers)
				}
			}
		})
	}

	sensitiveToken := signPipelineToken(t, privateKey, validClaims())
	request := httptest.NewRequest(http.MethodGet, "http://gate.test/private", nil)
	request.Header.Set("Authorization", "Bearer "+sensitiveToken)
	request.Header.Set("Cookie", "session=top-secret-cookie")
	handler.ServeHTTP(httptest.NewRecorder(), request)
	if strings.Contains(logs.String(), sensitiveToken) ||
		strings.Contains(logs.String(), "top-secret-cookie") ||
		strings.Contains(logs.String(), "user-123") ||
		strings.Contains(logs.String(), `"claims"`) {
		t.Fatal("audit logs contain bearer credential material")
	}
	for _, event := range []string{"authentication", "authorization", "proxy", "discovery", "jwks"} {
		if !strings.Contains(logs.String(), `"event_kind":"`+event+`"`) {
			t.Errorf("audit logs missing %s event: %s", event, logs.String())
		}
	}

	metricsResponse := httptest.NewRecorder()
	handler.ServeHTTP(metricsResponse, httptest.NewRequest(http.MethodGet, "http://gate.test/_oidcgate/metrics", nil))
	if metricsResponse.Code != http.StatusOK {
		t.Fatalf("metrics status=%d body=%s", metricsResponse.Code, metricsResponse.Body.String())
	}
	for _, metric := range []string{
		"oidcgate_http_requests_total",
		"oidcgate_http_request_duration_seconds",
		"oidcgate_authentication_total",
		"oidcgate_authorization_total",
		"oidcgate_token_validation_total",
		"oidcgate_jwks_refresh_total",
		"oidcgate_upstream_requests_total",
		"oidcgate_upstream_request_duration_seconds",
	} {
		if !strings.Contains(metricsResponse.Body.String(), metric) {
			t.Errorf("metrics output missing %s", metric)
		}
	}
	if strings.Contains(metricsResponse.Body.String(), "user-123") ||
		strings.Contains(metricsResponse.Body.String(), "/private") ||
		strings.Contains(metricsResponse.Body.String(), "engineering") {
		t.Fatal("high-cardinality identity or path appeared in metrics")
	}
}

func TestMissingBearerAndUnavailableProviderFailClosed(t *testing.T) {
	handler := newTestHandler(t, "http://127.0.0.1:1", false)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://gate.test/private", nil))
	if response.Code != http.StatusUnauthorized || !strings.Contains(response.Body.String(), "authentication_required") {
		t.Fatalf("missing bearer response=%d %s", response.Code, response.Body.String())
	}

	request := httptest.NewRequest(http.MethodGet, "http://gate.test/private", nil)
	request.Header.Set("Authorization", "Bearer header.payload.signature")
	response = httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), "oidc_provider_unavailable") {
		t.Fatalf("unavailable provider response=%d %s", response.Code, response.Body.String())
	}
}

func rsaPublicJWK(key *rsa.PublicKey, kid string) map[string]string {
	exponent := big.NewInt(int64(key.E)).Bytes()
	return map[string]string{
		"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256",
		"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(exponent),
	}
}

func signPipelineToken(t *testing.T, key *rsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	header, err := json.Marshal(map[string]string{"alg": "RS256", "kid": "pipeline-key", "typ": "at+jwt"})
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	unsigned := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(unsigned))
	signature, err := key.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(signature)
}
