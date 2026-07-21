package server

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/bdobr/oidcgate/internal/config"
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

func newTestHandler(t *testing.T, upstream string, dev bool) http.Handler {
	t.Helper()
	cfg := config.Config{Upstream: config.Upstream{URL: upstream}, Development: config.Development{AllowUnauthenticated: dev}}
	h, err := New(cfg, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return h
}
