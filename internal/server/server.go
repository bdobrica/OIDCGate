package server

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/bdobr/oidcgate/internal/config"
	gateproxy "github.com/bdobr/oidcgate/internal/proxy"
	"github.com/bdobr/oidcgate/pkg/protocol"
)

func New(cfg config.Config, logger *slog.Logger) (http.Handler, error) {
	target, err := url.Parse(cfg.Upstream.URL)
	if err != nil {
		return nil, err
	}
	identityHeaders := []string{cfg.Headers.Subject, cfg.Headers.User, cfg.Headers.Email, cfg.Headers.Groups, cfg.Headers.AuthMethod}
	upstream := gateproxy.New(target, cfg.Upstream.PreserveHost, identityHeaders)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /_oidcgate/health/live", func(w http.ResponseWriter, _ *http.Request) {
		jsonResponse(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /_oidcgate/health/ready", func(w http.ResponseWriter, _ *http.Request) {
		if !cfg.Development.AllowUnauthenticated {
			jsonResponse(w, http.StatusServiceUnavailable, map[string]string{"status": "not_ready", "reason": "authentication_not_initialized"})
			return
		}
		jsonResponse(w, http.StatusOK, map[string]string{"status": "ready"})
	})
	mux.HandleFunc("GET /_oidcgate/config", func(w http.ResponseWriter, _ *http.Request) {
		jsonResponse(w, http.StatusOK, protocol.ServiceMetadata{Version: 1, Issuer: cfg.OIDC.Issuer, DeviceClientID: cfg.OIDC.DeviceClientID, Scopes: cfg.OIDC.DeviceScopes, Audience: cfg.OIDC.Audience, TokenTransport: "authorization_bearer", ServiceID: cfg.OIDC.ServiceID})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if !cfg.Development.AllowUnauthenticated {
			w.Header().Set("WWW-Authenticate", `Bearer realm="oidcgate"`)
			jsonResponse(w, http.StatusUnauthorized, map[string]string{"error": "authentication_required", "message": "Send a valid bearer token or authenticate in a browser."})
			return
		}
		upstream.ServeHTTP(w, r)
	})
	return requestLog(logger, mux), nil
}

func requestLog(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		requestID := r.Header.Get("X-Request-ID")
		if requestID == "" {
			var b [16]byte
			_, _ = rand.Read(b[:])
			requestID = hex.EncodeToString(b[:])
		}
		w.Header().Set("X-Request-ID", requestID)
		next.ServeHTTP(w, r)
		logger.Info("request completed", "request_id", requestID, "method", r.Method, "path", r.URL.Path, "duration_ms", time.Since(start).Milliseconds())
	})
}

func jsonResponse(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
