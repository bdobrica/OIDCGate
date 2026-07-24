// Package telemetry centralizes bounded metrics and sanitized audit logging.
package telemetry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"
)

type Metrics struct {
	httpRequests     *prometheus.CounterVec
	httpDuration     *prometheus.HistogramVec
	authentication   *prometheus.CounterVec
	authorization    *prometheus.CounterVec
	tokenValidation  *prometheus.CounterVec
	jwksRefresh      *prometheus.CounterVec
	jwksRefreshError *prometheus.CounterVec
	upstreamRequests *prometheus.CounterVec
	upstreamDuration *prometheus.HistogramVec
	registry         *prometheus.Registry
}

func NewMetrics() *Metrics {
	m := &Metrics{registry: prometheus.NewRegistry()}
	m.httpRequests = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "oidcgate_http_requests_total", Help: "HTTP requests handled by OIDCGate."}, []string{"method", "route", "status_class"})
	m.httpDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "oidcgate_http_request_duration_seconds", Help: "HTTP request duration.", Buckets: prometheus.DefBuckets}, []string{"method", "route"})
	m.authentication = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "oidcgate_authentication_total", Help: "Authentication decisions."}, []string{"method", "result"})
	m.authorization = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "oidcgate_authorization_total", Help: "Authorization decisions."}, []string{"result", "reason"})
	m.tokenValidation = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "oidcgate_token_validation_total", Help: "Access-token validation results."}, []string{"result", "reason"})
	m.jwksRefresh = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "oidcgate_jwks_refresh_total", Help: "JWKS refresh attempts."}, []string{"result", "trigger"})
	m.jwksRefreshError = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "oidcgate_jwks_refresh_errors_total", Help: "Failed JWKS refresh attempts."}, []string{"trigger"})
	m.upstreamRequests = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "oidcgate_upstream_requests_total", Help: "Requests sent to the upstream."}, []string{"status_class"})
	m.upstreamDuration = prometheus.NewHistogramVec(prometheus.HistogramOpts{Name: "oidcgate_upstream_request_duration_seconds", Help: "Upstream request duration.", Buckets: prometheus.DefBuckets}, nil)
	m.registry.MustRegister(m.httpRequests, m.httpDuration, m.authentication, m.authorization, m.tokenValidation, m.jwksRefresh, m.jwksRefreshError, m.upstreamRequests, m.upstreamDuration)
	return m
}

func (m *Metrics) Handler() http.Handler {
	return promhttp.HandlerFor(m.registry, promhttp.HandlerOpts{})
}

func (m *Metrics) ObserveHTTP(method, route string, status int, duration time.Duration) {
	method, route = boundedMethod(method), boundedRoute(route)
	m.httpRequests.WithLabelValues(method, route, statusClass(status)).Inc()
	m.httpDuration.WithLabelValues(method, route).Observe(duration.Seconds())
}

func (m *Metrics) Authentication(method, result string) {
	m.authentication.WithLabelValues(boundedAuthMethod(method), oneOf(result, "allowed", "denied", "required", "unavailable")).Inc()
}

func (m *Metrics) Authorization(result, reason string) {
	m.authorization.WithLabelValues(oneOf(result, "allowed", "denied"), boundedReason(reason)).Inc()
}

func (m *Metrics) TokenValidation(result, reason string) {
	m.tokenValidation.WithLabelValues(oneOf(result, "valid", "invalid", "unavailable"), boundedReason(reason)).Inc()
}

func (m *Metrics) JWKSRefresh(result, trigger string) {
	result = oneOf(result, "success", "error")
	trigger = oneOf(trigger, "startup", "periodic", "unknown_kid")
	m.jwksRefresh.WithLabelValues(result, trigger).Inc()
	if result == "error" {
		m.jwksRefreshError.WithLabelValues(trigger).Inc()
	}
}

func (m *Metrics) ObserveUpstream(status int, duration time.Duration) {
	m.upstreamRequests.WithLabelValues(statusClass(status)).Inc()
	m.upstreamDuration.WithLabelValues().Observe(duration.Seconds())
}

func Audit(logger *slog.Logger, level slog.Level, event, result string, attrs ...slog.Attr) {
	base := []slog.Attr{slog.String("event_kind", oneOf(event, "authentication", "authorization", "proxy", "discovery", "jwks")), slog.String("result", safeToken(result))}
	logger.LogAttrs(context.Background(), level, "audit event", append(base, attrs...)...)
}

func SubjectHash(subject string) string {
	if subject == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(subject))
	return hex.EncodeToString(sum[:16])
}

func Route(path string) string {
	switch path {
	case "/_oidcgate/health/live":
		return "health_live"
	case "/_oidcgate/health/ready":
		return "health_ready"
	case "/_oidcgate/config":
		return "config"
	case "/_oidcgate/metrics":
		return "metrics"
	default:
		return "proxy"
	}
}

func boundedMethod(value string) string {
	switch value {
	case http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions:
		return value
	default:
		return "OTHER"
	}
}

func boundedRoute(value string) string {
	return oneOf(value, "health_live", "health_ready", "config", "metrics", "proxy")
}

func boundedAuthMethod(value string) string {
	return oneOf(value, "bearer", "development", "none")
}

func boundedReason(value string) string {
	switch value {
	case "none", "authentication_required", "invalid_bearer_token", "token_expired",
		"invalid_issuer", "invalid_audience", "oidc_provider_unavailable",
		"missing_scope", "group_not_allowed":
		return value
	default:
		return "other"
	}
}

func oneOf(value string, allowed ...string) string {
	for _, item := range allowed {
		if value == item {
			return value
		}
	}
	return "other"
}

func safeToken(value string) string {
	if value == "" {
		return "none"
	}
	for _, r := range value {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_') {
			return "other"
		}
	}
	return value
}

func statusClass(status int) string {
	if status < 100 || status > 599 {
		return "unknown"
	}
	return strconv.Itoa(status/100) + "xx"
}
