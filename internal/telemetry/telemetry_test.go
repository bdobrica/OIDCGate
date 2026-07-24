package telemetry

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestMetricLabelsAreBounded(t *testing.T) {
	metrics := NewMetrics()
	for i := 0; i < 100; i++ {
		metrics.ObserveHTTP("CUSTOM-"+string(rune(i)), "/users/"+string(rune(i)), 700+i, time.Millisecond)
		metrics.Authentication("untrusted-"+string(rune(i)), "invented")
		metrics.Authorization("invented", "raw-user-controlled-reason-"+string(rune(i)))
		metrics.TokenValidation("invented", "raw-token-error-"+string(rune(i)))
	}
	response := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	body := response.Body.String()
	for _, want := range []string{
		`method="OTHER",route="other",status_class="unknown"`,
		`method="other",result="other"`,
		`reason="other",result="other"`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("metrics missing bounded labels %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "raw-user") || strings.Contains(body, "/users/") || strings.Contains(body, "CUSTOM-") {
		t.Fatal("unbounded input appeared in metric labels")
	}
}

func TestRedactingHandlerRemovesCredentialsAndClaims(t *testing.T) {
	var output bytes.Buffer
	logger := slog.New(RedactingHandler(slog.NewJSONHandler(&output, nil))).With("cookie", "session-cookie")
	logger.Info("test",
		"authorization", "Bearer header.payload.signature",
		"access_token", "access-secret",
		"authorization_code", "code-secret",
		"client_secret", "client-secret",
		"claims", `{"sub":"sensitive-user"}`,
		"safe", "kept",
		"error", errors.New("provider rejected client_secret=error-secret"),
		"nested", slog.GroupValue(slog.String("refresh_token", "refresh-secret")),
	)
	got := output.String()
	for _, forbidden := range []string{"session-cookie", "header.payload.signature", "access-secret", "code-secret", "client-secret", "sensitive-user", "refresh-secret", "error-secret"} {
		if strings.Contains(got, forbidden) {
			t.Fatalf("credential %q appeared in log: %s", forbidden, got)
		}
	}
	if !strings.Contains(got, `"safe":"kept"`) {
		t.Fatalf("safe field was removed: %s", got)
	}
}

func TestSubjectHashIsStableAndDoesNotExposeSubject(t *testing.T) {
	first := SubjectHash("user@example.test")
	if first == "" || first != SubjectHash("user@example.test") || strings.Contains(first, "user") {
		t.Fatalf("unexpected subject hash %q", first)
	}
}
