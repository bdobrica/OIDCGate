package apierror

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"
)

func TestStablePublicErrorJSON(t *testing.T) {
	w := httptest.NewRecorder()
	WriteJSON(w, http.StatusUnauthorized, Error{Code: CodeInvalidBearerToken, Message: "The bearer token is malformed."})

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d", w.Code)
	}
	if got := w.Header().Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type = %q", got)
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("Cache-Control = %q", got)
	}

	var got map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"error": "invalid_bearer_token", "message": "The bearer token is malformed."}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("body = %#v, want %#v", got, want)
	}
}

func TestStableCodeValues(t *testing.T) {
	want := []Code{
		"authentication_required", "invalid_bearer_token", "token_expired",
		"invalid_issuer", "invalid_audience", "missing_scope",
		"group_not_allowed", "login_transaction_invalid",
		"login_transaction_expired", "oidc_provider_unavailable",
		"upstream_unavailable", "upstream_timeout", "request_too_large", "configuration_error",
	}
	got := []Code{
		CodeAuthenticationRequired, CodeInvalidBearerToken, CodeTokenExpired,
		CodeInvalidIssuer, CodeInvalidAudience, CodeMissingScope,
		CodeGroupNotAllowed, CodeLoginTransactionInvalid,
		CodeLoginTransactionExpired, CodeOIDCProviderUnavailable,
		CodeUpstreamUnavailable, CodeUpstreamTimeout, CodeRequestTooLarge, CodeConfigurationError,
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("codes = %#v, want %#v", got, want)
	}
}
