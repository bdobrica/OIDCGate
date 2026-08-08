// Package apierror defines the stable, sanitized error contract exposed to
// OIDCGate clients.
package apierror

import (
	"encoding/json"
	"net/http"
)

// Code is a stable machine-readable public error code.
type Code string

const (
	CodeAuthenticationRequired  Code = "authentication_required"
	CodeInvalidBearerToken      Code = "invalid_bearer_token"
	CodeTokenExpired            Code = "token_expired"
	CodeInvalidIssuer           Code = "invalid_issuer"
	CodeInvalidAudience         Code = "invalid_audience"
	CodeMissingScope            Code = "missing_scope"
	CodeGroupNotAllowed         Code = "group_not_allowed"
	CodeLoginTransactionInvalid Code = "login_transaction_invalid"
	CodeLoginTransactionExpired Code = "login_transaction_expired"
	CodeOIDCProviderUnavailable Code = "oidc_provider_unavailable"
	CodeUpstreamUnavailable     Code = "upstream_unavailable"
	CodeUpstreamTimeout         Code = "upstream_timeout"
	CodeRequestTooLarge         Code = "request_too_large"
	CodeConfigurationError      Code = "configuration_error"
)

// Error is safe to serialize to an untrusted client. Internal causes must be
// logged separately and must never be added to this type.
type Error struct {
	Code    Code   `json:"error"`
	Message string `json:"message"`
}

func (e Error) Error() string {
	return string(e.Code) + ": " + e.Message
}

// WriteJSON writes a public error without caching it.
func WriteJSON(w http.ResponseWriter, status int, public Error) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(public)
}
