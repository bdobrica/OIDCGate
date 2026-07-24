// Package authn contains authentication-domain types. It does not establish
// cryptographic trust by itself.
package authn

import (
	"context"
	"time"
)

// Principal is the normalized identity consumed by authorization and proxy
// code. It deliberately contains no raw provider token or arbitrary claims.
type Principal struct {
	Subject     string
	Issuer      string
	Username    string
	Email       string
	DisplayName string
	Groups      []string
	Scopes      []string
	Audience    []string
	ClientID    string
	AuthTime    time.Time
	ExpiresAt   time.Time
	TokenID     string
	AuthMethod  string
}

type principalContextKey struct{}

// WithPrincipal attaches a validated principal to a request context without
// exposing provider credentials or arbitrary claims.
func WithPrincipal(ctx context.Context, principal Principal) context.Context {
	return context.WithValue(ctx, principalContextKey{}, principal)
}

// PrincipalFromContext returns the validated principal, if authentication
// established one for this request.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	principal, ok := ctx.Value(principalContextKey{}).(Principal)
	return principal, ok
}
