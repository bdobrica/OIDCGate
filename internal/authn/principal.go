// Package authn contains authentication-domain types. It does not establish
// cryptographic trust by itself.
package authn

import "time"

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
