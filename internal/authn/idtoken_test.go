package authn

import (
	"context"
	"testing"
	"time"
)

func TestIDTokenValidatorNormalizesBrowserPrincipal(t *testing.T) {
	f := newTokenFixture(t)
	v, err := NewIDTokenValidator(f.keys(t), IDTokenOptions{Issuer: f.issuer, ClientID: "browser-client", AllowedSigningAlgorithms: []string{"RS256"}, ClockSkew: 30 * time.Second, GroupClaim: "groups", MaxTokenSize: 16 << 10, MaxClaimsSize: 12 << 10, MaxClaimValueSize: 4 << 10, MaxListItems: 100, Now: func() time.Time { return f.now }})
	if err != nil {
		t.Fatal(err)
	}
	claims := f.validClaims()
	claims["aud"] = "browser-client"
	claims["nonce"] = "expected"
	claims["groups"] = []string{"engineering"}
	claims["preferred_username"] = "ada"
	claims["email"] = "ada@example.test"
	p, err := v.Validate(context.Background(), f.sign(t, claims, map[string]any{"alg": "RS256", "kid": f.keyID, "typ": "JWT"}, f.privateKey), "expected", []string{"openid", "oidcgate.access"})
	if err != nil || p.Subject != "user-123" || p.AuthMethod != "browser" || p.ClientID != "browser-client" || len(p.Groups) != 1 {
		t.Fatalf("principal=%+v err=%v", p, err)
	}
}

func TestIDTokenValidatorRejectsNonceAndTrustFailures(t *testing.T) {
	f := newTokenFixture(t)
	v, err := NewIDTokenValidator(f.keys(t), IDTokenOptions{Issuer: f.issuer, ClientID: "browser-client", AllowedSigningAlgorithms: []string{"RS256"}, ClockSkew: 30 * time.Second, GroupClaim: "groups", MaxTokenSize: 16 << 10, MaxClaimsSize: 12 << 10, MaxClaimValueSize: 4 << 10, MaxListItems: 100, Now: func() time.Time { return f.now }})
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		mutate func(map[string]any)
	}{
		{name: "nonce", mutate: func(c map[string]any) { c["nonce"] = "wrong" }},
		{name: "audience", mutate: func(c map[string]any) { c["aud"] = "another-client" }},
		{name: "issuer", mutate: func(c map[string]any) { c["iss"] = "https://attacker.test" }},
		{name: "expired", mutate: func(c map[string]any) { c["exp"] = f.now.Add(-31 * time.Second).Unix() }},
		{name: "missing issued at", mutate: func(c map[string]any) { delete(c, "iat") }},
		{name: "multiple audience without azp", mutate: func(c map[string]any) { c["aud"] = []string{"browser-client", "other"} }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			claims := f.validClaims()
			claims["aud"] = "browser-client"
			claims["nonce"] = "expected"
			tt.mutate(claims)
			token := f.sign(t, claims, map[string]any{"alg": "RS256", "kid": f.keyID}, f.privateKey)
			if _, err := v.Validate(context.Background(), token, "expected", nil); err == nil {
				t.Fatal("invalid ID token accepted")
			}
		})
	}
}
