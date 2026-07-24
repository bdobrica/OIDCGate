package authn

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bdobr/oidcgate/internal/apierror"
)

type staticKeys struct {
	keys map[string]json.RawMessage
	err  error
}

func (s staticKeys) Lookup(_ context.Context, kid string) (json.RawMessage, bool, error) {
	if s.err != nil {
		return nil, false, s.err
	}
	key, ok := s.keys[kid]
	return key, ok, nil
}

func TestTokenValidatorNormalizesValidAccessToken(t *testing.T) {
	fixture := newTokenFixture(t)
	validator := fixture.validator(t, TokenOptions{
		RequiredScopes:      []string{"oidcgate.access", "read"},
		RequiredClaims:      []string{"department"},
		AuthorizedClientIDs: []string{"cli-client"},
	})
	claims := fixture.validClaims()
	claims["aud"] = []string{"another-api", fixture.audience}
	claims["scp"] = []string{"read", "oidcgate.access", "extra"}
	claims["preferred_username"] = "ada"
	claims["email"] = "ada@example.test"
	claims["name"] = "Ada Lovelace"
	claims["groups"] = []string{"engineering", "platform"}
	claims["cid"] = "cli-client"
	claims["auth_time"] = fixture.now.Add(-time.Minute).Unix()
	claims["jti"] = "token-123"
	claims["department"] = "computing"

	principal, err := validator.Validate(context.Background(), fixture.sign(t, claims, nil, fixture.privateKey))
	if err != nil {
		t.Fatal(err)
	}
	if principal.Subject != "user-123" || principal.Issuer != fixture.issuer || principal.Username != "ada" || principal.Email != "ada@example.test" || principal.DisplayName != "Ada Lovelace" {
		t.Fatalf("unexpected normalized identity: %+v", principal)
	}
	if principal.ClientID != "cli-client" || principal.TokenID != "token-123" || principal.AuthMethod != "bearer" {
		t.Fatalf("unexpected normalized metadata: %+v", principal)
	}
	if len(principal.Audience) != 2 || len(principal.Scopes) != 3 || len(principal.Groups) != 2 {
		t.Fatalf("unexpected normalized lists: %+v", principal)
	}
	if !principal.ExpiresAt.Equal(fixture.now.Add(time.Hour)) || !principal.AuthTime.Equal(fixture.now.Add(-time.Minute)) {
		t.Fatalf("unexpected normalized times: %+v", principal)
	}
}

func TestTokenValidatorRejectsTrustAndClaimFailures(t *testing.T) {
	fixture := newTokenFixture(t)
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name       string
		mutate     func(map[string]any, map[string]any)
		options    TokenOptions
		signingKey *rsa.PrivateKey
		wantCode   apierror.Code
	}{
		{name: "wrong issuer", mutate: claim("iss", "https://attacker.example"), wantCode: apierror.CodeInvalidIssuer},
		{name: "wrong audience", mutate: claim("aud", "other-api"), wantCode: apierror.CodeInvalidAudience},
		{name: "missing audience", mutate: removeClaim("aud"), wantCode: apierror.CodeInvalidAudience},
		{name: "missing subject", mutate: removeClaim("sub"), wantCode: apierror.CodeInvalidBearerToken},
		{name: "empty subject", mutate: claim("sub", ""), wantCode: apierror.CodeInvalidBearerToken},
		{name: "missing expiration", mutate: removeClaim("exp"), wantCode: apierror.CodeInvalidBearerToken},
		{name: "expired beyond skew", mutate: claim("exp", fixture.now.Add(-31*time.Second).Unix()), wantCode: apierror.CodeTokenExpired},
		{name: "not before beyond skew", mutate: claim("nbf", fixture.now.Add(31*time.Second).Unix()), wantCode: apierror.CodeInvalidBearerToken},
		{name: "future issued at beyond skew", mutate: claim("iat", fixture.now.Add(31*time.Second).Unix()), wantCode: apierror.CodeInvalidBearerToken},
		{name: "invalid issued at", mutate: claim("iat", "now"), wantCode: apierror.CodeInvalidBearerToken},
		{name: "ID token use", mutate: claim("token_use", "id"), wantCode: apierror.CodeInvalidBearerToken},
		{name: "ID token header", mutate: header("typ", "id+jwt"), wantCode: apierror.CodeInvalidBearerToken},
		{name: "missing required scope", mutate: claim("scp", []string{"read"}), options: TokenOptions{RequiredScopes: []string{"oidcgate.access"}}, wantCode: apierror.CodeMissingScope},
		{name: "missing scope claim", mutate: removeClaim("scp"), options: TokenOptions{RequiredScopes: []string{"oidcgate.access"}}, wantCode: apierror.CodeMissingScope},
		{name: "missing configured claim", mutate: func(claims, _ map[string]any) { delete(claims, "department") }, options: TokenOptions{RequiredClaims: []string{"department"}}, wantCode: apierror.CodeInvalidBearerToken},
		{name: "unauthorized client", mutate: claim("cid", "browser-client"), options: TokenOptions{AuthorizedClientIDs: []string{"cli-client"}}, wantCode: apierror.CodeInvalidBearerToken},
		{name: "missing authorized client", options: TokenOptions{AuthorizedClientIDs: []string{"cli-client"}}, wantCode: apierror.CodeInvalidBearerToken},
		{name: "invalid groups", mutate: claim("groups", []any{"engineering", 7}), wantCode: apierror.CodeInvalidBearerToken},
		{name: "header control in identity", mutate: claim("preferred_username", "ada\r\nX-Forged: true"), wantCode: apierror.CodeInvalidBearerToken},
		{name: "wrong signature", signingKey: otherKey, wantCode: apierror.CodeInvalidBearerToken},
		{name: "unknown key", mutate: header("kid", "missing"), wantCode: apierror.CodeInvalidBearerToken},
		{name: "critical header", mutate: header("crit", []string{"custom"}), wantCode: apierror.CodeInvalidBearerToken},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			claims := fixture.validClaims()
			claims["department"] = "computing"
			headers := map[string]any{"alg": "RS256", "kid": fixture.keyID, "typ": "at+jwt"}
			if test.mutate != nil {
				test.mutate(claims, headers)
			}
			key := test.signingKey
			if key == nil {
				key = fixture.privateKey
			}
			validator := fixture.validator(t, test.options)
			_, err := validator.Validate(context.Background(), fixture.sign(t, claims, headers, key))
			assertValidationCode(t, err, test.wantCode)
		})
	}
}

func TestTokenValidatorRejectsAlgorithmAndKeyConfusion(t *testing.T) {
	fixture := newTokenFixture(t)
	claims := fixture.validClaims()

	t.Run("none", func(t *testing.T) {
		headerBytes, _ := json.Marshal(map[string]any{"alg": "none", "kid": fixture.keyID})
		claimBytes, _ := json.Marshal(claims)
		token := encode(headerBytes) + "." + encode(claimBytes) + ".ignored"
		_, err := fixture.validator(t, TokenOptions{}).Validate(context.Background(), token)
		assertValidationCode(t, err, apierror.CodeInvalidBearerToken)
	})

	t.Run("HMAC with RSA public key bytes", func(t *testing.T) {
		headerBytes, _ := json.Marshal(map[string]any{"alg": "HS256", "kid": fixture.keyID})
		claimBytes, _ := json.Marshal(claims)
		unsigned := encode(headerBytes) + "." + encode(claimBytes)
		mac := hmac.New(sha256.New, fixture.publicDER)
		_, _ = mac.Write([]byte(unsigned))
		_, err := fixture.validator(t, TokenOptions{}).Validate(context.Background(), unsigned+"."+encode(mac.Sum(nil)))
		assertValidationCode(t, err, apierror.CodeInvalidBearerToken)
	})

	t.Run("symmetric JWK presented for RSA", func(t *testing.T) {
		secret := encode([]byte("01234567890123456789012345678901"))
		keys := staticKeys{keys: map[string]json.RawMessage{fixture.keyID: json.RawMessage(`{"kty":"oct","kid":"key-1","k":"` + secret + `"}`)}}
		validator := fixture.validatorWithKeys(t, TokenOptions{}, keys)
		_, err := validator.Validate(context.Background(), fixture.sign(t, claims, nil, fixture.privateKey))
		assertValidationCode(t, err, apierror.CodeInvalidBearerToken)
	})

	t.Run("JWK algorithm mismatch", func(t *testing.T) {
		key := fixture.jwk(t)
		var fields map[string]any
		if err := json.Unmarshal(key, &fields); err != nil {
			t.Fatal(err)
		}
		fields["alg"] = "RS512"
		key, _ = json.Marshal(fields)
		validator := fixture.validatorWithKeys(t, TokenOptions{}, staticKeys{keys: map[string]json.RawMessage{fixture.keyID: key}})
		_, err := validator.Validate(context.Background(), fixture.sign(t, claims, nil, fixture.privateKey))
		assertValidationCode(t, err, apierror.CodeInvalidBearerToken)
	})
}

func TestTokenValidatorEnforcesBoundsAndSyntax(t *testing.T) {
	fixture := newTokenFixture(t)
	validator := fixture.validator(t, TokenOptions{MaxTokenSize: 700, MaxClaimsSize: 500, MaxClaimValueSize: 64, MaxListItems: 3})
	tests := []struct {
		name  string
		token func(*testing.T) string
	}{
		{name: "empty", token: func(*testing.T) string { return "" }},
		{name: "not compact", token: func(*testing.T) string { return "one.two" }},
		{name: "oversized token", token: func(*testing.T) string { return strings.Repeat("x", 701) }},
		{name: "oversized string claim", token: func(t *testing.T) string {
			claims := fixture.validClaims()
			claims["name"] = strings.Repeat("x", 65)
			return fixture.sign(t, claims, nil, fixture.privateKey)
		}},
		{name: "oversized list claim", token: func(t *testing.T) string {
			claims := fixture.validClaims()
			claims["groups"] = []string{"a", "b", "c", "d"}
			return fixture.sign(t, claims, nil, fixture.privateKey)
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := validator.Validate(context.Background(), test.token(t))
			assertValidationCode(t, err, apierror.CodeInvalidBearerToken)
		})
	}
}

func TestTokenValidatorSkewBoundariesAndScopeFormats(t *testing.T) {
	fixture := newTokenFixture(t)
	validator := fixture.validator(t, TokenOptions{RequiredScopes: []string{"oidcgate.access"}})
	claims := fixture.validClaims()
	claims["exp"] = fixture.now.Add(-29 * time.Second).Unix()
	claims["nbf"] = fixture.now.Add(30 * time.Second).Unix()
	claims["iat"] = fixture.now.Add(30 * time.Second).Unix()
	delete(claims, "scp")
	claims["scope"] = "openid oidcgate.access profile"
	if _, err := validator.Validate(context.Background(), fixture.sign(t, claims, nil, fixture.privateKey)); err != nil {
		t.Fatalf("expected skew boundary and scope string to validate: %v", err)
	}
}

func TestTokenValidatorReportsKeySourceOutage(t *testing.T) {
	fixture := newTokenFixture(t)
	validator := fixture.validatorWithKeys(t, TokenOptions{}, staticKeys{err: errors.New("provider unavailable")})
	_, err := validator.Validate(context.Background(), fixture.sign(t, fixture.validClaims(), nil, fixture.privateKey))
	assertValidationCode(t, err, apierror.CodeOIDCProviderUnavailable)
}

func TestNewTokenValidatorRejectsUnsafeOptions(t *testing.T) {
	fixture := newTokenFixture(t)
	base := fixture.options(TokenOptions{})
	base.AllowedSigningAlgorithms = []string{"HS256"}
	if _, err := NewTokenValidator(fixture.keys(t), base); err == nil {
		t.Fatal("expected symmetric algorithm to be rejected")
	}
	base = fixture.options(TokenOptions{})
	base.ClockSkew = -time.Second
	if _, err := NewTokenValidator(fixture.keys(t), base); err == nil {
		t.Fatal("expected negative skew to be rejected")
	}
}

type tokenFixture struct {
	privateKey *rsa.PrivateKey
	publicDER  []byte
	keyID      string
	issuer     string
	audience   string
	now        time.Time
}

func newTokenFixture(t *testing.T) tokenFixture {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return tokenFixture{privateKey: key, publicDER: key.PublicKey.N.Bytes(), keyID: "key-1", issuer: "https://issuer.example/oauth2/default", audience: "api://oidcgate", now: time.Unix(2_000_000_000, 0)}
}

func (f tokenFixture) validClaims() map[string]any {
	return map[string]any{"iss": f.issuer, "aud": f.audience, "sub": "user-123", "exp": f.now.Add(time.Hour).Unix(), "iat": f.now.Add(-time.Minute).Unix(), "scp": []string{"oidcgate.access"}, "token_use": "access"}
}

func (f tokenFixture) options(overrides TokenOptions) TokenOptions {
	base := TokenOptions{Issuer: f.issuer, Audience: f.audience, AllowedSigningAlgorithms: []string{"RS256"}, ClockSkew: 30 * time.Second, GroupClaim: "groups", MaxTokenSize: 16 << 10, MaxClaimsSize: 12 << 10, MaxClaimValueSize: 4 << 10, MaxListItems: 100, Now: func() time.Time { return f.now }}
	if overrides.RequiredScopes != nil {
		base.RequiredScopes = overrides.RequiredScopes
	}
	if overrides.RequiredClaims != nil {
		base.RequiredClaims = overrides.RequiredClaims
	}
	if overrides.AuthorizedClientIDs != nil {
		base.AuthorizedClientIDs = overrides.AuthorizedClientIDs
	}
	if overrides.MaxTokenSize != 0 {
		base.MaxTokenSize = overrides.MaxTokenSize
	}
	if overrides.MaxClaimsSize != 0 {
		base.MaxClaimsSize = overrides.MaxClaimsSize
	}
	if overrides.MaxClaimValueSize != 0 {
		base.MaxClaimValueSize = overrides.MaxClaimValueSize
	}
	if overrides.MaxListItems != 0 {
		base.MaxListItems = overrides.MaxListItems
	}
	return base
}

func (f tokenFixture) keys(t *testing.T) staticKeys {
	return staticKeys{keys: map[string]json.RawMessage{f.keyID: f.jwk(t)}}
}
func (f tokenFixture) validator(t *testing.T, options TokenOptions) *TokenValidator {
	return f.validatorWithKeys(t, options, f.keys(t))
}
func (f tokenFixture) validatorWithKeys(t *testing.T, options TokenOptions, keys staticKeys) *TokenValidator {
	t.Helper()
	validator, err := NewTokenValidator(keys, f.options(options))
	if err != nil {
		t.Fatal(err)
	}
	return validator
}
func (f tokenFixture) jwk(t *testing.T) json.RawMessage {
	t.Helper()
	exponent := make([]byte, 4)
	binary.BigEndian.PutUint32(exponent, uint32(f.privateKey.PublicKey.E))
	exponent = []byte(strings.TrimLeft(string(exponent), "\x00"))
	raw, err := json.Marshal(map[string]any{"kty": "RSA", "kid": f.keyID, "use": "sig", "alg": "RS256", "n": encode(f.privateKey.PublicKey.N.Bytes()), "e": encode(exponent)})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
func (f tokenFixture) sign(t *testing.T, claims, headers map[string]any, key *rsa.PrivateKey) string {
	t.Helper()
	if headers == nil {
		headers = map[string]any{"alg": "RS256", "kid": f.keyID, "typ": "at+jwt"}
	}
	headerBytes, err := json.Marshal(headers)
	if err != nil {
		t.Fatal(err)
	}
	claimBytes, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	unsigned := encode(headerBytes) + "." + encode(claimBytes)
	digest := sha256.Sum256([]byte(unsigned))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return unsigned + "." + encode(signature)
}
func encode(value []byte) string { return base64.RawURLEncoding.EncodeToString(value) }
func claim(name string, value any) func(map[string]any, map[string]any) {
	return func(claims, _ map[string]any) { claims[name] = value }
}
func removeClaim(name string) func(map[string]any, map[string]any) {
	return func(claims, _ map[string]any) { delete(claims, name) }
}
func header(name string, value any) func(map[string]any, map[string]any) {
	return func(_ map[string]any, headers map[string]any) { headers[name] = value }
}
func assertValidationCode(t *testing.T, err error, code apierror.Code) {
	t.Helper()
	var validationError *ValidationError
	if !errors.As(err, &validationError) {
		t.Fatalf("expected validation error, got %v", err)
	}
	if validationError.Code != code {
		t.Fatalf("expected code %q, got %q (%v)", code, validationError.Code, err)
	}
	if strings.Contains(validationError.Error(), "eyJ") {
		t.Fatal("validation error leaked token material")
	}
}
