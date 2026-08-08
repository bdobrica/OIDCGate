package authn

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/bdobr/oidcgate/internal/apierror"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
)

type IDTokenOptions struct {
	Issuer, ClientID                                             string
	AllowedSigningAlgorithms                                     []string
	ClockSkew                                                    time.Duration
	GroupClaim                                                   string
	MaxTokenSize, MaxClaimsSize, MaxClaimValueSize, MaxListItems int
	Now                                                          func() time.Time
}

type IDTokenValidator struct {
	keys    KeySource
	opts    IDTokenOptions
	allowed map[string]jwa.SignatureAlgorithm
}

func NewIDTokenValidator(keys KeySource, opts IDTokenOptions) (*IDTokenValidator, error) {
	if keys == nil || opts.Issuer == "" || opts.ClientID == "" {
		return nil, errors.New("ID token validator requires keys, issuer, and client ID")
	}
	if opts.ClockSkew < 0 || opts.MaxTokenSize <= 0 || opts.MaxClaimsSize <= 0 || opts.MaxClaimValueSize <= 0 || opts.MaxListItems <= 0 {
		return nil, errors.New("ID token validator limits and clock skew are invalid")
	}
	allowed := make(map[string]jwa.SignatureAlgorithm, len(opts.AllowedSigningAlgorithms))
	for _, name := range opts.AllowedSigningAlgorithms {
		algorithm, ok := jwa.LookupSignatureAlgorithm(name)
		if !ok || algorithm.IsSymmetric() || name == "none" {
			return nil, errors.New("ID token signing algorithm is not allowed")
		}
		allowed[name] = algorithm
	}
	if len(allowed) == 0 {
		return nil, errors.New("ID token validator requires an allowed signing algorithm")
	}
	if opts.GroupClaim == "" {
		opts.GroupClaim = "groups"
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &IDTokenValidator{keys: keys, opts: opts, allowed: allowed}, nil
}

func (v *IDTokenValidator) Validate(ctx context.Context, compact, expectedNonce string, scopes []string) (Principal, error) {
	if expectedNonce == "" || len(compact) == 0 || len(compact) > v.opts.MaxTokenSize {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "ID token or expected nonce is invalid")
	}
	parts := strings.Split(compact, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "ID token is not a compact signed JWT")
	}
	headerBytes, err := decodeSegment(parts[0], v.opts.MaxClaimValueSize)
	if err != nil {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "ID token header is invalid")
	}
	var header struct {
		Algorithm string          `json:"alg"`
		KeyID     string          `json:"kid"`
		Critical  json.RawMessage `json:"crit"`
	}
	if decodeJSONObject(headerBytes, &header) != nil || header.Algorithm == "" || header.KeyID == "" || len(header.Critical) != 0 {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "ID token protected header is invalid")
	}
	algorithm, ok := v.allowed[header.Algorithm]
	if !ok {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "ID token signing algorithm is not allowed")
	}
	rawKey, found, err := v.keys.Lookup(ctx, header.KeyID)
	if err != nil {
		return Principal{}, invalid(apierror.CodeOIDCProviderUnavailable, "ID token signing key lookup failed")
	}
	if !found {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "ID token signing key is unknown")
	}
	key, err := jwk.ParseKey(rawKey)
	if err != nil || key.Validate() != nil || !compatibleAlgorithm(header.Algorithm, key.KeyType().String()) {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "ID token signing key is incompatible")
	}
	payload, err := jws.Verify([]byte(compact), jws.WithKey(algorithm, key))
	if err != nil || len(payload) > v.opts.MaxClaimsSize {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "ID token signature or claims size is invalid")
	}
	return v.normalizeIDToken(payload, expectedNonce, scopes)
}

func (v *IDTokenValidator) normalizeIDToken(payload []byte, expectedNonce string, scopes []string) (Principal, error) {
	var claims map[string]any
	if decodeJSONObject(payload, &claims) != nil || checkClaimBounds(claims, v.opts.MaxClaimValueSize, v.opts.MaxListItems) != nil {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "ID token claims are invalid")
	}
	issuer, issuerOK := stringClaim(claims, "iss")
	subject, subjectOK := stringClaim(claims, "sub")
	audience, audienceOK := stringListClaim(claims, "aud", v.opts.MaxListItems, true)
	nonce, nonceOK := stringClaim(claims, "nonce")
	if !issuerOK || issuer != v.opts.Issuer || !subjectOK || subject == "" || !audienceOK || !contains(audience, v.opts.ClientID) || !nonceOK || nonce != expectedNonce {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "ID token identity, audience, or nonce is invalid")
	}
	azp, azpOK := optionalStringClaim(claims, "azp")
	if !azpOK || len(audience) > 1 && azp != v.opts.ClientID || azp != "" && azp != v.opts.ClientID {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "ID token authorized party is invalid")
	}
	now := v.opts.Now()
	expiresAt, expOK := numericDate(claims, "exp")
	issuedAt, iatPresent, iatOK := optionalNumericDate(claims, "iat")
	if !expOK || !now.Before(expiresAt.Add(v.opts.ClockSkew)) || !iatOK || !iatPresent || issuedAt.After(now.Add(v.opts.ClockSkew)) {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "ID token time claims are invalid")
	}
	groups, groupsOK := optionalStringListClaim(claims, v.opts.GroupClaim, v.opts.MaxListItems)
	username, usernameOK := optionalStringClaim(claims, "preferred_username")
	email, emailOK := optionalStringClaim(claims, "email")
	displayName, nameOK := optionalStringClaim(claims, "name")
	authTime, _, authTimeOK := optionalNumericDate(claims, "auth_time")
	if !groupsOK || !usernameOK || !emailOK || !nameOK || !authTimeOK {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "ID token profile claims are invalid")
	}
	return Principal{Subject: subject, Issuer: issuer, Username: username, Email: email, DisplayName: displayName, Groups: groups, Scopes: append([]string(nil), scopes...), Audience: audience, ClientID: v.opts.ClientID, AuthTime: authTime, ExpiresAt: expiresAt, AuthMethod: "browser"}, nil
}
