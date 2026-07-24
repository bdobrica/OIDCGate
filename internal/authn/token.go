package authn

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/bdobr/oidcgate/internal/apierror"
	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
)

const bearerAuthMethod = "bearer"

// KeySource resolves a single JWK by its provider-assigned key ID.
type KeySource interface {
	Lookup(context.Context, string) (json.RawMessage, bool, error)
}

// TokenOptions defines all local trust decisions and resource bounds.
type TokenOptions struct {
	Issuer                   string
	Audience                 string
	AllowedSigningAlgorithms []string
	ClockSkew                time.Duration
	RequiredScopes           []string
	RequiredClaims           []string
	AuthorizedClientIDs      []string
	GroupClaim               string
	MaxTokenSize             int
	MaxClaimsSize            int
	MaxClaimValueSize        int
	MaxListItems             int
	Now                      func() time.Time
}

// ValidationError contains a safe public classification and a non-sensitive
// internal reason. It never includes the token, signature, key, or claim values.
type ValidationError struct {
	Code   apierror.Code
	Reason string
}

func (e *ValidationError) Error() string { return e.Reason }

// TokenValidator verifies provider-issued JWT access tokens and normalizes the
// selected claims. It is safe for concurrent use.
type TokenValidator struct {
	keys    KeySource
	options TokenOptions
	allowed map[string]jwa.SignatureAlgorithm
	clients map[string]struct{}
}

func NewTokenValidator(keys KeySource, options TokenOptions) (*TokenValidator, error) {
	if keys == nil {
		return nil, errors.New("token validator requires a key source")
	}
	if options.Issuer == "" || options.Audience == "" {
		return nil, errors.New("token validator requires issuer and audience")
	}
	if options.ClockSkew < 0 {
		return nil, errors.New("token validator clock skew must not be negative")
	}
	if options.GroupClaim == "" {
		options.GroupClaim = "groups"
	}
	if options.MaxTokenSize <= 0 || options.MaxClaimsSize <= 0 || options.MaxClaimValueSize <= 0 || options.MaxListItems <= 0 {
		return nil, errors.New("token validator limits must be positive")
	}
	allowed := make(map[string]jwa.SignatureAlgorithm, len(options.AllowedSigningAlgorithms))
	for _, name := range options.AllowedSigningAlgorithms {
		algorithm, ok := jwa.LookupSignatureAlgorithm(name)
		if !ok || algorithm.IsSymmetric() || name == "none" || !compatibleAlgorithm(name, "RSA") && !compatibleAlgorithm(name, "EC") && !compatibleAlgorithm(name, "OKP") {
			return nil, fmt.Errorf("unsupported or symmetric signing algorithm %q", name)
		}
		allowed[name] = algorithm
	}
	if len(allowed) == 0 {
		return nil, errors.New("token validator requires an allowed signing algorithm")
	}
	clients := make(map[string]struct{}, len(options.AuthorizedClientIDs))
	for _, clientID := range options.AuthorizedClientIDs {
		if clientID == "" {
			return nil, errors.New("authorized client IDs must not be empty")
		}
		clients[clientID] = struct{}{}
	}
	for _, claim := range options.RequiredClaims {
		if claim == "" {
			return nil, errors.New("required claim names must not be empty")
		}
	}
	for _, scope := range options.RequiredScopes {
		if scope == "" {
			return nil, errors.New("required scopes must not be empty")
		}
	}
	if options.Now == nil {
		options.Now = time.Now
	}
	return &TokenValidator{keys: keys, options: options, allowed: allowed, clients: clients}, nil
}

func (v *TokenValidator) Validate(ctx context.Context, compact string) (Principal, error) {
	if len(compact) == 0 || len(compact) > v.options.MaxTokenSize {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "token size is invalid")
	}
	parts := strings.Split(compact, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "token is not a compact signed JWT")
	}
	headerBytes, err := decodeSegment(parts[0], v.options.MaxClaimValueSize)
	if err != nil {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "token header is invalid")
	}
	var header struct {
		Algorithm string          `json:"alg"`
		KeyID     string          `json:"kid"`
		Type      string          `json:"typ"`
		Critical  json.RawMessage `json:"crit"`
		B64       json.RawMessage `json:"b64"`
	}
	if err := decodeJSONObject(headerBytes, &header); err != nil || header.Algorithm == "" || header.KeyID == "" || len(header.Critical) != 0 || len(header.B64) != 0 {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "token protected header is invalid")
	}
	algorithm, ok := v.allowed[header.Algorithm]
	if !ok || algorithm.IsSymmetric() || header.Algorithm == "none" {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "token signing algorithm is not allowed")
	}
	if header.Type != "" && !strings.EqualFold(header.Type, "JWT") && !strings.EqualFold(header.Type, "at+jwt") && !strings.EqualFold(header.Type, "application/at+jwt") {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "token type is not an access-token JWT")
	}
	rawKey, found, err := v.keys.Lookup(ctx, header.KeyID)
	if err != nil {
		return Principal{}, invalid(apierror.CodeOIDCProviderUnavailable, "signing key lookup failed")
	}
	if !found {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "token signing key is unknown")
	}
	key, err := jwk.ParseKey(rawKey)
	if err != nil || key.Validate() != nil || !compatibleAlgorithm(header.Algorithm, key.KeyType().String()) {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "token signing key is incompatible")
	}
	if keyAlgorithm, present := key.Algorithm(); present && keyAlgorithm.String() != header.Algorithm {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "token signing key algorithm does not match")
	}
	if usage, present := key.KeyUsage(); present && usage != "sig" {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "token key is not permitted for signatures")
	}
	payload, err := jws.Verify([]byte(compact), jws.WithKey(algorithm, key))
	if err != nil {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "token signature is invalid")
	}
	if len(payload) > v.options.MaxClaimsSize {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "token claims exceed the configured size")
	}
	return v.normalize(payload, header.Type)
}

func (v *TokenValidator) normalize(payload []byte, _ string) (Principal, error) {
	var claims map[string]any
	if err := decodeJSONObject(payload, &claims); err != nil {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "token claims are invalid")
	}
	if err := checkClaimBounds(claims, v.options.MaxClaimValueSize, v.options.MaxListItems); err != nil {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "token claims exceed configured bounds")
	}
	issuer, ok := stringClaim(claims, "iss")
	if !ok || issuer != v.options.Issuer {
		return Principal{}, invalid(apierror.CodeInvalidIssuer, "token issuer is invalid")
	}
	audience, ok := stringListClaim(claims, "aud", v.options.MaxListItems, true)
	if !ok || !contains(audience, v.options.Audience) {
		return Principal{}, invalid(apierror.CodeInvalidAudience, "token audience is invalid")
	}
	subject, ok := stringClaim(claims, "sub")
	if !ok || subject == "" {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "token subject is missing")
	}
	now := v.options.Now()
	expiresAt, ok := numericDate(claims, "exp")
	if !ok {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "token expiration is missing or invalid")
	}
	if !now.Before(expiresAt.Add(v.options.ClockSkew)) {
		return Principal{}, invalid(apierror.CodeTokenExpired, "token has expired")
	}
	if notBefore, present, valid := optionalNumericDate(claims, "nbf"); !valid || present && now.Add(v.options.ClockSkew).Before(notBefore) {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "token is not yet valid")
	}
	if issuedAt, present, valid := optionalNumericDate(claims, "iat"); !valid || present && issuedAt.After(now.Add(v.options.ClockSkew)) {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "token issued-at time is implausible")
	}
	if tokenUse, present := claims["token_use"]; present {
		value, ok := tokenUse.(string)
		if !ok || value != "access" {
			return Principal{}, invalid(apierror.CodeInvalidBearerToken, "token use is not access")
		}
	}
	for _, name := range v.options.RequiredClaims {
		value, present := claims[name]
		if name == "" || !present || value == nil {
			return Principal{}, invalid(apierror.CodeInvalidBearerToken, "a required token claim is missing")
		}
	}
	scopes, ok := scopesClaim(claims, v.options.MaxListItems)
	if !ok || !containsAll(scopes, v.options.RequiredScopes) {
		return Principal{}, invalid(apierror.CodeMissingScope, "token is missing a required scope")
	}
	clientID, valid := clientIDClaim(claims)
	if !valid {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "token client ID is invalid")
	}
	if len(v.clients) > 0 {
		if _, allowed := v.clients[clientID]; !allowed {
			return Principal{}, invalid(apierror.CodeInvalidBearerToken, "token client ID is not authorized")
		}
	}
	groups, ok := optionalStringListClaim(claims, v.options.GroupClaim, v.options.MaxListItems)
	if !ok {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "token group claim is invalid")
	}
	authTime, _, valid := optionalNumericDate(claims, "auth_time")
	if !valid {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "token authentication time is invalid")
	}
	username, ok := optionalStringClaim(claims, "preferred_username")
	if !ok {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "token username claim is invalid")
	}
	email, ok := optionalStringClaim(claims, "email")
	if !ok {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "token email claim is invalid")
	}
	displayName, ok := optionalStringClaim(claims, "name")
	if !ok {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "token name claim is invalid")
	}
	tokenID, ok := optionalStringClaim(claims, "jti")
	if !ok {
		return Principal{}, invalid(apierror.CodeInvalidBearerToken, "token ID claim is invalid")
	}
	return Principal{Subject: subject, Issuer: issuer, Username: username, Email: email, DisplayName: displayName, Groups: groups, Scopes: scopes, Audience: audience, ClientID: clientID, AuthTime: authTime, ExpiresAt: expiresAt, TokenID: tokenID, AuthMethod: bearerAuthMethod}, nil
}

func invalid(code apierror.Code, reason string) error {
	return &ValidationError{Code: code, Reason: reason}
}

func decodeSegment(segment string, maximum int) ([]byte, error) {
	if len(segment) > base64.RawURLEncoding.EncodedLen(maximum) {
		return nil, errors.New("segment too large")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(segment)
	if err != nil || len(decoded) > maximum {
		return nil, errors.New("invalid segment")
	}
	return decoded, nil
}

func decodeJSONObject(data []byte, destination any) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	if decoder.More() {
		return errors.New("trailing JSON")
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("trailing or malformed JSON")
	}
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) < 2 || trimmed[0] != '{' || trimmed[len(trimmed)-1] != '}' {
		return errors.New("JSON value is not an object")
	}
	return nil
}

func compatibleAlgorithm(algorithm, keyType string) bool {
	switch keyType {
	case "RSA":
		return strings.HasPrefix(algorithm, "RS") || strings.HasPrefix(algorithm, "PS")
	case "EC":
		return strings.HasPrefix(algorithm, "ES")
	case "OKP":
		return algorithm == "EdDSA" || algorithm == "Ed25519"
	default:
		return false
	}
}

func stringClaim(claims map[string]any, name string) (string, bool) {
	value, ok := claims[name].(string)
	return value, ok
}
func optionalStringClaim(claims map[string]any, name string) (string, bool) {
	value, present := claims[name]
	if !present {
		return "", true
	}
	result, ok := value.(string)
	return result, ok
}

func stringListClaim(claims map[string]any, name string, maximum int, allowSingle bool) ([]string, bool) {
	value, present := claims[name]
	if !present {
		return nil, false
	}
	if single, ok := value.(string); ok && allowSingle {
		return []string{single}, single != ""
	}
	items, ok := value.([]any)
	if !ok || len(items) == 0 || len(items) > maximum {
		return nil, false
	}
	result := make([]string, len(items))
	for i, item := range items {
		result[i], ok = item.(string)
		if !ok || result[i] == "" {
			return nil, false
		}
	}
	return result, true
}
func optionalStringListClaim(claims map[string]any, name string, maximum int) ([]string, bool) {
	if _, present := claims[name]; !present {
		return nil, true
	}
	return stringListClaim(claims, name, maximum, false)
}
func scopesClaim(claims map[string]any, maximum int) ([]string, bool) {
	if value, present := claims["scp"]; present {
		return stringListClaim(map[string]any{"v": value}, "v", maximum, true)
	}
	raw, present := claims["scope"]
	if !present {
		return nil, true
	}
	value, ok := raw.(string)
	if !ok {
		return nil, false
	}
	fields := strings.Fields(value)
	if len(fields) > maximum {
		return nil, false
	}
	return fields, true
}
func numericDate(claims map[string]any, name string) (time.Time, bool) {
	value, ok := claims[name].(json.Number)
	if !ok {
		return time.Time{}, false
	}
	seconds, err := value.Int64()
	if err != nil {
		return time.Time{}, false
	}
	return time.Unix(seconds, 0), true
}
func optionalNumericDate(claims map[string]any, name string) (time.Time, bool, bool) {
	if _, present := claims[name]; !present {
		return time.Time{}, false, true
	}
	value, ok := numericDate(claims, name)
	return value, true, ok
}
func clientIDClaim(claims map[string]any) (string, bool) {
	for _, name := range []string{"cid", "azp", "client_id"} {
		if value, present := claims[name]; present {
			result, ok := value.(string)
			return result, ok && result != ""
		}
	}
	return "", true
}
func contains(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}
func containsAll(values, wanted []string) bool {
	for _, item := range wanted {
		if !contains(values, item) {
			return false
		}
	}
	return true
}
func checkClaimBounds(value any, maxString, maxItems int) error {
	switch typed := value.(type) {
	case string:
		if len(typed) > maxString || strings.ContainsAny(typed, "\r\n\x00") {
			return errors.New("string is unsafe or too large")
		}
	case []any:
		if len(typed) > maxItems {
			return errors.New("list too large")
		}
		for _, item := range typed {
			if err := checkClaimBounds(item, maxString, maxItems); err != nil {
				return err
			}
		}
	case map[string]any:
		if len(typed) > maxItems {
			return errors.New("object too large")
		}
		for key, item := range typed {
			if len(key) > maxString {
				return errors.New("key too large")
			}
			if err := checkClaimBounds(item, maxString, maxItems); err != nil {
				return err
			}
		}
	}
	return nil
}
