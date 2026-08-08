package config

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/bdobr/oidcgate/pkg/protocol"
	"gopkg.in/yaml.v3"
)

type Config struct {
	Server        Server        `yaml:"server"`
	Upstream      Upstream      `yaml:"upstream"`
	OIDC          OIDC          `yaml:"oidc"`
	Authorization Authorization `yaml:"authorization"`
	Headers       Headers       `yaml:"headers"`
	Development   Development   `yaml:"development"`
	Session       Session       `yaml:"session"`
}

type Server struct {
	ListenAddress     string        `yaml:"listen_address"`
	ExternalURL       string        `yaml:"external_url"`
	ShutdownTimeout   time.Duration `yaml:"shutdown_timeout"`
	ReadHeaderTimeout time.Duration `yaml:"read_header_timeout"`
	IdleTimeout       time.Duration `yaml:"idle_timeout"`
	MaxHeaderBytes    int           `yaml:"max_header_bytes"`
}

type Upstream struct {
	URL                   string        `yaml:"url"`
	PreserveHost          bool          `yaml:"preserve_host"`
	DialTimeout           time.Duration `yaml:"dial_timeout"`
	ResponseHeaderTimeout time.Duration `yaml:"response_header_timeout"`
	IdleConnTimeout       time.Duration `yaml:"idle_connection_timeout"`
	FlushInterval         time.Duration `yaml:"flush_interval"`
	MaxRequestBodyBytes   int64         `yaml:"max_request_body_bytes"`
}

type OIDC struct {
	Issuer                   string        `yaml:"issuer"`
	Audience                 string        `yaml:"audience"`
	DiscoveryTimeout         time.Duration `yaml:"discovery_timeout"`
	DeviceClientID           string        `yaml:"device_client_id"`
	DeviceScopes             []string      `yaml:"device_scopes"`
	BrowserClientID          string        `yaml:"browser_client_id"`
	BrowserClientSecret      string        `yaml:"browser_client_secret"`
	BrowserScopes            []string      `yaml:"scopes"`
	ServiceID                string        `yaml:"service_id"`
	AllowedSigningAlgorithms []string      `yaml:"allowed_signing_algorithms"`
	ClockSkew                time.Duration `yaml:"clock_skew"`
	AuthorizedClientIDs      []string      `yaml:"authorized_client_ids"`
	RequiredClaims           []string      `yaml:"required_claims"`
	MaxTokenSize             int           `yaml:"max_token_size"`
	MaxClaimsSize            int           `yaml:"max_claims_size"`
	MaxClaimValueSize        int           `yaml:"max_claim_value_size"`
	MaxListItems             int           `yaml:"max_list_items"`
}

type Session struct {
	Keys                     []string      `yaml:"keys"`
	CookieName               string        `yaml:"cookie_name"`
	Lifetime                 time.Duration `yaml:"lifetime"`
	LoginTransactionLifetime time.Duration `yaml:"login_transaction_lifetime"`
	MaxLoginTransactions     int           `yaml:"max_login_transactions"`
	LoginRateLimit           int           `yaml:"login_rate_limit"`
	LoginRateWindow          time.Duration `yaml:"login_rate_window"`
	MaxLoginRateClients      int           `yaml:"max_login_rate_clients"`
}

type Authorization struct {
	RequiredScopes []string `yaml:"required_scopes"`
	AllowedGroups  []string `yaml:"allowed_groups"`
	GroupClaim     string   `yaml:"group_claim"`
	GroupMatch     string   `yaml:"group_match"`
	Default        Policy   `yaml:"default"`
	Routes         []Route  `yaml:"routes"`
}

// Policy contains the allow rules shared by the default and route policies.
type Policy struct {
	RequiredScopes []string `yaml:"required_scopes"`
	AllowedGroups  []string `yaml:"allowed_groups"`
	GroupMatch     string   `yaml:"group_match"`
}

// Route applies Policy to matching request paths and, when non-empty, methods.
type Route struct {
	PathPrefix string   `yaml:"path_prefix"`
	Methods    []string `yaml:"methods"`
	Policy     `yaml:",inline"`
}

type Headers struct {
	Subject    string `yaml:"subject"`
	User       string `yaml:"user"`
	Email      string `yaml:"email"`
	Groups     string `yaml:"groups"`
	AuthMethod string `yaml:"auth_method"`
}

type Development struct {
	AllowUnauthenticated bool `yaml:"allow_unauthenticated"`
}

func Load(path string) (Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Config{}, fmt.Errorf("read configuration: %w", err)
	}
	b = []byte(os.Expand(string(b), func(key string) string { return os.Getenv(key) }))
	cfg := defaults()
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, fmt.Errorf("decode configuration: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func defaults() Config {
	return Config{
		Server:   Server{ListenAddress: "0.0.0.0:4180", ShutdownTimeout: 15 * time.Second, ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 1 << 20},
		Upstream: Upstream{DialTimeout: 10 * time.Second, ResponseHeaderTimeout: 30 * time.Second, IdleConnTimeout: 90 * time.Second, FlushInterval: 100 * time.Millisecond},
		OIDC: OIDC{
			DiscoveryTimeout:         10 * time.Second,
			AllowedSigningAlgorithms: []string{"RS256"},
			ClockSkew:                30 * time.Second,
			MaxTokenSize:             16 << 10,
			MaxClaimsSize:            12 << 10,
			MaxClaimValueSize:        4 << 10,
			MaxListItems:             100,
		},
		Authorization: Authorization{GroupClaim: "groups"},
		Headers:       Headers{Subject: "X-OIDCGate-Subject", User: "X-OIDCGate-User", Email: "X-OIDCGate-Email", Groups: "X-OIDCGate-Groups", AuthMethod: "X-OIDCGate-Auth-Method"},
		Session:       Session{CookieName: "__Host-oidcgate", Lifetime: 8 * time.Hour, LoginTransactionLifetime: 5 * time.Minute, MaxLoginTransactions: 10000, LoginRateLimit: 20, LoginRateWindow: time.Minute, MaxLoginRateClients: 10000},
	}
}

func (c Config) Validate() error {
	var problems []error
	publicMetadata := protocol.ServiceMetadata{
		Version: protocol.ServiceMetadataVersion, Issuer: c.OIDC.Issuer,
		DeviceClientID: c.OIDC.DeviceClientID, Scopes: c.OIDC.DeviceScopes,
		Audience: c.OIDC.Audience, TokenTransport: protocol.BearerTokenTransport,
		ServiceID: c.OIDC.ServiceID,
	}
	if err := publicMetadata.Validate(); err != nil {
		problems = append(problems, fmt.Errorf("oidc public service metadata: %w", err))
	}
	if _, _, err := net.SplitHostPort(c.Server.ListenAddress); err != nil {
		problems = append(problems, fmt.Errorf("server.listen_address: %w", err))
	}
	if c.Server.ShutdownTimeout <= 0 {
		problems = append(problems, errors.New("server.shutdown_timeout must be positive"))
	}
	if c.Server.ReadHeaderTimeout <= 0 || c.Server.IdleTimeout <= 0 || c.Server.MaxHeaderBytes <= 0 {
		problems = append(problems, errors.New("server read-header timeout, idle timeout, and maximum header size must be positive"))
	}
	if c.Upstream.DialTimeout <= 0 || c.Upstream.ResponseHeaderTimeout <= 0 || c.Upstream.IdleConnTimeout <= 0 || c.Upstream.FlushInterval < 0 || c.Upstream.MaxRequestBodyBytes < 0 {
		problems = append(problems, errors.New("upstream timeouts must be positive, flush_interval must be non-negative, and max_request_body_bytes must not be negative"))
	}
	for name, raw := range map[string]string{"server.external_url": c.Server.ExternalURL, "upstream.url": c.Upstream.URL} {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme == "" || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			problems = append(problems, fmt.Errorf("%s must be an absolute HTTP(S) URL", name))
		}
	}
	if !c.Development.AllowUnauthenticated {
		if c.OIDC.Issuer == "" {
			problems = append(problems, errors.New("oidc.issuer is required"))
		}
		if c.OIDC.Audience == "" {
			problems = append(problems, errors.New("oidc.audience is required"))
		}
		issuer, err := url.Parse(c.OIDC.Issuer)
		if err != nil || issuer.Scheme != "https" || issuer.Host == "" || issuer.User != nil || issuer.RawQuery != "" || issuer.Fragment != "" {
			problems = append(problems, errors.New("oidc.issuer must be an absolute HTTPS URL without user information, query, or fragment"))
		}
		if c.OIDC.DiscoveryTimeout <= 0 {
			problems = append(problems, errors.New("oidc.discovery_timeout must be positive"))
		}
		if len(c.OIDC.AllowedSigningAlgorithms) == 0 {
			problems = append(problems, errors.New("oidc.allowed_signing_algorithms must not be empty"))
		}
		for _, algorithm := range c.OIDC.AllowedSigningAlgorithms {
			if !isSupportedAsymmetricAlgorithm(algorithm) {
				problems = append(problems, fmt.Errorf("oidc.allowed_signing_algorithms contains unsupported or symmetric algorithm %q", algorithm))
			}
		}
		if c.OIDC.ClockSkew < 0 || c.OIDC.ClockSkew > 5*time.Minute {
			problems = append(problems, errors.New("oidc.clock_skew must be between zero and five minutes"))
		}
		if c.OIDC.MaxTokenSize <= 0 || c.OIDC.MaxClaimsSize <= 0 || c.OIDC.MaxClaimValueSize <= 0 || c.OIDC.MaxListItems <= 0 {
			problems = append(problems, errors.New("oidc token and claim limits must be positive"))
		}
		if c.OIDC.MaxClaimsSize > c.OIDC.MaxTokenSize {
			problems = append(problems, errors.New("oidc.max_claims_size must not exceed oidc.max_token_size"))
		}
	}
	if c.OIDC.BrowserClientID != "" {
		if len(c.OIDC.BrowserScopes) == 0 || !contains(c.OIDC.BrowserScopes, "openid") {
			problems = append(problems, errors.New("oidc.scopes must contain openid when browser_client_id is configured"))
		}
		if len(c.Session.Keys) == 0 {
			problems = append(problems, errors.New("session.keys must contain a base64-encoded 32-byte key when browser_client_id is configured"))
		} else {
			for index, encoded := range c.Session.Keys {
				if key, err := base64.StdEncoding.Strict().DecodeString(encoded); err != nil || len(key) != 32 {
					problems = append(problems, fmt.Errorf("session.keys[%d] must be a base64-encoded 32-byte key", index))
				}
			}
		}
		if external, err := url.Parse(c.Server.ExternalURL); err != nil || external.Scheme != "https" {
			problems = append(problems, errors.New("server.external_url must use HTTPS when browser login is configured"))
		}
	}
	if c.Session.LoginTransactionLifetime <= 0 || c.Session.LoginTransactionLifetime > 15*time.Minute {
		problems = append(problems, errors.New("session.login_transaction_lifetime must be between zero and 15 minutes"))
	}
	if c.Session.Lifetime <= 0 || c.Session.Lifetime > 24*time.Hour {
		problems = append(problems, errors.New("session.lifetime must be between zero and 24 hours"))
	}
	if c.Session.MaxLoginTransactions <= 0 {
		problems = append(problems, errors.New("session.max_login_transactions must be positive"))
	}
	if c.Session.LoginRateLimit <= 0 || c.Session.LoginRateWindow <= 0 || c.Session.LoginRateWindow > time.Hour || c.Session.MaxLoginRateClients <= 0 {
		problems = append(problems, errors.New("session login rate limit, window (at most one hour), and client bound must be positive"))
	}
	if c.Session.CookieName == "" || !strings.HasPrefix(c.Session.CookieName, "__Host-") {
		problems = append(problems, errors.New("session.cookie_name must use the __Host- prefix"))
	}
	legacyPolicy := Policy{RequiredScopes: c.Authorization.RequiredScopes, AllowedGroups: c.Authorization.AllowedGroups, GroupMatch: c.Authorization.GroupMatch}
	if policyConfigured(legacyPolicy) && policyConfigured(c.Authorization.Default) {
		problems = append(problems, errors.New("authorization legacy policy fields and authorization.default must not be configured together"))
	}
	validatePolicy := func(name string, policy Policy) {
		if policy.GroupMatch != "" && policy.GroupMatch != "any" && policy.GroupMatch != "all" {
			problems = append(problems, fmt.Errorf("%s.group_match must be any or all", name))
		}
	}
	validatePolicy("authorization", legacyPolicy)
	validatePolicy("authorization.default", c.Authorization.Default)
	for index, route := range c.Authorization.Routes {
		name := fmt.Sprintf("authorization.routes[%d]", index)
		validatePolicy(name, route.Policy)
		if route.PathPrefix == "" || !strings.HasPrefix(route.PathPrefix, "/") || strings.ContainsAny(route.PathPrefix, "?#") {
			problems = append(problems, fmt.Errorf("%s.path_prefix must start with / and contain no query or fragment", name))
		}
		seenMethods := make(map[string]struct{}, len(route.Methods))
		for _, method := range route.Methods {
			if method == "" || method != strings.ToUpper(method) || !validHTTPHeaderName(method) {
				problems = append(problems, fmt.Errorf("%s.methods must contain uppercase HTTP method tokens", name))
				continue
			}
			if _, duplicate := seenMethods[method]; duplicate {
				problems = append(problems, fmt.Errorf("%s.methods contains duplicate method %q", name, method))
			}
			seenMethods[method] = struct{}{}
		}
	}
	identityHeaders := []struct {
		name  string
		value string
	}{
		{name: "headers.subject", value: c.Headers.Subject},
		{name: "headers.user", value: c.Headers.User},
		{name: "headers.email", value: c.Headers.Email},
		{name: "headers.groups", value: c.Headers.Groups},
		{name: "headers.auth_method", value: c.Headers.AuthMethod},
	}
	seenIdentityHeaders := make(map[string]string, len(identityHeaders))
	for _, identityHeader := range identityHeaders {
		name, value := identityHeader.name, identityHeader.value
		if value == "" {
			problems = append(problems, fmt.Errorf("%s must not be empty", name))
			continue
		}
		if !validHTTPHeaderName(value) {
			problems = append(problems, fmt.Errorf("%s must be a valid HTTP header name", name))
			continue
		}
		canonical := strings.ToLower(value)
		if reservedIdentityHeader(canonical) {
			problems = append(problems, fmt.Errorf("%s must not use reserved header %q", name, value))
		}
		if previous, duplicate := seenIdentityHeaders[canonical]; duplicate {
			problems = append(problems, fmt.Errorf("%s duplicates %s", name, previous))
		} else {
			seenIdentityHeaders[canonical] = name
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("invalid configuration: %w", errors.Join(problems...))
	}
	return nil
}

func policyConfigured(policy Policy) bool {
	return len(policy.RequiredScopes) > 0 || len(policy.AllowedGroups) > 0 || policy.GroupMatch != ""
}

func contains(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func validHTTPHeaderName(name string) bool {
	if name == "" {
		return false
	}
	for _, char := range name {
		if char > 127 || !strings.ContainsRune("!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", char) {
			return false
		}
	}
	return true
}

func reservedIdentityHeader(name string) bool {
	switch name {
	case "authorization", "proxy-authorization", "cookie", "set-cookie", "host",
		"content-length", "connection", "keep-alive", "proxy-authenticate",
		"trailer", "transfer-encoding", "upgrade", "forwarded",
		"x-forwarded-for", "x-forwarded-host", "x-forwarded-proto":
		return true
	default:
		return false
	}
}

func isSupportedAsymmetricAlgorithm(algorithm string) bool {
	switch algorithm {
	case "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA", "Ed25519":
		return true
	default:
		return false
	}
}
