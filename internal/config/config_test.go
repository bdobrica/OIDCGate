package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLoadStrictAndDefaults(t *testing.T) {
	path := writeConfig(t, `server:
  external_url: https://tool.example.test
upstream:
  url: http://127.0.0.1:8080
oidc:
  issuer: https://issuer.example
  audience: api://oidcgate
  device_client_id: device-client
  device_scopes: [openid]
  service_id: test-service
development:
  allow_unauthenticated: true
`)
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server.ListenAddress != "0.0.0.0:4180" {
		t.Fatalf("unexpected default: %q", cfg.Server.ListenAddress)
	}
	if cfg.Authorization.GroupMatch != "" {
		t.Fatalf("unexpected explicit group match default: %q", cfg.Authorization.GroupMatch)
	}
	if cfg.OIDC.DiscoveryTimeout.String() != "10s" {
		t.Fatalf("unexpected discovery timeout: %s", cfg.OIDC.DiscoveryTimeout)
	}
	if len(cfg.OIDC.AllowedSigningAlgorithms) != 1 || cfg.OIDC.AllowedSigningAlgorithms[0] != "RS256" || cfg.OIDC.ClockSkew.String() != "30s" {
		t.Fatalf("unexpected token validation defaults: %+v", cfg.OIDC)
	}
	if cfg.Server.ReadHeaderTimeout != 10*time.Second || cfg.Server.IdleTimeout != 2*time.Minute || cfg.Server.MaxHeaderBytes != 1<<20 {
		t.Fatalf("unexpected server hardening defaults: %+v", cfg.Server)
	}
	if cfg.Upstream.DialTimeout != 10*time.Second || cfg.Upstream.ResponseHeaderTimeout != 30*time.Second || cfg.Upstream.IdleConnTimeout != 90*time.Second || cfg.Upstream.FlushInterval != 100*time.Millisecond || cfg.Upstream.MaxRequestBodyBytes != 0 {
		t.Fatalf("unexpected upstream hardening defaults: %+v", cfg.Upstream)
	}
}

func TestLoadRejectsUnsafeHTTPHardeningValues(t *testing.T) {
	base := "server:\n  external_url: https://tool.example.test\nupstream:\n  url: http://127.0.0.1:8080\ndevelopment:\n  allow_unauthenticated: true\n"
	for _, test := range []struct{ name, old, replacement, want string }{
		{"header size", "server:\n  external_url: https://tool.example.test\n", "server:\n  external_url: https://tool.example.test\n  max_header_bytes: 0\n", "maximum header size"},
		{"response timeout", "upstream:\n  url: http://127.0.0.1:8080\n", "upstream:\n  url: http://127.0.0.1:8080\n  response_header_timeout: 0s\n", "upstream timeouts"},
		{"body limit", "upstream:\n  url: http://127.0.0.1:8080\n", "upstream:\n  url: http://127.0.0.1:8080\n  max_request_body_bytes: -1\n", "max_request_body_bytes"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := Load(writeConfig(t, strings.Replace(base, test.old, test.replacement, 1)))
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("expected %q, got %v", test.want, err)
			}
		})
	}
}

func TestLoadRejectsUnsafeTokenValidation(t *testing.T) {
	tests := []struct {
		name string
		body string
		want string
	}{
		{name: "symmetric algorithm", body: "  allowed_signing_algorithms: [HS256]\n", want: "unsupported or symmetric"},
		{name: "excessive skew", body: "  clock_skew: 6m\n", want: "between zero and five minutes"},
		{name: "nonpositive limit", body: "  max_token_size: -1\n", want: "limits must be positive"},
		{name: "claims exceed token", body: "  max_token_size: 100\n  max_claims_size: 101\n", want: "must not exceed"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := writeConfig(t, "server:\n  external_url: https://tool.example.test\nupstream:\n  url: http://127.0.0.1:8080\noidc:\n  issuer: https://issuer.example\n  audience: api://oidcgate\n"+test.body)
			_, err := Load(path)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("expected %q error, got %v", test.want, err)
			}
		})
	}
}

func TestLoadRejectsInsecureProductionIssuer(t *testing.T) {
	path := writeConfig(t, `server:
  external_url: https://tool.example.test
upstream:
  url: http://127.0.0.1:8080
oidc:
  issuer: http://provider.example
  audience: api://oidcgate
`)
	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "oidc.issuer must be an absolute HTTPS URL") {
		t.Fatalf("expected HTTPS issuer error, got %v", err)
	}
}

func TestLoadRejectsIncompletePublicMetadata(t *testing.T) {
	path := writeConfig(t, `server:
  external_url: https://tool.example.test
upstream:
  url: http://127.0.0.1:8080
oidc:
  issuer: https://provider.example
  audience: api://oidcgate
`)
	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "oidc public service metadata") || !strings.Contains(err.Error(), "device_client_id") {
		t.Fatalf("expected public metadata error, got %v", err)
	}
}

func TestLoadRejectsUnknownField(t *testing.T) {
	path := writeConfig(t, "unknown: true\n")
	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "field unknown not found") {
		t.Fatalf("expected unknown-field error, got %v", err)
	}
}

func TestLoadBrowserLoginDefaultsAndValidation(t *testing.T) {
	key := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	valid := "server:\n  external_url: https://tool.example.test\nupstream:\n  url: http://127.0.0.1:8080\noidc:\n  issuer: https://issuer.example\n  audience: api://oidcgate\n  device_client_id: device\n  device_scopes: [openid]\n  service_id: service\n  browser_client_id: browser\n  scopes: [openid, profile]\nsession:\n  keys: [" + key + "]\ndevelopment:\n  allow_unauthenticated: true\n"
	cfg, err := Load(writeConfig(t, valid))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Session.CookieName != "__Host-oidcgate" || cfg.Session.Lifetime != 8*time.Hour || cfg.Session.LoginTransactionLifetime != 5*time.Minute || cfg.Session.MaxLoginTransactions != 10000 || cfg.Session.LoginRateLimit != 20 || cfg.Session.LoginRateWindow != time.Minute || cfg.Session.MaxLoginRateClients != 10000 {
		t.Fatalf("browser defaults=%+v", cfg.Session)
	}
	for _, test := range []struct{ name, old, replacement, want string }{
		{"insecure external URL", "https://tool.example.test", "http://tool.example.test", "must use HTTPS"},
		{"missing openid", "[openid, profile]", "[profile]", "must contain openid"},
		{"bad key", key, "short", "32-byte key"},
		{"bad previous key", "keys: [" + key + "]", "keys: [" + key + ", short]", "session.keys[1]"},
		{"excessive lifetime", "session:\n  keys: [" + key + "]", "session:\n  lifetime: 25h\n  keys: [" + key + "]", "24 hours"},
		{"invalid login rate", "session:\n  keys: [" + key + "]", "session:\n  login_rate_limit: 0\n  keys: [" + key + "]", "login rate limit"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := Load(writeConfig(t, strings.Replace(valid, test.old, test.replacement, 1)))
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("expected %q, got %v", test.want, err)
			}
		})
	}
}

func TestLoadRejectsInvalidGroupMatch(t *testing.T) {
	path := writeConfig(t, "server:\n  external_url: https://tool.example.test\nupstream:\n  url: http://127.0.0.1:8080\nauthorization:\n  group_match: some\ndevelopment:\n  allow_unauthenticated: true\n")
	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "authorization.group_match must be any or all") {
		t.Fatalf("expected group-match error, got %v", err)
	}
}

func TestLoadRouteAuthorization(t *testing.T) {
	base := "server:\n  external_url: https://tool.example.test\nupstream:\n  url: http://127.0.0.1:8080\noidc:\n  issuer: https://issuer.example\n  audience: api://oidcgate\n  device_client_id: device\n  device_scopes: [openid]\n  service_id: service\ndevelopment:\n  allow_unauthenticated: true\n"
	valid := base + `authorization:
  group_claim: groups
  default:
    required_scopes: [access]
  routes:
    - path_prefix: /admin/
      methods: [GET, POST]
      required_scopes: [admin]
`
	cfg, err := Load(writeConfig(t, valid))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Authorization.Routes) != 1 || cfg.Authorization.Routes[0].PathPrefix != "/admin/" || cfg.Authorization.Default.RequiredScopes[0] != "access" {
		t.Fatalf("route configuration=%+v", cfg.Authorization)
	}
	for _, test := range []struct{ name, body, want string }{
		{"mixed legacy and default", base + "authorization:\n  required_scopes: [old]\n  default:\n    required_scopes: [new]\n", "must not be configured together"},
		{"relative prefix", strings.Replace(valid, "/admin/", "admin/", 1), "path_prefix"},
		{"lowercase method", strings.Replace(valid, "[GET, POST]", "[get]", 1), "uppercase HTTP method"},
		{"duplicate method", strings.Replace(valid, "[GET, POST]", "[GET, GET]", 1), "duplicate method"},
		{"invalid route match", strings.Replace(valid, "required_scopes: [admin]", "required_scopes: [admin]\n      group_match: some", 1), "routes[0].group_match"},
	} {
		t.Run(test.name, func(t *testing.T) {
			_, err := Load(writeConfig(t, test.body))
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("expected %q, got %v", test.want, err)
			}
		})
	}
}

func TestLoadRejectsUnsafeIdentityHeaders(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  string
	}{
		{name: "invalid name", value: "Invalid Header", want: "valid HTTP header name"},
		{name: "reserved credential", value: "Authorization", want: "reserved header"},
		{name: "duplicate field", value: "x-oidcgate-user", want: "duplicates headers."},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := writeConfig(t, "server:\n  external_url: https://tool.example.test\nupstream:\n  url: http://127.0.0.1:8080\ndevelopment:\n  allow_unauthenticated: true\nheaders:\n  subject: "+test.value+"\n")
			_, err := Load(path)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("expected %q error, got %v", test.want, err)
			}
		})
	}
}

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
