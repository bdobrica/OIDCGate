package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadStrictAndDefaults(t *testing.T) {
	path := writeConfig(t, `server:
  external_url: https://tool.example.test
upstream:
  url: http://127.0.0.1:8080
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
	if cfg.Authorization.GroupMatch != "any" {
		t.Fatalf("unexpected group match default: %q", cfg.Authorization.GroupMatch)
	}
	if cfg.OIDC.DiscoveryTimeout.String() != "10s" {
		t.Fatalf("unexpected discovery timeout: %s", cfg.OIDC.DiscoveryTimeout)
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

func TestLoadRejectsUnknownField(t *testing.T) {
	path := writeConfig(t, "unknown: true\n")
	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "field unknown not found") {
		t.Fatalf("expected unknown-field error, got %v", err)
	}
}

func TestLoadRejectsInvalidGroupMatch(t *testing.T) {
	path := writeConfig(t, "server:\n  external_url: https://tool.example.test\nupstream:\n  url: http://127.0.0.1:8080\nauthorization:\n  group_match: some\ndevelopment:\n  allow_unauthenticated: true\n")
	_, err := Load(path)
	if err == nil || !strings.Contains(err.Error(), "authorization.group_match must be any or all") {
		t.Fatalf("expected group-match error, got %v", err)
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
