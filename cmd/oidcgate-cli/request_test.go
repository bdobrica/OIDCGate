package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/bdobr/oidcgate/internal/config"
	"github.com/bdobr/oidcgate/internal/credentials"
	"github.com/bdobr/oidcgate/internal/server"
	"github.com/bdobr/oidcgate/internal/serviceprofile"
)

func TestDeviceLoginAndAuthenticatedRequestVerticalSlice(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	var token string
	var provider *httptest.Server
	provider = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{
				"issuer": provider.URL, "authorization_endpoint": provider.URL + "/authorize",
				"token_endpoint": provider.URL + "/token", "device_authorization_endpoint": provider.URL + "/device", "jwks_uri": provider.URL + "/keys",
			})
		case "/keys":
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{requestTestJWK(&key.PublicKey)}})
		case "/device":
			_ = json.NewEncoder(w).Encode(map[string]any{"device_code": "device-secret", "user_code": "ABCD-EFGH", "verification_uri": "https://id.example/activate", "expires_in": 60, "interval": 1})
		case "/token":
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": token, "refresh_token": "refresh-secret", "token_type": "Bearer", "expires_in": 3600})
		default:
			http.NotFound(w, r)
		}
	}))
	defer provider.Close()

	var reached atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		body, _ := io.ReadAll(r.Body)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"user": r.Header.Get("X-OIDCGate-User"), "subject": r.Header.Get("X-OIDCGate-Subject"),
			"authorization": r.Header.Get("Authorization"), "body": string(body),
		})
	}))
	defer upstream.Close()

	now := time.Now()
	token = requestTestToken(t, key, map[string]any{
		"iss": provider.URL, "aud": "api://oidcgate", "sub": "user-123",
		"exp": now.Add(time.Hour).Unix(), "iat": now.Add(-time.Minute).Unix(),
		"scp": []string{"oidcgate.access"}, "groups": []string{"engineering"}, "preferred_username": "ada",
	})
	cfg := requestTestConfig(upstream.URL, provider.URL)
	gateHandler, err := server.New(context.Background(), cfg, slog.New(slog.NewTextHandler(io.Discard, nil)), provider.Client())
	if err != nil {
		t.Fatal(err)
	}
	gate := httptest.NewTLSServer(gateHandler)
	defer gate.Close()
	client := trustedTestClient(provider, gate)
	credentialPath := filepath.Join(t.TempDir(), "credentials.json")
	clock := &cliFakeClock{now: now}
	var loginOutput bytes.Buffer
	if err := runWithIODependencies(context.Background(), []string{"login", "--credential-file", credentialPath, gate.URL}, client, strings.NewReader(""), &loginOutput, clock, nil); err != nil {
		t.Fatal(err)
	}
	var response bytes.Buffer
	args := []string{"request", "--method", "POST", "--header", "Content-Type: text/plain", "--header", "X-OIDCGate-User: forged", "--credential-file", credentialPath, gate.URL + "/echo?q=1"}
	if err := runWithIODependencies(context.Background(), args, client, strings.NewReader("streamed body"), &response, clock, nil); err != nil {
		t.Fatal(err)
	}
	if reached.Load() != 1 {
		t.Fatalf("upstream requests=%d", reached.Load())
	}
	var echoed map[string]string
	if err := json.Unmarshal(response.Bytes(), &echoed); err != nil {
		t.Fatal(err)
	}
	if echoed["user"] != "ada" || echoed["subject"] != "user-123" || echoed["authorization"] != "" || echoed["body"] != "streamed body" {
		t.Fatalf("echoed request=%v", echoed)
	}
	for _, secret := range []string{token, "refresh-secret", "device-secret"} {
		if strings.Contains(loginOutput.String(), secret) || strings.Contains(response.String(), secret) {
			t.Fatalf("CLI output leaked credential material")
		}
	}
	profileKey := discoverProfileKey(t, gate)
	store := &credentials.FileStore{Path: credentialPath}
	for name, claims := range map[string]map[string]any{
		"wrong audience": {
			"iss": provider.URL, "aud": "api://another-service", "sub": "user-123", "exp": now.Add(time.Hour).Unix(), "iat": now.Add(-time.Minute).Unix(), "scp": []string{"oidcgate.access"}, "groups": []string{"engineering"},
		},
		"expired": {
			"iss": provider.URL, "aud": "api://oidcgate", "sub": "user-123", "exp": now.Add(-time.Minute).Unix(), "iat": now.Add(-time.Hour).Unix(), "scp": []string{"oidcgate.access"}, "groups": []string{"engineering"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			invalidToken := requestTestToken(t, key, claims)
			if err := store.Put(context.Background(), profileKey, credentials.Credential{AccessToken: invalidToken, TokenType: "Bearer", ExpiresAt: now.Add(time.Hour)}); err != nil {
				t.Fatal(err)
			}
			before := reached.Load()
			var rejected bytes.Buffer
			err := runWithIODependencies(context.Background(), []string{"request", "--credential-file", credentialPath, gate.URL + "/echo"}, client, strings.NewReader(""), &rejected, clock, nil)
			if err == nil || exitCode(err) != 3 || reached.Load() != before || strings.Contains(rejected.String(), invalidToken) || strings.Contains(err.Error(), invalidToken) {
				t.Fatalf("error=%v code=%d upstream=%d output=%q", err, exitCode(err), reached.Load(), rejected.String())
			}
		})
	}
}

func TestRequestRefreshesSelectedCredentialProfile(t *testing.T) {
	var refreshCalls atomic.Int32
	var service *httptest.Server
	service = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/_oidcgate/config":
			_ = json.NewEncoder(w).Encode(map[string]any{"version": 1, "issuer": service.URL, "device_client_id": "client", "scopes": []string{"openid"}, "audience": "api://gate", "token_transport": "authorization_bearer", "service_id": "selected-profile"})
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": service.URL, "authorization_endpoint": service.URL + "/authorize", "token_endpoint": service.URL + "/token", "jwks_uri": service.URL + "/keys"})
		case "/token":
			refreshCalls.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "refreshed-access", "refresh_token": "rotated-refresh", "token_type": "Bearer", "expires_in": 3600})
		case "/resource":
			if r.Header.Get("Authorization") != "Bearer refreshed-access" {
				http.Error(w, "missing refreshed credential", http.StatusUnauthorized)
				return
			}
			_, _ = io.WriteString(w, "ok")
		default:
			http.NotFound(w, r)
		}
	}))
	defer service.Close()
	path := filepath.Join(t.TempDir(), "credentials.json")
	key := discoverProfileKey(t, service)
	store := &credentials.FileStore{Path: path}
	if err := store.Put(context.Background(), key, credentials.Credential{AccessToken: "expired-access", RefreshToken: "old-refresh", TokenType: "Bearer", ExpiresAt: time.Now().Add(-time.Minute)}); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := runWithInput(context.Background(), []string{"request", "--credential-file", path, service.URL + "/resource"}, service.Client(), strings.NewReader(""), &output); err != nil {
		t.Fatal(err)
	}
	updated, err := store.Get(context.Background(), key)
	if err != nil || output.String() != "ok" || refreshCalls.Load() != 1 || updated.RefreshToken != "rotated-refresh" {
		t.Fatalf("output=%q refreshes=%d credential=%+v error=%v", output.String(), refreshCalls.Load(), updated, err)
	}
	for _, secret := range []string{"expired-access", "old-refresh", "refreshed-access", "rotated-refresh"} {
		if strings.Contains(output.String(), secret) {
			t.Fatalf("request output leaked %q", secret)
		}
	}
}

func TestRequestExitCodesCancellationAndRedaction(t *testing.T) {
	var service *httptest.Server
	service = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/_oidcgate/config":
			_ = json.NewEncoder(w).Encode(map[string]any{"version": 1, "issuer": service.URL, "device_client_id": "client", "scopes": []string{"openid"}, "audience": "api://gate", "token_transport": "authorization_bearer", "service_id": "test"})
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": service.URL, "authorization_endpoint": service.URL + "/authorize", "token_endpoint": service.URL + "/token", "jwks_uri": service.URL + "/keys"})
		case "/unauthorized":
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = io.WriteString(w, `{"error":"invalid_audience"}`)
		case "/forbidden":
			w.WriteHeader(http.StatusForbidden)
		case "/failed":
			w.WriteHeader(http.StatusBadGateway)
		case "/wait":
			<-r.Context().Done()
		default:
			http.NotFound(w, r)
		}
	}))
	defer service.Close()
	path := filepath.Join(t.TempDir(), "credentials.json")
	profileKey := discoverProfileKey(t, service)
	secret := "access-secret-that-must-not-leak"
	if err := (&credentials.FileStore{Path: path}).Put(context.Background(), profileKey, credentials.Credential{AccessToken: secret, TokenType: "Bearer", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	for endpoint, wantCode := range map[string]int{"/unauthorized": 3, "/forbidden": 7, "/failed": 8} {
		var output bytes.Buffer
		err := runWithInput(context.Background(), []string{"request", "--credential-file", path, service.URL + endpoint}, service.Client(), strings.NewReader(""), &output)
		if err == nil || exitCode(err) != wantCode || strings.Contains(err.Error(), secret) || strings.Contains(output.String(), secret) {
			t.Fatalf("endpoint=%s code=%d err=%v output=%q", endpoint, exitCode(err), err, output.String())
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := runWithInput(ctx, []string{"request", "--credential-file", path, service.URL + "/wait"}, service.Client(), strings.NewReader(""), io.Discard)
	if err == nil || exitCode(err) != 1 || strings.Contains(err.Error(), secret) {
		t.Fatalf("cancellation error=%v code=%d", err, exitCode(err))
	}
	badHeader := runWithInput(context.Background(), []string{"request", "--header", "Authorization: Bearer attacker", "--credential-file", path, service.URL + "/ok"}, service.Client(), strings.NewReader(""), io.Discard)
	if badHeader == nil || exitCode(badHeader) != 2 {
		t.Fatalf("Authorization override error=%v", badHeader)
	}
}

func discoverProfileKey(t *testing.T, service *httptest.Server) string {
	t.Helper()
	profile, err := serviceprofile.Discover(context.Background(), service.Client(), service.URL)
	if err != nil {
		t.Fatal(err)
	}
	return profile.CredentialKey
}

func trustedTestClient(servers ...*httptest.Server) *http.Client {
	pool := x509.NewCertPool()
	for _, testServer := range servers {
		pool.AddCert(testServer.Certificate())
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
}

func requestTestConfig(upstream, issuer string) config.Config {
	return config.Config{
		Upstream:      config.Upstream{URL: upstream},
		OIDC:          config.OIDC{Issuer: issuer, Audience: "api://oidcgate", DeviceClientID: "device-client", DeviceScopes: []string{"openid", "oidcgate.access"}, ServiceID: "test-service", DiscoveryTimeout: time.Second, AllowedSigningAlgorithms: []string{"RS256"}, ClockSkew: 30 * time.Second, MaxTokenSize: 16 << 10, MaxClaimsSize: 12 << 10, MaxClaimValueSize: 4 << 10, MaxListItems: 100},
		Authorization: config.Authorization{RequiredScopes: []string{"oidcgate.access"}, AllowedGroups: []string{"engineering"}, GroupClaim: "groups", GroupMatch: "any"},
		Headers:       config.Headers{Subject: "X-OIDCGate-Subject", User: "X-OIDCGate-User", Email: "X-OIDCGate-Email", Groups: "X-OIDCGate-Groups", AuthMethod: "X-OIDCGate-Auth-Method"},
	}
}

func requestTestJWK(key *rsa.PublicKey) map[string]string {
	return map[string]string{"kty": "RSA", "kid": "request-key", "use": "sig", "alg": "RS256", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes())}
}

func requestTestToken(t *testing.T, key *rsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	header, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": "request-key", "typ": "at+jwt"})
	payload, _ := json.Marshal(claims)
	unsigned := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	digest := sha256.Sum256([]byte(unsigned))
	signature, err := key.Sign(rand.Reader, digest[:], crypto.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(signature)
}
