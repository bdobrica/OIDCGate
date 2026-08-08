package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bdobr/oidcgate/internal/credentials"
	"github.com/bdobr/oidcgate/internal/deviceflow"
	"github.com/bdobr/oidcgate/internal/serviceprofile"
	"github.com/bdobr/oidcgate/pkg/protocol"
)

func TestDiscoverCommandPrintsNonSecretProfile(t *testing.T) {
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(protocol.ServiceMetadata{
			Version: 1, Issuer: "https://id.example.test", DeviceClientID: "device-client",
			Scopes: []string{"openid"}, Audience: "api://gate",
			TokenTransport: protocol.BearerTokenTransport, ServiceID: "reports",
		})
	}))
	defer server.Close()
	var output bytes.Buffer
	if err := run(context.Background(), []string{"discover", server.URL}, server.Client(), &output); err != nil {
		t.Fatal(err)
	}
	var profile serviceprofile.Profile
	if err := json.Unmarshal(output.Bytes(), &profile); err != nil {
		t.Fatal(err)
	}
	if profile.ServiceURL != server.URL || profile.CredentialKey == "" || profile.Metadata.ServiceID != "reports" {
		t.Fatalf("profile=%+v", profile)
	}
	for _, forbidden := range []string{"client_secret", "session_key", "refresh_token"} {
		if strings.Contains(output.String(), forbidden) {
			t.Fatalf("secret field %q appeared in output", forbidden)
		}
	}
}

func TestCLIUsage(t *testing.T) {
	if err := run(context.Background(), nil, http.DefaultClient, &bytes.Buffer{}); err == nil || !strings.Contains(err.Error(), "usage") {
		t.Fatalf("usage error=%v", err)
	}
}

type cliFakeClock struct {
	now    time.Time
	sleeps []time.Duration
}

func (f *cliFakeClock) Now() time.Time { return f.now }
func (f *cliFakeClock) Sleep(ctx context.Context, delay time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
		f.sleeps = append(f.sleeps, delay)
		f.now = f.now.Add(delay)
		return nil
	}
}

func TestLoginTextAndJSONOutputAreRedacted(t *testing.T) {
	for _, outputMode := range []string{"text", "json"} {
		t.Run(outputMode, func(t *testing.T) {
			var provider *httptest.Server
			tokenPolls := 0
			provider = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/_oidcgate/config":
					_ = json.NewEncoder(w).Encode(protocol.ServiceMetadata{Version: 1, Issuer: provider.URL, DeviceClientID: "device-client", Scopes: []string{"openid", "email"}, Audience: "api://gate", TokenTransport: protocol.BearerTokenTransport, ServiceID: "reports"})
				case "/.well-known/openid-configuration":
					_ = json.NewEncoder(w).Encode(map[string]string{"issuer": provider.URL, "authorization_endpoint": provider.URL + "/authorize", "token_endpoint": provider.URL + "/token", "device_authorization_endpoint": provider.URL + "/device", "jwks_uri": provider.URL + "/keys"})
				case "/device":
					_ = json.NewEncoder(w).Encode(map[string]any{"device_code": "device-secret", "user_code": "ABCD-EFGH", "verification_uri": "https://id.example/activate", "verification_uri_complete": "https://id.example/activate?user_code=ABCD-EFGH", "expires_in": 60, "interval": 2})
				case "/token":
					tokenPolls++
					if tokenPolls == 1 {
						w.WriteHeader(http.StatusBadRequest)
						_ = json.NewEncoder(w).Encode(map[string]string{"error": "authorization_pending"})
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "access-secret", "refresh_token": "refresh-secret", "token_type": "Bearer", "expires_in": 300})
				default:
					http.NotFound(w, r)
				}
			}))
			defer provider.Close()

			clock := &cliFakeClock{now: time.Date(2026, 8, 8, 12, 0, 0, 0, time.UTC)}
			credentialPath := filepath.Join(t.TempDir(), "credentials.json")
			var output bytes.Buffer
			var opened string
			args := []string{"login", "--credential-file", credentialPath, "--output", outputMode, "--open-browser", provider.URL}
			if outputMode == "text" {
				args = append(args[:1], append([]string{"--no-store"}, args[1:]...)...)
			}
			err := runWithDependencies(context.Background(), args, provider.Client(), &output, clock, func(_ context.Context, target string) error {
				opened = target
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if opened != "https://id.example/activate?user_code=ABCD-EFGH" || tokenPolls != 2 {
				t.Fatalf("opened=%q polls=%d", opened, tokenPolls)
			}
			for _, secret := range []string{"device-secret", "access-secret", "refresh-secret"} {
				if strings.Contains(output.String(), secret) {
					t.Fatalf("output leaked %q: %s", secret, output.String())
				}
			}
			if outputMode == "json" {
				decoder := json.NewDecoder(bytes.NewReader(output.Bytes()))
				var pending, authenticated map[string]any
				if err := decoder.Decode(&pending); err != nil || pending["status"] != "authorization_pending" || pending["user_code"] != "ABCD-EFGH" {
					t.Fatalf("pending JSON output=%s error=%v", output.String(), err)
				}
				if err := decoder.Decode(&authenticated); err != nil || authenticated["status"] != "authenticated" || authenticated["token_type"] != "Bearer" {
					t.Fatalf("authenticated JSON output=%s error=%v", output.String(), err)
				}
			} else if !strings.Contains(output.String(), "Waiting for authentication") || !strings.Contains(output.String(), "Authenticated.") {
				t.Fatalf("text output=%s", output.String())
			}
			key := serviceprofile.CredentialKey(protocol.ServiceMetadata{Version: 1, Issuer: provider.URL, DeviceClientID: "device-client", Scopes: []string{"openid", "email"}, Audience: "api://gate", TokenTransport: protocol.BearerTokenTransport, ServiceID: "reports"})
			stored, storeErr := (&credentials.FileStore{Path: credentialPath}).Get(context.Background(), key)
			if outputMode == "text" && !errors.Is(storeErr, credentials.ErrNotFound) {
				t.Fatalf("--no-store persisted credential: %v", storeErr)
			}
			if outputMode == "json" && (storeErr != nil || stored.AccessToken != "access-secret" || stored.RefreshToken != "refresh-secret") {
				t.Fatalf("stored credential=%+v error=%v", stored, storeErr)
			}
		})
	}
}

func TestCredentialCommandsAndExplicitTokenOutput(t *testing.T) {
	var provider *httptest.Server
	provider = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/_oidcgate/config":
			_ = json.NewEncoder(w).Encode(protocol.ServiceMetadata{Version: 1, Issuer: provider.URL, DeviceClientID: "device-client", Scopes: []string{"openid"}, Audience: "api://gate", TokenTransport: protocol.BearerTokenTransport, ServiceID: "reports"})
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": provider.URL, "authorization_endpoint": provider.URL + "/authorize", "token_endpoint": provider.URL + "/token", "jwks_uri": provider.URL + "/keys"})
		default:
			http.NotFound(w, r)
		}
	}))
	defer provider.Close()
	profile, err := serviceprofile.Discover(context.Background(), provider.Client(), provider.URL)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "credentials.json")
	store := &credentials.FileStore{Path: path}
	expiresAt := time.Now().Add(time.Hour).UTC()
	if err := store.Put(context.Background(), profile.CredentialKey, credentials.Credential{AccessToken: "explicit-secret", TokenType: "Bearer", ExpiresAt: expiresAt}); err != nil {
		t.Fatal(err)
	}

	var status bytes.Buffer
	if err := run(context.Background(), []string{"status", "--output", "json", "--credential-file", path, provider.URL}, provider.Client(), &status); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(status.String(), "explicit-secret") || !strings.Contains(status.String(), `"stored":true`) {
		t.Fatalf("status=%s", status.String())
	}
	var token bytes.Buffer
	if err := run(context.Background(), []string{"token", "--credential-file", path, provider.URL}, provider.Client(), &token); err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(token.String()) != "explicit-secret" {
		t.Fatalf("token=%q", token.String())
	}
	var logout bytes.Buffer
	if err := run(context.Background(), []string{"logout", "--credential-file", path, provider.URL}, provider.Client(), &logout); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Get(context.Background(), profile.CredentialKey); !errors.Is(err, credentials.ErrNotFound) {
		t.Fatalf("credential remains: %v", err)
	}
}

func TestExitCodeMapping(t *testing.T) {
	tests := []struct {
		err  error
		want int
	}{
		{err: mapFlowError("login", &deviceflow.Error{Kind: deviceflow.ErrorDenied}), want: 4},
		{err: mapFlowError("login", &deviceflow.Error{Kind: deviceflow.ErrorExpired}), want: 4},
		{err: mapFlowError("login", &deviceflow.Error{Kind: deviceflow.ErrorUnavailable}), want: 6},
		{err: mapFlowError("login", context.Canceled), want: 1},
		{err: errors.New("write failed"), want: 1},
	}
	for _, test := range tests {
		if got := exitCode(test.err); got != test.want {
			t.Fatalf("exitCode(%v)=%d, want %d", test.err, got, test.want)
		}
	}
}
