package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestFetch(t *testing.T) {
	tests := []struct {
		name   string
		change func(map[string]any)
		want   string
	}{
		{name: "valid"},
		{name: "issuer mismatch", change: func(m map[string]any) { m["issuer"] = "https://other.example" }, want: "does not exactly match"},
		{name: "missing mandatory metadata", change: func(m map[string]any) { delete(m, "jwks_uri") }, want: "missing jwks_uri"},
		{name: "insecure endpoint", change: func(m map[string]any) { m["token_endpoint"] = "http://provider.example/token" }, want: "token_endpoint must be an absolute HTTPS URL"},
		{name: "malformed endpoint", change: func(m map[string]any) { m["authorization_endpoint"] = "://bad" }, want: "authorization_endpoint must be"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var provider *httptest.Server
			provider = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				m := map[string]any{
					"issuer": provider.URL, "authorization_endpoint": provider.URL + "/authorize",
					"token_endpoint": provider.URL + "/token", "jwks_uri": provider.URL + "/keys",
					"device_authorization_endpoint": provider.URL + "/device", "revocation_endpoint": provider.URL + "/revoke",
				}
				if tt.change != nil {
					tt.change(m)
				}
				_ = json.NewEncoder(w).Encode(m)
			}))
			defer provider.Close()

			got, err := Fetch(context.Background(), provider.Client(), provider.URL)
			if tt.want == "" {
				if err != nil || got.JWKSURI != provider.URL+"/keys" {
					t.Fatalf("Fetch() = %#v, %v", got, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want substring %q", err, tt.want)
			}
		})
	}
}

func TestFetchUsesIssuerPath(t *testing.T) {
	var requestedPath string
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestedPath = r.URL.Path
		issuer := "https://" + r.Host + "/oauth2/default"
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer": issuer, "authorization_endpoint": issuer + "/authorize",
			"token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys",
		})
	}))
	defer provider.Close()
	_, err := Fetch(context.Background(), provider.Client(), provider.URL+"/oauth2/default")
	if err != nil {
		t.Fatal(err)
	}
	if requestedPath != "/oauth2/default/.well-known/openid-configuration" {
		t.Fatalf("requested path = %q", requestedPath)
	}
}

func TestFetchRejectsMalformedDocument(t *testing.T) {
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("{")) }))
	defer provider.Close()
	_, err := Fetch(context.Background(), provider.Client(), provider.URL)
	if err == nil || !strings.Contains(err.Error(), "decode discovery document") {
		t.Fatalf("error = %v", err)
	}
}

func TestFetchHonorsTimeoutAndCancellation(t *testing.T) {
	started := make(chan struct{})
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
	}))
	defer provider.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err := Fetch(ctx, provider.Client(), provider.URL)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timeout error = %v", err)
	}

	ctx, cancel = context.WithCancel(context.Background())
	go func() { <-started; cancel() }()
	// Use another server because the first handler has already closed started.
	cancel()
	_, err = Fetch(ctx, provider.Client(), provider.URL)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation error = %v", err)
	}
}
