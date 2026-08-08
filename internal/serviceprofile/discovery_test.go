package serviceprofile

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/bdobr/oidcgate/pkg/protocol"
)

func TestDiscoverValidMetadataAndStableCredentialKey(t *testing.T) {
	metadata := validMetadata()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != metadataPath || r.URL.RawQuery != "" {
			t.Errorf("metadata request target=%s", r.URL.RequestURI())
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(metadata)
	}))
	defer server.Close()
	profile, err := Discover(context.Background(), server.Client(), server.URL+"/ignored/path?ignored=true")
	if err != nil {
		t.Fatal(err)
	}
	if profile.ServiceURL != server.URL || profile.Metadata.ServiceID != metadata.ServiceID || !strings.HasPrefix(profile.CredentialKey, "v1:") {
		t.Fatalf("unexpected profile: %+v", profile)
	}
	reordered := metadata
	reordered.Scopes = []string{"profile", "openid"}
	if CredentialKey(metadata) != CredentialKey(reordered) {
		t.Fatal("scope order changed the credential key")
	}
	changed := metadata
	changed.Audience = "api://different"
	if CredentialKey(metadata) == CredentialKey(changed) {
		t.Fatal("audience did not change the credential key")
	}
}

func TestDiscoverRejectsUnsafeOrInvalidResponses(t *testing.T) {
	tests := []struct {
		name    string
		respond func(http.ResponseWriter)
		want    string
	}{
		{name: "unknown secret", respond: jsonResponse(`{"version":1,"issuer":"https://id.example.test","device_client_id":"client","scopes":["openid"],"audience":"api://gate","token_transport":"authorization_bearer","service_id":"svc","client_secret":"leak"}`), want: "unknown field"},
		{name: "unsupported version", respond: jsonResponse(`{"version":2,"issuer":"https://id.example.test","device_client_id":"client","scopes":["openid"],"audience":"api://gate","token_transport":"authorization_bearer","service_id":"svc"}`), want: "unsupported metadata version"},
		{name: "incomplete", respond: jsonResponse(`{"version":1}`), want: "invalid service metadata"},
		{name: "multiple values", respond: jsonResponse(`{} {}`), want: "multiple JSON values"},
		{name: "wrong content type", respond: func(w http.ResponseWriter) { w.Header().Set("Content-Type", "text/html"); _, _ = w.Write([]byte("no")) }, want: "content type"},
		{name: "oversized", respond: func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(strings.Repeat("x", int(maxMetadataSize)+1)))
		}, want: "exceeds"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { test.respond(w) }))
			defer server.Close()
			_, err := Discover(context.Background(), server.Client(), server.URL)
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error=%v, want %q", err, test.want)
			}
		})
	}
}

func TestDiscoverAllowsSameOriginRedirect(t *testing.T) {
	metadata := validMetadata()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == metadataPath {
			http.Redirect(w, r, "/metadata/v1", http.StatusTemporaryRedirect)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(metadata)
	}))
	defer server.Close()
	profile, err := Discover(context.Background(), server.Client(), server.URL)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(profile.Metadata, metadata) {
		t.Fatalf("metadata=%+v", profile.Metadata)
	}
}

func TestDiscoverConstrainsRedirects(t *testing.T) {
	var crossOriginContacted atomic.Bool
	target := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { crossOriginContacted.Store(true) }))
	defer target.Close()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == metadataPath {
			http.Redirect(w, r, target.URL+metadataPath, http.StatusFound)
			return
		}
		http.NotFound(w, r)
	}))
	defer server.Close()
	_, err := Discover(context.Background(), server.Client(), server.URL)
	if err == nil || !strings.Contains(err.Error(), "remain on the service HTTPS origin") {
		t.Fatalf("redirect error=%v", err)
	}
	if crossOriginContacted.Load() {
		t.Fatal("cross-origin redirect target was contacted")
	}
}

func TestDiscoverRejectsInsecureAndFragmentedServiceURLs(t *testing.T) {
	for _, raw := range []string{"http://service.example", "https://user@service.example", "https://service.example/#fragment", "/relative"} {
		if _, err := Discover(context.Background(), http.DefaultClient, raw); err == nil {
			t.Fatalf("accepted unsafe URL %q", raw)
		}
	}
}

func validMetadata() protocol.ServiceMetadata {
	return protocol.ServiceMetadata{Version: 1, Issuer: "https://id.example.test/oauth2/default", DeviceClientID: "device-client", Scopes: []string{"openid", "profile"}, Audience: "api://gate", TokenTransport: protocol.BearerTokenTransport, ServiceID: "reports"}
}

func jsonResponse(body string) func(http.ResponseWriter) {
	return func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}
}
