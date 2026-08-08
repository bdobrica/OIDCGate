package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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
