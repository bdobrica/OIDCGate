package protocol

import (
	"strings"
	"testing"
)

func TestServiceMetadataValidation(t *testing.T) {
	valid := ServiceMetadata{Version: 1, Issuer: "https://id.example.test/oauth2/default", DeviceClientID: "device-client", Scopes: []string{"openid", "profile"}, Audience: "api://gate", TokenTransport: BearerTokenTransport, ServiceID: "reports"}
	if err := valid.Validate(); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		mutate func(*ServiceMetadata)
		want   string
	}{
		{name: "version", mutate: func(m *ServiceMetadata) { m.Version = 2 }, want: "unsupported metadata version"},
		{name: "issuer", mutate: func(m *ServiceMetadata) { m.Issuer = "http://id.example.test" }, want: "absolute HTTPS"},
		{name: "client", mutate: func(m *ServiceMetadata) { m.DeviceClientID = "" }, want: "device_client_id"},
		{name: "scopes", mutate: func(m *ServiceMetadata) { m.Scopes = []string{"openid", "openid"} }, want: "duplicate scope"},
		{name: "audience", mutate: func(m *ServiceMetadata) { m.Audience = "" }, want: "audience"},
		{name: "transport", mutate: func(m *ServiceMetadata) { m.TokenTransport = "cookie" }, want: "token_transport"},
		{name: "service", mutate: func(m *ServiceMetadata) { m.ServiceID = "" }, want: "service_id"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			metadata := valid
			metadata.Scopes = append([]string(nil), valid.Scopes...)
			test.mutate(&metadata)
			if err := metadata.Validate(); err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error=%v, want %q", err, test.want)
			}
		})
	}
}
