// Package protocol defines versioned public contracts shared by the server and CLI.
package protocol

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

const (
	ServiceMetadataVersion = 1
	BearerTokenTransport   = "authorization_bearer"
)

type ServiceMetadata struct {
	Version        int      `json:"version"`
	Issuer         string   `json:"issuer"`
	DeviceClientID string   `json:"device_client_id"`
	Scopes         []string `json:"scopes"`
	Audience       string   `json:"audience"`
	TokenTransport string   `json:"token_transport"`
	ServiceID      string   `json:"service_id"`
}

func (m ServiceMetadata) Validate() error {
	var problems []error
	if m.Version != ServiceMetadataVersion {
		problems = append(problems, fmt.Errorf("unsupported metadata version %d", m.Version))
	}
	issuer, err := url.Parse(m.Issuer)
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" || issuer.User != nil || issuer.RawQuery != "" || issuer.Fragment != "" {
		problems = append(problems, errors.New("issuer must be an absolute HTTPS URL without user information, query, or fragment"))
	}
	if !boundedIdentifier(m.DeviceClientID, 512) {
		problems = append(problems, errors.New("device_client_id must be non-empty and at most 512 characters"))
	}
	if !boundedIdentifier(m.Audience, 1024) {
		problems = append(problems, errors.New("audience must be non-empty and at most 1024 characters"))
	}
	if m.TokenTransport != BearerTokenTransport {
		problems = append(problems, fmt.Errorf("unsupported token_transport %q", m.TokenTransport))
	}
	if !boundedIdentifier(m.ServiceID, 256) {
		problems = append(problems, errors.New("service_id must be non-empty and at most 256 characters"))
	}
	if len(m.Scopes) == 0 || len(m.Scopes) > 100 {
		problems = append(problems, errors.New("scopes must contain between 1 and 100 values"))
	}
	seen := make(map[string]struct{}, len(m.Scopes))
	for _, scope := range m.Scopes {
		if !boundedIdentifier(scope, 256) || strings.ContainsAny(scope, " \t\r\n") {
			problems = append(problems, fmt.Errorf("invalid scope %q", scope))
			continue
		}
		if _, duplicate := seen[scope]; duplicate {
			problems = append(problems, fmt.Errorf("duplicate scope %q", scope))
		}
		seen[scope] = struct{}{}
	}
	if len(problems) != 0 {
		return fmt.Errorf("invalid service metadata: %w", errors.Join(problems...))
	}
	return nil
}

func boundedIdentifier(value string, maximum int) bool {
	if value == "" || len(value) > maximum {
		return false
	}
	for _, char := range value {
		if char < 0x20 || char == 0x7f {
			return false
		}
	}
	return true
}
