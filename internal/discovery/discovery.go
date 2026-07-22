// Package discovery loads and validates OpenID Provider metadata.
package discovery

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

const maxDocumentSize = 1 << 20

type Metadata struct {
	Issuer                      string `json:"issuer"`
	AuthorizationEndpoint       string `json:"authorization_endpoint"`
	TokenEndpoint               string `json:"token_endpoint"`
	DeviceAuthorizationEndpoint string `json:"device_authorization_endpoint"`
	RevocationEndpoint          string `json:"revocation_endpoint"`
	JWKSURI                     string `json:"jwks_uri"`
}

func Fetch(ctx context.Context, client *http.Client, configuredIssuer string) (Metadata, error) {
	issuer, err := providerURL("configured issuer", configuredIssuer)
	if err != nil {
		return Metadata{}, err
	}
	if issuer.RawQuery != "" {
		return Metadata{}, errors.New("configured issuer must not contain a query")
	}
	discoveryURL := strings.TrimSuffix(issuer.String(), "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discoveryURL, nil)
	if err != nil {
		return Metadata{}, fmt.Errorf("create discovery request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return Metadata{}, fmt.Errorf("fetch discovery document: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDocumentSize))
		return Metadata{}, fmt.Errorf("fetch discovery document: unexpected HTTP status %d", resp.StatusCode)
	}

	var metadata Metadata
	decoder := json.NewDecoder(io.LimitReader(resp.Body, maxDocumentSize+1))
	if err := decoder.Decode(&metadata); err != nil {
		return Metadata{}, fmt.Errorf("decode discovery document: %w", err)
	}
	if err := ensureEOF(decoder); err != nil {
		return Metadata{}, err
	}
	if metadata.Issuer != configuredIssuer {
		return Metadata{}, fmt.Errorf("discovered issuer %q does not exactly match configured issuer %q", metadata.Issuer, configuredIssuer)
	}
	for name, raw := range map[string]string{
		"issuer": metadata.Issuer, "authorization_endpoint": metadata.AuthorizationEndpoint,
		"token_endpoint": metadata.TokenEndpoint, "jwks_uri": metadata.JWKSURI,
	} {
		if raw == "" {
			return Metadata{}, fmt.Errorf("discovery metadata is missing %s", name)
		}
		if _, err := providerURL(name, raw); err != nil {
			return Metadata{}, err
		}
	}
	for name, raw := range map[string]string{
		"device_authorization_endpoint": metadata.DeviceAuthorizationEndpoint,
		"revocation_endpoint":           metadata.RevocationEndpoint,
	} {
		if raw != "" {
			if _, err := providerURL(name, raw); err != nil {
				return Metadata{}, err
			}
		}
	}
	return metadata, nil
}

func providerURL(name, raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, fmt.Errorf("%s must be an absolute HTTPS URL without user information or fragment", name)
	}
	return u, nil
}

func ensureEOF(decoder *json.Decoder) error {
	var extra any
	err := decoder.Decode(&extra)
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err == nil {
		return errors.New("decode discovery document: multiple JSON values")
	}
	return fmt.Errorf("decode discovery document: %w", err)
}
