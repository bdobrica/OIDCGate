// Package serviceprofile discovers and identifies public OIDCGate CLI profiles.
package serviceprofile

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/bdobr/oidcgate/pkg/protocol"
)

const (
	metadataPath    = "/_oidcgate/config"
	maxMetadataSize = int64(64 << 10)
	maxRedirects    = 3
)

type Profile struct {
	ServiceURL    string                   `json:"service_url"`
	CredentialKey string                   `json:"credential_profile_key"`
	Metadata      protocol.ServiceMetadata `json:"metadata"`
}

func Discover(ctx context.Context, client *http.Client, rawServiceURL string) (Profile, error) {
	serviceURL, err := parseServiceURL(rawServiceURL)
	if err != nil {
		return Profile{}, err
	}
	endpoint := *serviceURL
	endpoint.Path, endpoint.RawPath, endpoint.RawQuery, endpoint.Fragment = metadataPath, "", "", ""
	if client == nil {
		client = http.DefaultClient
	}
	boundedClient := *client
	previousCheck := client.CheckRedirect
	boundedClient.CheckRedirect = func(request *http.Request, via []*http.Request) error {
		if len(via) > maxRedirects {
			return errors.New("too many metadata redirects")
		}
		if request.URL.Scheme != "https" || !sameOrigin(request.URL, serviceURL) {
			return errors.New("metadata redirect must remain on the service HTTPS origin")
		}
		if previousCheck != nil {
			return previousCheck(request, via)
		}
		return nil
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return Profile{}, fmt.Errorf("create metadata request: %w", err)
	}
	request.Header.Set("Accept", "application/json")
	response, err := boundedClient.Do(request)
	if err != nil {
		return Profile{}, fmt.Errorf("fetch service metadata: %w", err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxMetadataSize))
		return Profile{}, fmt.Errorf("fetch service metadata: unexpected HTTP status %d", response.StatusCode)
	}
	mediaType := strings.ToLower(strings.TrimSpace(strings.Split(response.Header.Get("Content-Type"), ";")[0]))
	if mediaType != "application/json" {
		return Profile{}, fmt.Errorf("service metadata has unsupported content type %q", mediaType)
	}
	limited := io.LimitReader(response.Body, maxMetadataSize+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return Profile{}, fmt.Errorf("read service metadata: %w", err)
	}
	if int64(len(body)) > maxMetadataSize {
		return Profile{}, fmt.Errorf("service metadata exceeds %d bytes", maxMetadataSize)
	}
	var metadata protocol.ServiceMetadata
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&metadata); err != nil {
		return Profile{}, fmt.Errorf("decode service metadata: %w", err)
	}
	if err := ensureEOF(decoder); err != nil {
		return Profile{}, err
	}
	if err := metadata.Validate(); err != nil {
		return Profile{}, err
	}
	return Profile{ServiceURL: canonicalOrigin(serviceURL), CredentialKey: CredentialKey(metadata), Metadata: metadata}, nil
}

func CredentialKey(metadata protocol.ServiceMetadata) string {
	scopes := append([]string(nil), metadata.Scopes...)
	sort.Strings(scopes)
	canonical := strings.Join([]string{metadata.Issuer, metadata.DeviceClientID, metadata.Audience, strings.Join(scopes, "\x1f"), metadata.ServiceID}, "\x00")
	sum := sha256.Sum256([]byte(canonical))
	return "v1:" + hex.EncodeToString(sum[:])
}

func parseServiceURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Fragment != "" {
		return nil, errors.New("service URL must be an absolute HTTPS URL without user information or fragment")
	}
	return u, nil
}

func sameOrigin(left, right *url.URL) bool {
	return strings.EqualFold(left.Scheme, right.Scheme) && strings.EqualFold(left.Host, right.Host)
}

func canonicalOrigin(u *url.URL) string {
	return (&url.URL{Scheme: strings.ToLower(u.Scheme), Host: strings.ToLower(u.Host)}).String()
}

func ensureEOF(decoder *json.Decoder) error {
	var extra any
	err := decoder.Decode(&extra)
	if errors.Is(err, io.EOF) {
		return nil
	}
	if err == nil {
		return errors.New("decode service metadata: multiple JSON values")
	}
	return fmt.Errorf("decode service metadata: %w", err)
}

func DefaultClient() *http.Client {
	return &http.Client{Timeout: 10 * time.Second}
}
