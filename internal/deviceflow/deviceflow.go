// Package deviceflow implements the OAuth 2.0 Device Authorization Grant.
package deviceflow

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	defaultInterval = 5 * time.Second
	slowDownStep    = 5 * time.Second
	maxResponseSize = int64(64 << 10)
)

type ErrorKind string

const (
	ErrorDenied      ErrorKind = "access_denied"
	ErrorExpired     ErrorKind = "expired_token"
	ErrorUnavailable ErrorKind = "provider_unavailable"
	ErrorInvalid     ErrorKind = "invalid_provider_response"
)

type Error struct {
	Kind ErrorKind
	err  error
}

func (e *Error) Error() string {
	if e.err == nil {
		return string(e.Kind)
	}
	return fmt.Sprintf("%s: %v", e.Kind, e.err)
}

func (e *Error) Unwrap() error { return e.err }

func IsKind(err error, kind ErrorKind) bool {
	var flowErr *Error
	return errors.As(err, &flowErr) && flowErr.Kind == kind
}

type Clock interface {
	Now() time.Time
	Sleep(context.Context, time.Duration) error
}

type RealClock struct{}

func (RealClock) Now() time.Time { return time.Now() }
func (RealClock) Sleep(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

type Config struct {
	DeviceAuthorizationEndpoint string
	TokenEndpoint               string
	ClientID                    string
	Scopes                      []string
}

type Authorization struct {
	DeviceCode              string
	UserCode                string
	VerificationURI         string
	VerificationURIComplete string
	ExpiresAt               time.Time
	Interval                time.Duration
}

type Token struct {
	AccessToken  string
	RefreshToken string
	TokenType    string
	ExpiresIn    time.Duration
	Scope        string
}

type Client struct {
	HTTP  *http.Client
	Clock Clock
}

func (c Client) Authorize(ctx context.Context, config Config) (Authorization, error) {
	if err := validateConfig(config); err != nil {
		return Authorization{}, err
	}
	values := url.Values{"client_id": {config.ClientID}, "scope": {strings.Join(config.Scopes, " ")}}
	var response struct {
		DeviceCode              string `json:"device_code"`
		UserCode                string `json:"user_code"`
		VerificationURI         string `json:"verification_uri"`
		VerificationURL         string `json:"verification_url"`
		VerificationURIComplete string `json:"verification_uri_complete"`
		ExpiresIn               int64  `json:"expires_in"`
		Interval                int64  `json:"interval"`
	}
	if err := c.postForm(ctx, config.DeviceAuthorizationEndpoint, values, &response); err != nil {
		return Authorization{}, err
	}
	if response.VerificationURI == "" {
		response.VerificationURI = response.VerificationURL
	}
	if response.DeviceCode == "" || response.UserCode == "" || response.ExpiresIn <= 0 {
		return Authorization{}, &Error{Kind: ErrorInvalid, err: errors.New("device authorization response is incomplete")}
	}
	if err := validateHTTPSURL("verification URI", response.VerificationURI); err != nil {
		return Authorization{}, &Error{Kind: ErrorInvalid, err: err}
	}
	if response.VerificationURIComplete != "" {
		if err := validateHTTPSURL("complete verification URI", response.VerificationURIComplete); err != nil {
			return Authorization{}, &Error{Kind: ErrorInvalid, err: err}
		}
	}
	interval := defaultInterval
	if response.Interval > 0 {
		interval = time.Duration(response.Interval) * time.Second
	}
	return Authorization{
		DeviceCode: response.DeviceCode, UserCode: response.UserCode,
		VerificationURI: response.VerificationURI, VerificationURIComplete: response.VerificationURIComplete,
		ExpiresAt: c.clock().Now().Add(time.Duration(response.ExpiresIn) * time.Second), Interval: interval,
	}, nil
}

func (c Client) Poll(ctx context.Context, config Config, authorization Authorization) (Token, error) {
	if err := validateConfig(config); err != nil {
		return Token{}, err
	}
	if authorization.DeviceCode == "" || authorization.ExpiresAt.IsZero() {
		return Token{}, &Error{Kind: ErrorInvalid, err: errors.New("device authorization state is incomplete")}
	}
	interval := authorization.Interval
	if interval <= 0 {
		interval = defaultInterval
	}
	for {
		remaining := authorization.ExpiresAt.Sub(c.clock().Now())
		if remaining <= 0 {
			return Token{}, &Error{Kind: ErrorExpired}
		}
		delay := interval
		if delay > remaining {
			delay = remaining
		}
		if err := c.clock().Sleep(ctx, delay); err != nil {
			return Token{}, err
		}
		if !c.clock().Now().Before(authorization.ExpiresAt) {
			return Token{}, &Error{Kind: ErrorExpired}
		}
		values := url.Values{
			"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
			"device_code": {authorization.DeviceCode},
			"client_id":   {config.ClientID},
		}
		var response struct {
			AccessToken  string `json:"access_token"`
			RefreshToken string `json:"refresh_token"`
			TokenType    string `json:"token_type"`
			ExpiresIn    int64  `json:"expires_in"`
			Scope        string `json:"scope"`
			Error        string `json:"error"`
		}
		status, err := c.postFormStatus(ctx, config.TokenEndpoint, values, &response)
		if err != nil {
			return Token{}, err
		}
		switch response.Error {
		case "authorization_pending":
			continue
		case "slow_down":
			interval += slowDownStep
			continue
		case "access_denied":
			return Token{}, &Error{Kind: ErrorDenied}
		case "expired_token":
			return Token{}, &Error{Kind: ErrorExpired}
		case "":
			if status != http.StatusOK || response.AccessToken == "" || !strings.EqualFold(response.TokenType, "Bearer") || response.ExpiresIn <= 0 {
				return Token{}, &Error{Kind: ErrorInvalid, err: errors.New("token response is incomplete")}
			}
			return Token{AccessToken: response.AccessToken, RefreshToken: response.RefreshToken, TokenType: response.TokenType, ExpiresIn: time.Duration(response.ExpiresIn) * time.Second, Scope: response.Scope}, nil
		default:
			return Token{}, &Error{Kind: ErrorUnavailable, err: fmt.Errorf("provider returned OAuth error %q", response.Error)}
		}
	}
}

func (c Client) postForm(ctx context.Context, endpoint string, values url.Values, target any) error {
	status, err := c.postFormStatus(ctx, endpoint, values, target)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return &Error{Kind: ErrorUnavailable, err: fmt.Errorf("provider returned HTTP status %d", status)}
	}
	return nil
}

func (c Client) postFormStatus(ctx context.Context, endpoint string, values url.Values, target any) (int, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(values.Encode()))
	if err != nil {
		return 0, &Error{Kind: ErrorInvalid, err: errors.New("cannot create provider request")}
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	request.Header.Set("Accept", "application/json")
	response, err := c.http().Do(request)
	if err != nil {
		return 0, &Error{Kind: ErrorUnavailable, err: errors.New("provider request failed")}
	}
	defer response.Body.Close()
	limited := io.LimitReader(response.Body, maxResponseSize+1)
	body, err := io.ReadAll(limited)
	if err != nil {
		return 0, &Error{Kind: ErrorUnavailable, err: errors.New("cannot read provider response")}
	}
	if int64(len(body)) > maxResponseSize {
		return 0, &Error{Kind: ErrorInvalid, err: errors.New("provider response is too large")}
	}
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	if err := decoder.Decode(target); err != nil {
		return 0, &Error{Kind: ErrorInvalid, err: errors.New("provider response is not valid JSON")}
	}
	return response.StatusCode, nil
}

func (c Client) http() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return http.DefaultClient
}

func (c Client) clock() Clock {
	if c.Clock != nil {
		return c.Clock
	}
	return RealClock{}
}

func validateConfig(config Config) error {
	if config.ClientID == "" || len(config.Scopes) == 0 {
		return &Error{Kind: ErrorInvalid, err: errors.New("device client ID and scopes are required")}
	}
	if err := validateHTTPSURL("device authorization endpoint", config.DeviceAuthorizationEndpoint); err != nil {
		return &Error{Kind: ErrorInvalid, err: err}
	}
	if err := validateHTTPSURL("token endpoint", config.TokenEndpoint); err != nil {
		return &Error{Kind: ErrorInvalid, err: err}
	}
	return nil
}

func validateHTTPSURL(name, raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		return fmt.Errorf("%s must be an absolute HTTPS URL without user information or fragment", name)
	}
	return nil
}
