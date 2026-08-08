package deviceflow

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

type fakeClock struct {
	now    time.Time
	sleeps []time.Duration
	err    error
}

func (f *fakeClock) Now() time.Time { return f.now }
func (f *fakeClock) Sleep(_ context.Context, delay time.Duration) error {
	f.sleeps = append(f.sleeps, delay)
	if f.err != nil {
		return f.err
	}
	f.now = f.now.Add(delay)
	return nil
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }

func response(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body))}
}

func testConfig() Config {
	return Config{DeviceAuthorizationEndpoint: "https://id.example/device", TokenEndpoint: "https://id.example/token", ClientID: "public-client", Scopes: []string{"openid", "email"}}
}

func TestAuthorizeUsesFormAndProviderInterval(t *testing.T) {
	clock := &fakeClock{now: time.Unix(100, 0)}
	client := Client{Clock: clock, HTTP: &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
			t.Fatalf("content type = %q", request.Header.Get("Content-Type"))
		}
		body, _ := io.ReadAll(request.Body)
		values, _ := url.ParseQuery(string(body))
		if values.Get("client_id") != "public-client" || values.Get("scope") != "openid email" {
			t.Fatalf("form = %v", values)
		}
		return response(200, `{"device_code":"device-secret","user_code":"ABCD-EFGH","verification_uri":"https://id.example/activate","verification_uri_complete":"https://id.example/activate?user_code=ABCD-EFGH","expires_in":600,"interval":7}`), nil
	})}}
	authorization, err := client.Authorize(context.Background(), testConfig())
	if err != nil {
		t.Fatal(err)
	}
	if authorization.Interval != 7*time.Second || !authorization.ExpiresAt.Equal(clock.now.Add(10*time.Minute)) || authorization.DeviceCode != "device-secret" {
		t.Fatalf("authorization = %+v", authorization)
	}
}

func TestPollStateTransitions(t *testing.T) {
	tests := []struct {
		name       string
		responses  []string
		wantKind   ErrorKind
		wantToken  bool
		wantSleeps []time.Duration
	}{
		{name: "success", responses: []string{`{"access_token":"access-secret","refresh_token":"refresh-secret","token_type":"Bearer","expires_in":60}`}, wantToken: true, wantSleeps: []time.Duration{3 * time.Second}},
		{name: "pending", responses: []string{`{"error":"authorization_pending"}`, `{"access_token":"access-secret","token_type":"bearer","expires_in":60}`}, wantToken: true, wantSleeps: []time.Duration{3 * time.Second, 3 * time.Second}},
		{name: "slow down grows interval", responses: []string{`{"error":"slow_down"}`, `{"error":"authorization_pending"}`, `{"access_token":"access-secret","token_type":"Bearer","expires_in":60}`}, wantToken: true, wantSleeps: []time.Duration{3 * time.Second, 8 * time.Second, 8 * time.Second}},
		{name: "denied", responses: []string{`{"error":"access_denied"}`}, wantKind: ErrorDenied, wantSleeps: []time.Duration{3 * time.Second}},
		{name: "provider expiry", responses: []string{`{"error":"expired_token"}`}, wantKind: ErrorExpired, wantSleeps: []time.Duration{3 * time.Second}},
		{name: "other provider error", responses: []string{`{"error":"temporarily_unavailable","error_description":"access-secret"}`}, wantKind: ErrorUnavailable, wantSleeps: []time.Duration{3 * time.Second}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			clock := &fakeClock{now: time.Unix(100, 0)}
			requestIndex := 0
			client := Client{Clock: clock, HTTP: &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
				body, _ := io.ReadAll(request.Body)
				values, _ := url.ParseQuery(string(body))
				if values.Get("device_code") != "device-secret" || values.Get("grant_type") != "urn:ietf:params:oauth:grant-type:device_code" {
					t.Fatalf("form = %v", values)
				}
				bodyText := test.responses[requestIndex]
				requestIndex++
				status := http.StatusBadRequest
				if strings.Contains(bodyText, "access_token") {
					status = http.StatusOK
				}
				return response(status, bodyText), nil
			})}}
			authorization := Authorization{DeviceCode: "device-secret", ExpiresAt: clock.now.Add(time.Minute), Interval: 3 * time.Second}
			token, err := client.Poll(context.Background(), testConfig(), authorization)
			if test.wantToken {
				if err != nil || token.AccessToken != "access-secret" {
					t.Fatalf("token = %+v, error = %v", token, err)
				}
			} else if !IsKind(err, test.wantKind) {
				t.Fatalf("error = %v, want kind %q", err, test.wantKind)
			}
			if len(clock.sleeps) != len(test.wantSleeps) {
				t.Fatalf("sleeps = %v, want %v", clock.sleeps, test.wantSleeps)
			}
			for index := range clock.sleeps {
				if clock.sleeps[index] != test.wantSleeps[index] {
					t.Fatalf("sleeps = %v, want %v", clock.sleeps, test.wantSleeps)
				}
			}
			if err != nil && strings.Contains(err.Error(), "access-secret") {
				t.Fatalf("error leaked provider content: %v", err)
			}
		})
	}
}

func TestPollExpiresWithoutPollingEarly(t *testing.T) {
	clock := &fakeClock{now: time.Unix(100, 0)}
	called := false
	client := Client{Clock: clock, HTTP: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		called = true
		return response(500, `{}`), nil
	})}}
	_, err := client.Poll(context.Background(), testConfig(), Authorization{DeviceCode: "secret", ExpiresAt: clock.now.Add(2 * time.Second), Interval: 5 * time.Second})
	if !IsKind(err, ErrorExpired) || called || len(clock.sleeps) != 1 || clock.sleeps[0] != 2*time.Second {
		t.Fatalf("error=%v called=%v sleeps=%v", err, called, clock.sleeps)
	}
}

func TestPollCancellationAndTimeout(t *testing.T) {
	for _, stopped := range []error{context.Canceled, context.DeadlineExceeded} {
		clock := &fakeClock{now: time.Unix(100, 0), err: stopped}
		client := Client{Clock: clock}
		_, err := client.Poll(context.Background(), testConfig(), Authorization{DeviceCode: "secret", ExpiresAt: clock.now.Add(time.Minute), Interval: time.Second})
		if !errors.Is(err, stopped) {
			t.Fatalf("error = %v, want %v", err, stopped)
		}
	}
}

func TestResponsesAreValidatedAndRedacted(t *testing.T) {
	tests := []struct{ name, body, want string }{
		{name: "missing device code", body: `{"user_code":"access-secret","verification_uri":"https://id.example/activate","expires_in":60}`, want: "incomplete"},
		{name: "insecure verification URI", body: `{"device_code":"access-secret","user_code":"CODE","verification_uri":"http://id.example/activate","expires_in":60}`, want: "absolute HTTPS"},
		{name: "invalid JSON", body: `{"device_code":"access-secret"`, want: "not valid JSON"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := Client{HTTP: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) { return response(200, test.body), nil })}}
			_, err := client.Authorize(context.Background(), testConfig())
			if err == nil || !strings.Contains(err.Error(), test.want) || strings.Contains(err.Error(), "access-secret") {
				t.Fatalf("error = %v", err)
			}
		})
	}
}
