package proxy

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"

	"github.com/bdobr/oidcgate/internal/authn"
)

func TestRewriteSanitizesAndInjectsTrustedIdentity(t *testing.T) {
	target, err := url.Parse("https://upstream.example/base")
	if err != nil {
		t.Fatal(err)
	}
	headers := IdentityHeaders{
		Subject: "X-Custom-Subject", User: "X-Custom-User", Email: "X-Custom-Email",
		Groups: "X-Custom-Groups", AuthMethod: "X-Custom-Auth",
	}
	proxy := New(target, false, headers)
	in := httptest.NewRequest(http.MethodGet, "https://gate.example/a%2Fb?q=one%20two", nil)
	in.Header["authorization"] = []string{"Bearer secret", "Bearer duplicate"}
	in.Header["x-oidcgate-user"] = []string{"forged-lowercase"}
	in.Header["X-Oidcgate-User"] = []string{"forged-canonical"}
	in.Header["x-custom-user"] = []string{"forged-custom"}
	in.Header["X-Custom-Groups"] = []string{"forged-one", "forged-two"}
	in.Header.Set("Cookie", "upstream_session=keep")
	in.Header.Set("X-Unrelated", "keep")
	principal := authn.Principal{
		Subject: "subject-123", Username: "ada", Email: "ada@example.test",
		Groups: []string{"engineering", "platform"}, AuthMethod: "bearer",
	}
	in = in.WithContext(authn.WithPrincipal(in.Context(), principal))
	out := in.Clone(in.Context())

	proxy.Rewrite(&httputil.ProxyRequest{In: in, Out: out})

	for _, name := range append(untrustedIdentityHeaders, "Authorization") {
		if got := headerValuesFold(out.Header, name); len(got) != 0 {
			t.Fatalf("untrusted header %q survived: %q", name, got)
		}
	}
	if got := out.Header.Get(headers.Subject); got != principal.Subject {
		t.Fatalf("subject=%q", got)
	}
	if got := out.Header.Values(headers.User); len(got) != 1 || got[0] != principal.Username {
		t.Fatalf("user values=%q", got)
	}
	if got := out.Header.Get(headers.Email); got != principal.Email {
		t.Fatalf("email=%q", got)
	}
	if got := out.Header.Get(headers.Groups); got != "engineering,platform" {
		t.Fatalf("groups=%q", got)
	}
	if got := out.Header.Get(headers.AuthMethod); got != "bearer" {
		t.Fatalf("auth method=%q", got)
	}
	if got := out.Header.Get("Cookie"); got != "upstream_session=keep" {
		t.Fatalf("cookie=%q", got)
	}
	if got := out.Header.Get("X-Unrelated"); got != "keep" {
		t.Fatalf("unrelated header=%q", got)
	}
	if out.URL.EscapedPath() != "/base/a%2Fb" || out.URL.RawQuery != "q=one%20two" {
		t.Fatalf("upstream URL=%s", out.URL.String())
	}
}

func TestRewriteWithoutPrincipalOnlySanitizes(t *testing.T) {
	target, _ := url.Parse("http://upstream.example")
	headers := IdentityHeaders{User: "X-Custom-User"}
	proxy := New(target, false, headers)
	in := httptest.NewRequest(http.MethodGet, "http://gate.example/", nil)
	in.Header.Set("X-Custom-User", "forged")
	out := in.Clone(in.Context())

	proxy.Rewrite(&httputil.ProxyRequest{In: in, Out: out})

	if got := out.Header.Get("X-Custom-User"); got != "" {
		t.Fatalf("custom identity survived without principal: %q", got)
	}
}

func TestProxyPropagatesCancellation(t *testing.T) {
	target, _ := url.Parse("http://upstream.example")
	proxy := New(target, false, IdentityHeaders{})
	canceled := make(chan struct{})
	proxy.Transport = roundTripperFunc(func(request *http.Request) (*http.Response, error) {
		<-request.Context().Done()
		close(canceled)
		return nil, request.Context().Err()
	})
	ctx, cancel := context.WithCancel(context.Background())
	request := httptest.NewRequest(http.MethodGet, "http://gate.example/slow", nil).WithContext(ctx)
	cancel()
	response := httptest.NewRecorder()

	proxy.ServeHTTP(response, request)

	select {
	case <-canceled:
	default:
		t.Fatal("upstream transport did not observe cancellation")
	}
	if response.Code != http.StatusBadGateway || !strings.Contains(response.Body.String(), "upstream_unavailable") {
		t.Fatalf("response=%d %s", response.Code, response.Body.String())
	}
}

func TestProxyReturnsStableUpstreamFailure(t *testing.T) {
	target, _ := url.Parse("http://upstream.example")
	proxy := New(target, false, IdentityHeaders{})
	proxy.Transport = roundTripperFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("sensitive internal connection failure")
	})
	response := httptest.NewRecorder()

	proxy.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "http://gate.example/", nil))

	if response.Code != http.StatusBadGateway || response.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("response=%d headers=%v", response.Code, response.Header())
	}
	if strings.Contains(response.Body.String(), "sensitive") || !strings.Contains(response.Body.String(), "upstream_unavailable") {
		t.Fatalf("body=%s", response.Body.String())
	}
}

type roundTripperFunc func(*http.Request) (*http.Response, error)

func (f roundTripperFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func headerValuesFold(header http.Header, name string) []string {
	var values []string
	for existing, existingValues := range header {
		if strings.EqualFold(existing, name) {
			values = append(values, existingValues...)
		}
	}
	return values
}
