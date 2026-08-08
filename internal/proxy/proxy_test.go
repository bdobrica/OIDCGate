package proxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"testing"
	"time"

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

func TestProxyStreamsServerSentEvents(t *testing.T) {
	release := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: first\n\n")
		w.(http.Flusher).Flush()
		<-release
		_, _ = io.WriteString(w, "data: second\n\n")
	}))
	defer upstream.Close()
	proxyServer := newProxyServer(t, upstream.URL, Options{FlushInterval: time.Second})
	defer proxyServer.Close()
	response, err := proxyServer.Client().Get(proxyServer.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	line, err := bufio.NewReader(response.Body).ReadString('\n')
	if err != nil || line != "data: first\n" {
		t.Fatalf("first line=%q err=%v", line, err)
	}
	close(release)
}

func TestProxyForwardsWebSocketUpgrade(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			http.Error(w, "upgrade required", http.StatusBadRequest)
			return
		}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		_ = rw.Flush()
		line, _ := rw.ReadString('\n')
		_, _ = rw.WriteString(line)
		_ = rw.Flush()
	}))
	defer upstream.Close()
	proxyServer := newProxyServer(t, upstream.URL, Options{})
	defer proxyServer.Close()
	address := strings.TrimPrefix(proxyServer.URL, "http://")
	conn, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = fmt.Fprintf(conn, "GET /socket HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", address)
	rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
	response, err := http.ReadResponse(rw.Reader, &http.Request{Method: http.MethodGet})
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status=%d", response.StatusCode)
	}
	_, _ = rw.WriteString("websocket-payload\n")
	_ = rw.Flush()
	line, err := rw.ReadString('\n')
	if err != nil || line != "websocket-payload\n" {
		t.Fatalf("echo=%q err=%v", line, err)
	}
}

func TestRequestBodyLimitAndUnlimitedStreaming(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, err := io.Copy(io.Discard, r.Body)
		if err == nil {
			_, _ = fmt.Fprint(w, n)
		}
	}))
	defer upstream.Close()
	for _, test := range []struct {
		name   string
		limit  int64
		size   int
		status int
	}{
		{"unlimited large body", 0, 2 << 20, http.StatusOK}, {"body above limit", 1024, 1025, http.StatusRequestEntityTooLarge}, {"body at limit", 1024, 1024, http.StatusOK},
	} {
		t.Run(test.name, func(t *testing.T) {
			proxyServer := newLimitedProxyServer(t, upstream.URL, Options{}, test.limit)
			defer proxyServer.Close()
			response, err := http.Post(proxyServer.URL, "application/octet-stream", strings.NewReader(strings.Repeat("x", test.size)))
			if err != nil {
				t.Fatal(err)
			}
			defer response.Body.Close()
			if response.StatusCode != test.status {
				t.Fatalf("status=%d", response.StatusCode)
			}
		})
	}
}

func TestChunkedRequestBodyLimit(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { _, _ = io.Copy(io.Discard, r.Body) }))
	defer upstream.Close()
	proxyServer := newLimitedProxyServer(t, upstream.URL, Options{}, 1024)
	defer proxyServer.Close()
	reader, writer := io.Pipe()
	go func() { _, err := io.WriteString(writer, strings.Repeat("x", 1025)); _ = writer.CloseWithError(err) }()
	request, err := http.NewRequest(http.MethodPost, proxyServer.URL, reader)
	if err != nil {
		t.Fatal(err)
	}
	response, err := proxyServer.Client().Do(request)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("status=%d", response.StatusCode)
	}
}

func TestProxyReturnsStableGatewayTimeout(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(100 * time.Millisecond)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	proxyServer := newProxyServer(t, upstream.URL, Options{ResponseHeaderTimeout: 10 * time.Millisecond})
	defer proxyServer.Close()
	response, err := proxyServer.Client().Get(proxyServer.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	if response.StatusCode != http.StatusGatewayTimeout || !strings.Contains(string(body), `"upstream_timeout"`) {
		t.Fatalf("response=%d %s", response.StatusCode, body)
	}
}

func TestClientDisconnectCancelsUpstreamRequest(t *testing.T) {
	started := make(chan struct{})
	canceled := make(chan struct{})
	upstream := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(started)
		<-r.Context().Done()
		close(canceled)
	}))
	defer upstream.Close()
	proxyServer := newProxyServer(t, upstream.URL, Options{})
	defer proxyServer.Close()
	conn, err := net.Dial("tcp", strings.TrimPrefix(proxyServer.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fmt.Fprintf(conn, "GET /slow HTTP/1.1\r\nHost: gate.example\r\n\r\n")
	<-started
	_ = conn.Close()
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("upstream did not observe client disconnect")
	}
}

func BenchmarkProxyRewrite(b *testing.B) {
	target, _ := url.Parse("http://127.0.0.1:8080/base")
	p := New(target, false, IdentityHeaders{Subject: "X-OIDCGate-Subject"})
	principal := authn.Principal{Subject: "benchmark-user", Groups: []string{"engineering"}}
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		in := httptest.NewRequest(http.MethodGet, "http://gate.example/path?q=1", nil)
		in = in.WithContext(authn.WithPrincipal(in.Context(), principal))
		p.Rewrite(&httputil.ProxyRequest{In: in, Out: in.Clone(in.Context())})
	}
}

func newProxyServer(t *testing.T, upstream string, options Options) *httptest.Server {
	return newLimitedProxyServer(t, upstream, options, 0)
}

func newLimitedProxyServer(t *testing.T, upstream string, options Options, limit int64) *httptest.Server {
	t.Helper()
	target, err := url.Parse(upstream)
	if err != nil {
		t.Fatal(err)
	}
	return httptest.NewServer(LimitRequestBody(NewWithOptions(target, false, IdentityHeaders{}, options), limit))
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
