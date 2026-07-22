package jwks

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestCacheHitAndHTTPRevalidation(t *testing.T) {
	var requests atomic.Int32
	var conditional atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Cache-Control", "max-age=60")
		w.Header().Set("ETag", `"version-1"`)
		if r.Header.Get("If-None-Match") == `"version-1"` {
			conditional.Store(true)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		writeKeys(t, w, "first")
	}))
	defer server.Close()
	cache := testCache(server)
	if err := cache.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := cache.Lookup(context.Background(), "first"); err != nil || !ok {
		t.Fatalf("lookup = %v, %v", ok, err)
	}
	if requests.Load() != 1 {
		t.Fatalf("cache hit made %d requests", requests.Load())
	}
	if err := cache.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !conditional.Load() || !cache.Ready() {
		t.Fatal("conditional refresh did not retain the usable cache")
	}
}

func TestUnknownKIDRefreshesOnceAndRotates(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		request := requests.Add(1)
		w.Header().Set("Cache-Control", "max-age=60")
		if request == 1 {
			writeKeys(t, w, "old")
			return
		}
		writeKeys(t, w, "new")
	}))
	defer server.Close()
	cache := testCache(server)
	if err := cache.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := cache.Lookup(context.Background(), "new"); err != nil || !ok {
		t.Fatalf("rotated lookup = %v, %v", ok, err)
	}
	if _, ok, err := cache.Lookup(context.Background(), "missing"); err != nil || ok {
		t.Fatalf("missing lookup = %v, %v", ok, err)
	}
	if requests.Load() != 2 {
		t.Fatalf("forced refresh rate limit made request count %d", requests.Load())
	}
}

func TestConcurrentUnknownKIDRefreshIsDeduplicated(t *testing.T) {
	var requests atomic.Int32
	refreshStarted := make(chan struct{})
	release := make(chan struct{})
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		request := requests.Add(1)
		w.Header().Set("Cache-Control", "max-age=60")
		if request == 1 {
			writeKeys(t, w, "old")
			return
		}
		if request == 2 {
			close(refreshStarted)
			<-release
		}
		writeKeys(t, w, "new")
	}))
	defer server.Close()
	cache := testCache(server)
	if err := cache.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}

	const callers = 12
	var wg sync.WaitGroup
	errs := make(chan error, callers)
	for range callers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, ok, err := cache.Lookup(context.Background(), "new")
			if err != nil || !ok {
				errs <- errors.New("new key was not returned")
			}
		}()
	}
	<-refreshStarted
	close(release)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	if requests.Load() != 2 {
		t.Fatalf("concurrent lookup made %d requests", requests.Load())
	}
}

func TestRefreshFailureKeepsUnexpiredKeysAndExpiryFailsClosed(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	var fail atomic.Bool
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if fail.Load() {
			http.Error(w, "outage", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Cache-Control", "max-age=30")
		writeKeys(t, w, "stable")
	}))
	defer server.Close()
	cache := testCacheWithOptions(server, Options{Now: func() time.Time { return now }})
	if err := cache.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	fail.Store(true)
	if err := cache.Refresh(context.Background()); err == nil {
		t.Fatal("refresh during outage unexpectedly succeeded")
	}
	if _, ok, _ := cache.Lookup(context.Background(), "stable"); !ok || !cache.Ready() {
		t.Fatal("unexpired key was not retained")
	}
	now = now.Add(31 * time.Second)
	if cache.Ready() {
		t.Fatal("expired cache remained ready")
	}
	if _, ok, err := cache.Lookup(context.Background(), "stable"); err == nil || ok {
		t.Fatalf("expired lookup = %v, %v", ok, err)
	}
}

func TestInvalidJWKSAndBoundsDoNotReplaceCache(t *testing.T) {
	var body atomic.Value
	body.Store(`{"keys":[{"kid":"good","kty":"RSA","n":"x","e":"AQAB"}]}`)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body.Load().(string)))
	}))
	defer server.Close()
	cache := testCacheWithOptions(server, Options{MaxDocumentSize: 128, MaxKeys: 2})
	if err := cache.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{
		`{"keys":`,
		`{"keys":[{"kid":"same","kty":"RSA"},{"kid":"same","kty":"EC"}]}`,
		`{"keys":[{"kid":"1","kty":"RSA"},{"kid":"2","kty":"RSA"},{"kid":"3","kty":"RSA"}]}`,
		`{"keys":[{"kid":"huge","kty":"RSA","n":"` + strings.Repeat("x", 200) + `"}]}`,
	} {
		body.Store(invalid)
		if err := cache.Refresh(context.Background()); err == nil {
			t.Fatalf("invalid JWKS accepted: %.40s", invalid)
		}
		if _, ok := cache.currentKey("good"); !ok {
			t.Fatal("invalid refresh replaced the prior cache")
		}
	}
}

func TestJWKSRedirectIsNotFollowed(t *testing.T) {
	var targetRequests atomic.Int32
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetRequests.Add(1)
		writeKeys(t, w, "redirected")
	}))
	defer target.Close()
	source := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", target.URL+"/keys")
		w.WriteHeader(http.StatusFound)
	}))
	defer source.Close()
	cache := testCache(source)
	if err := cache.Refresh(context.Background()); err == nil || !strings.Contains(err.Error(), "unexpected HTTP status 302") {
		t.Fatalf("redirect error = %v", err)
	}
	if targetRequests.Load() != 0 {
		t.Fatal("JWKS redirect target was contacted")
	}
}

func TestPeriodicRefresh(t *testing.T) {
	var requests atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.Header().Set("Cache-Control", "max-age=1")
		writeKeys(t, w, "periodic")
	}))
	defer server.Close()
	cache := testCacheWithOptions(server, Options{MinRefreshInterval: 10 * time.Millisecond})
	if err := cache.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go cache.Run(ctx, nil)
	deadline := time.After(800 * time.Millisecond)
	for requests.Load() < 2 {
		select {
		case <-deadline:
			t.Fatal("periodic refresh did not run")
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func TestCacheTTLHonorsHTTPBounds(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	tests := []struct {
		name   string
		header http.Header
		want   time.Duration
	}{
		{name: "max age and age", header: http.Header{"Cache-Control": {"max-age=60"}, "Age": {"10"}}, want: 50 * time.Second},
		{name: "safe upper bound", header: http.Header{"Cache-Control": {"max-age=999999"}}, want: time.Hour},
		{name: "expires fallback", header: http.Header{"Expires": {now.Add(30 * time.Second).UTC().Format(http.TimeFormat)}}, want: 30 * time.Second},
		{name: "no store wins", header: http.Header{"Cache-Control": {"no-store, max-age=60"}}, want: 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := cacheTTL(tt.header, now, 5*time.Minute, time.Hour); got != tt.want {
				t.Fatalf("cacheTTL() = %s, want %s", got, tt.want)
			}
		})
	}
}

func testCache(server *httptest.Server) *Cache {
	return testCacheWithOptions(server, Options{})
}

func testCacheWithOptions(server *httptest.Server, options Options) *Cache {
	if options.MinRefreshInterval == 0 {
		options.MinRefreshInterval = time.Second
	}
	return New(server.Client(), server.URL+"/keys", options)
}

func writeKeys(t *testing.T, w http.ResponseWriter, kids ...string) {
	t.Helper()
	keys := make([]map[string]string, 0, len(kids))
	for _, kid := range kids {
		keys = append(keys, map[string]string{"kid": kid, "kty": "RSA", "n": "x", "e": "AQAB"})
	}
	if err := json.NewEncoder(w).Encode(map[string]any{"keys": keys}); err != nil {
		t.Error(err)
	}
}
