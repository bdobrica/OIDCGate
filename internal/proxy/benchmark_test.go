package proxy

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func BenchmarkProxyRequest(b *testing.B) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	b.Cleanup(upstream.Close)
	handler := New(mustURL(b, upstream.URL), false, IdentityHeaders{})
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		request := httptest.NewRequest(http.MethodGet, "http://gate.test/benchmark", nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusNoContent {
			b.Fatal(response.Code)
		}
	}
}

func mustURL(tb testing.TB, raw string) *url.URL {
	tb.Helper()
	value, err := url.Parse(raw)
	if err != nil {
		tb.Fatal(err)
	}
	return value
}
