package proxy

import (
	"net/http"
	"net/http/httputil"
	"net/url"
)

var untrustedIdentityHeaders = []string{
	"X-OIDCGate-User", "X-OIDCGate-Email", "X-OIDCGate-Groups",
	"X-OIDCGate-Subject", "X-OIDCGate-Issuer", "X-OIDCGate-Auth-Method",
	"X-Authenticated-User", "X-Authenticated-Email", "X-Authenticated-Groups", "X-Authenticated-Subject",
}

func New(target *url.URL, preserveHost bool, configuredIdentityHeaders []string) *httputil.ReverseProxy {
	p := &httputil.ReverseProxy{}
	p.Rewrite = func(r *httputil.ProxyRequest) {
		for _, h := range untrustedIdentityHeaders {
			r.Out.Header.Del(h)
		}
		for _, h := range configuredIdentityHeaders {
			r.Out.Header.Del(h)
		}
		// Authentication terminates at OIDCGate; credentials never reach the upstream.
		r.Out.Header.Del("Authorization")
		r.SetURL(target)
		r.SetXForwarded()
		if preserveHost {
			r.Out.Host = r.In.Host
		}
	}
	p.ErrorHandler = func(w http.ResponseWriter, _ *http.Request, _ error) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = w.Write([]byte(`{"error":"upstream_unavailable","message":"The upstream service is unavailable."}` + "\n"))
	}
	return p
}
