package proxy

import (
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"

	"github.com/bdobr/oidcgate/internal/authn"
)

var untrustedIdentityHeaders = []string{
	"X-OIDCGate-User", "X-OIDCGate-Email", "X-OIDCGate-Groups",
	"X-OIDCGate-Subject", "X-OIDCGate-Issuer", "X-OIDCGate-Auth-Method",
	"X-Authenticated-User", "X-Authenticated-Email", "X-Authenticated-Groups", "X-Authenticated-Subject",
}

type IdentityHeaders struct {
	Subject    string
	User       string
	Email      string
	Groups     string
	AuthMethod string
}

func (h IdentityHeaders) all() []string {
	return []string{h.Subject, h.User, h.Email, h.Groups, h.AuthMethod}
}

func New(target *url.URL, preserveHost bool, identityHeaders IdentityHeaders) *httputil.ReverseProxy {
	p := &httputil.ReverseProxy{}
	p.Rewrite = func(r *httputil.ProxyRequest) {
		for _, h := range untrustedIdentityHeaders {
			deleteHeaderFold(r.Out.Header, h)
		}
		for _, h := range identityHeaders.all() {
			deleteHeaderFold(r.Out.Header, h)
		}
		// Authentication terminates at OIDCGate; credentials never reach the upstream.
		deleteHeaderFold(r.Out.Header, "Authorization")
		if principal, ok := authn.PrincipalFromContext(r.In.Context()); ok {
			setIdentityHeader(r.Out.Header, identityHeaders.Subject, principal.Subject)
			setIdentityHeader(r.Out.Header, identityHeaders.User, principal.Username)
			setIdentityHeader(r.Out.Header, identityHeaders.Email, principal.Email)
			setIdentityHeader(r.Out.Header, identityHeaders.Groups, strings.Join(principal.Groups, ","))
			setIdentityHeader(r.Out.Header, identityHeaders.AuthMethod, principal.AuthMethod)
		}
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

func setIdentityHeader(header http.Header, name, value string) {
	if name != "" && value != "" && validHeaderValue(value) {
		header.Set(name, value)
	}
}

func deleteHeaderFold(header http.Header, name string) {
	for existing := range header {
		if strings.EqualFold(existing, name) {
			delete(header, existing)
		}
	}
}

func validHeaderValue(value string) bool {
	for _, char := range value {
		if char == '\r' || char == '\n' || char == 0 {
			return false
		}
	}
	return true
}
