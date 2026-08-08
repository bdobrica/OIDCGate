package proxy

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/bdobr/oidcgate/internal/apierror"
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

type Options struct {
	DialTimeout           time.Duration
	ResponseHeaderTimeout time.Duration
	IdleConnTimeout       time.Duration
	FlushInterval         time.Duration
}

func (h IdentityHeaders) all() []string {
	return []string{h.Subject, h.User, h.Email, h.Groups, h.AuthMethod}
}

func New(target *url.URL, preserveHost bool, identityHeaders IdentityHeaders) *httputil.ReverseProxy {
	return NewWithOptions(target, preserveHost, identityHeaders, Options{})
}

func NewWithOptions(target *url.URL, preserveHost bool, identityHeaders IdentityHeaders, options Options) *httputil.ReverseProxy {
	p := &httputil.ReverseProxy{}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if options.DialTimeout > 0 {
		transport.DialContext = (&net.Dialer{Timeout: options.DialTimeout, KeepAlive: 30 * time.Second}).DialContext
	}
	transport.ResponseHeaderTimeout = options.ResponseHeaderTimeout
	if options.IdleConnTimeout > 0 {
		transport.IdleConnTimeout = options.IdleConnTimeout
	}
	p.Transport = transport
	p.FlushInterval = options.FlushInterval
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
	p.ErrorHandler = func(w http.ResponseWriter, request *http.Request, err error) {
		var maxBytesError *http.MaxBytesError
		if errors.As(err, &maxBytesError) {
			writeError(w, http.StatusRequestEntityTooLarge, apierror.CodeRequestTooLarge, "The request body exceeds the configured limit.")
			return
		}
		if request.Context().Err() == nil && (errors.Is(err, context.DeadlineExceeded) || isTimeout(err)) {
			writeError(w, http.StatusGatewayTimeout, apierror.CodeUpstreamTimeout, "The upstream service timed out.")
			return
		}
		writeError(w, http.StatusBadGateway, apierror.CodeUpstreamUnavailable, "The upstream service is unavailable.")
	}
	return p
}

func LimitRequestBody(next http.Handler, maxBytes int64) http.Handler {
	if maxBytes <= 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > maxBytes {
			writeError(w, http.StatusRequestEntityTooLarge, apierror.CodeRequestTooLarge, "The request body exceeds the configured limit.")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
		next.ServeHTTP(w, r)
	})
}

func isTimeout(err error) bool {
	var netError net.Error
	return errors.As(err, &netError) && netError.Timeout()
}

func writeError(w http.ResponseWriter, status int, code apierror.Code, message string) {
	apierror.WriteJSON(w, status, apierror.Error{Code: code, Message: message})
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
