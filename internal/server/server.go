package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/bdobr/oidcgate/internal/apierror"
	"github.com/bdobr/oidcgate/internal/authn"
	"github.com/bdobr/oidcgate/internal/authz"
	"github.com/bdobr/oidcgate/internal/config"
	"github.com/bdobr/oidcgate/internal/discovery"
	"github.com/bdobr/oidcgate/internal/jwks"
	gateproxy "github.com/bdobr/oidcgate/internal/proxy"
	"github.com/bdobr/oidcgate/pkg/protocol"
)

func New(ctx context.Context, cfg config.Config, logger *slog.Logger, providerClient *http.Client) (http.Handler, error) {
	target, err := url.Parse(cfg.Upstream.URL)
	if err != nil {
		return nil, err
	}
	identityHeaders := gateproxy.IdentityHeaders{
		Subject: cfg.Headers.Subject, User: cfg.Headers.User, Email: cfg.Headers.Email,
		Groups: cfg.Headers.Groups, AuthMethod: cfg.Headers.AuthMethod,
	}
	upstream := gateproxy.New(target, cfg.Upstream.PreserveHost, identityHeaders)
	discoveryReady := cfg.Development.AllowUnauthenticated
	discoveryReason := ""
	var keyCache *jwks.Cache
	var validator *authn.TokenValidator
	if !cfg.Development.AllowUnauthenticated {
		timeout := cfg.OIDC.DiscoveryTimeout
		if timeout <= 0 {
			timeout = 10 * time.Second
		}
		discoveryCtx, cancel := context.WithTimeout(ctx, timeout)
		metadata, discoveryErr := discovery.Fetch(discoveryCtx, providerClient, cfg.OIDC.Issuer)
		cancel()
		if discoveryErr == nil {
			discoveryReady = true
			keyCache = jwks.New(providerClient, metadata.JWKSURI, jwks.Options{RequestTimeout: timeout})
			if refreshErr := keyCache.Refresh(ctx); refreshErr != nil {
				if ctx.Err() != nil {
					return nil, fmt.Errorf("initial JWKS refresh canceled: %w", ctx.Err())
				}
				logger.Error("initial JWKS refresh failed", "error", refreshErr)
			}
			go keyCache.Run(ctx, func(err error) {
				logger.Error("JWKS refresh failed", "error", err)
			})
			validator, err = authn.NewTokenValidator(keyCache, authn.TokenOptions{
				Issuer:                   cfg.OIDC.Issuer,
				Audience:                 cfg.OIDC.Audience,
				AllowedSigningAlgorithms: cfg.OIDC.AllowedSigningAlgorithms,
				ClockSkew:                cfg.OIDC.ClockSkew,
				RequiredClaims:           cfg.OIDC.RequiredClaims,
				AuthorizedClientIDs:      cfg.OIDC.AuthorizedClientIDs,
				GroupClaim:               cfg.Authorization.GroupClaim,
				MaxTokenSize:             cfg.OIDC.MaxTokenSize,
				MaxClaimsSize:            cfg.OIDC.MaxClaimsSize,
				MaxClaimValueSize:        cfg.OIDC.MaxClaimValueSize,
				MaxListItems:             cfg.OIDC.MaxListItems,
			})
			if err != nil {
				return nil, fmt.Errorf("initialize access-token validator: %w", err)
			}
		} else if ctx.Err() != nil {
			return nil, fmt.Errorf("OIDC discovery canceled: %w", ctx.Err())
		} else {
			discoveryReason = "oidc_discovery_unavailable"
			logger.Error("OIDC discovery failed", "error", discoveryErr)
		}
	}
	protected := http.Handler(upstream)
	if !cfg.Development.AllowUnauthenticated {
		protected = authenticateAndAuthorize(logger, validator, authz.Policy{
			RequiredScopes: cfg.Authorization.RequiredScopes,
			AllowedGroups:  cfg.Authorization.AllowedGroups,
			GroupMatch:     authz.GroupMatch(cfg.Authorization.GroupMatch),
		}, upstream)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /_oidcgate/health/live", func(w http.ResponseWriter, _ *http.Request) {
		jsonResponse(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /_oidcgate/health/ready", func(w http.ResponseWriter, _ *http.Request) {
		if !discoveryReady {
			jsonResponse(w, http.StatusServiceUnavailable, map[string]string{"status": "not_ready", "reason": discoveryReason})
			return
		}
		if keyCache != nil && !keyCache.Ready() {
			jsonResponse(w, http.StatusServiceUnavailable, map[string]string{"status": "not_ready", "reason": "jwks_unavailable"})
			return
		}
		jsonResponse(w, http.StatusOK, map[string]string{"status": "ready"})
	})
	mux.HandleFunc("GET /_oidcgate/config", func(w http.ResponseWriter, _ *http.Request) {
		jsonResponse(w, http.StatusOK, protocol.ServiceMetadata{Version: 1, Issuer: cfg.OIDC.Issuer, DeviceClientID: cfg.OIDC.DeviceClientID, Scopes: cfg.OIDC.DeviceScopes, Audience: cfg.OIDC.Audience, TokenTransport: "authorization_bearer", ServiceID: cfg.OIDC.ServiceID})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		protected.ServeHTTP(w, r)
	})
	return requestLog(logger, mux), nil
}

func authenticateAndAuthorize(logger *slog.Logger, validator *authn.TokenValidator, policy authz.Policy, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, present, publicErr := authn.ParseBearer(r.Header)
		if publicErr != nil {
			writeAuthenticationError(w, *publicErr)
			logger.Warn("authentication denied", "method", r.Method, "path", r.URL.Path, "error_code", publicErr.Code)
			return
		}
		if !present {
			publicErr = &apierror.Error{Code: apierror.CodeAuthenticationRequired, Message: "Send a valid bearer access token."}
			writeAuthenticationError(w, *publicErr)
			logger.Info("authentication required", "method", r.Method, "path", r.URL.Path, "error_code", publicErr.Code)
			return
		}
		if validator == nil {
			publicErr = &apierror.Error{Code: apierror.CodeOIDCProviderUnavailable, Message: "The identity provider is temporarily unavailable."}
			apierror.WriteJSON(w, http.StatusServiceUnavailable, *publicErr)
			logger.Warn("authentication unavailable", "method", r.Method, "path", r.URL.Path, "error_code", publicErr.Code)
			return
		}

		principal, err := validator.Validate(r.Context(), token)
		if err != nil {
			var validationErr *authn.ValidationError
			code := apierror.CodeInvalidBearerToken
			reason := "token validation failed"
			if errors.As(err, &validationErr) {
				code = validationErr.Code
				reason = validationErr.Reason
			}
			if code == apierror.CodeOIDCProviderUnavailable {
				apierror.WriteJSON(w, http.StatusServiceUnavailable, apierror.Error{Code: code, Message: "The identity provider is temporarily unavailable."})
				logger.Warn("authentication unavailable", "method", r.Method, "path", r.URL.Path, "error_code", code, "reason", reason)
				return
			}
			publicErr = &apierror.Error{Code: code, Message: authenticationMessage(code)}
			writeAuthenticationError(w, *publicErr)
			logger.Warn("authentication denied", "method", r.Method, "path", r.URL.Path, "error_code", code, "reason", reason)
			return
		}
		if denied := policy.Authorize(principal); denied != nil {
			apierror.WriteJSON(w, http.StatusForbidden, *denied)
			logger.Warn("authorization denied", "method", r.Method, "path", r.URL.Path, "error_code", denied.Code, "subject", principal.Subject)
			return
		}
		logger.Info("authorization allowed", "method", r.Method, "path", r.URL.Path, "subject", principal.Subject, "auth_method", principal.AuthMethod)
		next.ServeHTTP(w, r.WithContext(authn.WithPrincipal(r.Context(), principal)))
	})
}

func writeAuthenticationError(w http.ResponseWriter, publicErr apierror.Error) {
	challenge := `Bearer realm="oidcgate"`
	if publicErr.Code != apierror.CodeAuthenticationRequired {
		challenge += `, error="invalid_token"`
	}
	w.Header().Set("WWW-Authenticate", challenge)
	apierror.WriteJSON(w, http.StatusUnauthorized, publicErr)
}

func authenticationMessage(code apierror.Code) string {
	switch code {
	case apierror.CodeTokenExpired:
		return "The bearer access token has expired."
	case apierror.CodeInvalidIssuer:
		return "The bearer access token has an invalid issuer."
	case apierror.CodeInvalidAudience:
		return "The bearer access token has an invalid audience."
	default:
		return "The bearer access token is invalid."
	}
}

func requestLog(logger *slog.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		requestID := r.Header.Get("X-Request-ID")
		if requestID == "" {
			var b [16]byte
			_, _ = rand.Read(b[:])
			requestID = hex.EncodeToString(b[:])
		}
		w.Header().Set("X-Request-ID", requestID)
		next.ServeHTTP(w, r)
		logger.Info("request completed", "request_id", requestID, "method", r.Method, "path", r.URL.Path, "duration_ms", time.Since(start).Milliseconds())
	})
}

func jsonResponse(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
