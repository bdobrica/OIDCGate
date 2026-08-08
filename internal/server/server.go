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
	"sync/atomic"
	"time"

	"github.com/bdobr/oidcgate/internal/apierror"
	"github.com/bdobr/oidcgate/internal/authn"
	"github.com/bdobr/oidcgate/internal/authz"
	"github.com/bdobr/oidcgate/internal/browserflow"
	"github.com/bdobr/oidcgate/internal/config"
	"github.com/bdobr/oidcgate/internal/discovery"
	"github.com/bdobr/oidcgate/internal/jwks"
	gateproxy "github.com/bdobr/oidcgate/internal/proxy"
	"github.com/bdobr/oidcgate/internal/session"
	"github.com/bdobr/oidcgate/internal/telemetry"
	"github.com/bdobr/oidcgate/pkg/protocol"
	"github.com/felixge/httpsnoop"
)

func New(ctx context.Context, cfg config.Config, logger *slog.Logger, providerClient *http.Client) (http.Handler, error) {
	logger = telemetry.RedactingLogger(logger)
	metrics := telemetry.NewMetrics()
	publicMetadata := protocol.ServiceMetadata{
		Version: protocol.ServiceMetadataVersion, Issuer: cfg.OIDC.Issuer,
		DeviceClientID: cfg.OIDC.DeviceClientID, Scopes: cfg.OIDC.DeviceScopes,
		Audience: cfg.OIDC.Audience, TokenTransport: protocol.BearerTokenTransport,
		ServiceID: cfg.OIDC.ServiceID,
	}
	if err := publicMetadata.Validate(); err != nil {
		return nil, fmt.Errorf("initialize public service metadata: %w", err)
	}
	target, err := url.Parse(cfg.Upstream.URL)
	if err != nil {
		return nil, err
	}
	identityHeaders := gateproxy.IdentityHeaders{
		Subject: cfg.Headers.Subject, User: cfg.Headers.User, Email: cfg.Headers.Email,
		Groups: cfg.Headers.Groups, AuthMethod: cfg.Headers.AuthMethod,
	}
	rawUpstream := gateproxy.New(target, cfg.Upstream.PreserveHost, identityHeaders)
	upstream := observeUpstream(logger, metrics, rawUpstream)
	discoveryReady := cfg.Development.AllowUnauthenticated
	discoveryReason := ""
	var keyCache *jwks.Cache
	var validator *authn.TokenValidator
	var browserLogin *browserflow.Manager
	var browserExchange *browserflow.Exchanger
	var browserIDTokens *authn.IDTokenValidator
	var browserSessions *session.Manager
	if !cfg.Development.AllowUnauthenticated {
		timeout := cfg.OIDC.DiscoveryTimeout
		if timeout <= 0 {
			timeout = 10 * time.Second
		}
		discoveryCtx, cancel := context.WithTimeout(ctx, timeout)
		metadata, discoveryErr := discovery.Fetch(discoveryCtx, providerClient, cfg.OIDC.Issuer)
		cancel()
		if discoveryErr == nil {
			telemetry.Audit(logger, slog.LevelInfo, "discovery", "success", slog.String("issuer", cfg.OIDC.Issuer))
			discoveryReady = true
			var firstRefresh atomic.Bool
			keyCache = jwks.New(providerClient, metadata.JWKSURI, jwks.Options{
				RequestTimeout: timeout,
				OnRefresh: func(forced bool, refreshErr error) {
					trigger := "periodic"
					if forced {
						trigger = "unknown_kid"
					} else if !firstRefresh.Swap(true) {
						trigger = "startup"
					}
					result, level := "success", slog.LevelInfo
					if refreshErr != nil {
						result, level = "error", slog.LevelWarn
					}
					metrics.JWKSRefresh(result, trigger)
					telemetry.Audit(logger, level, "jwks", result, slog.String("trigger", trigger))
				},
			})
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
			if cfg.OIDC.BrowserClientID != "" {
				transactionKey := ""
				if len(cfg.Session.Keys) > 0 {
					transactionKey = cfg.Session.Keys[0]
				}
				callbackURL, callbackErr := url.JoinPath(cfg.Server.ExternalURL, "/_oidcgate/callback")
				if callbackErr != nil {
					return nil, fmt.Errorf("construct browser callback URL: %w", callbackErr)
				}
				browserLogin, err = browserflow.New(browserflow.Options{
					AuthorizationEndpoint: metadata.AuthorizationEndpoint, ClientID: cfg.OIDC.BrowserClientID,
					RedirectURI: callbackURL, Scopes: cfg.OIDC.BrowserScopes, CookieName: cfg.Session.CookieName,
					Key: transactionKey, Lifetime: cfg.Session.LoginTransactionLifetime, MaxPending: cfg.Session.MaxLoginTransactions,
				})
				if err != nil {
					return nil, fmt.Errorf("initialize browser login: %w", err)
				}
				browserExchange = &browserflow.Exchanger{Manager: browserLogin, Client: providerClient, TokenEndpoint: metadata.TokenEndpoint, ClientID: cfg.OIDC.BrowserClientID, ClientSecret: cfg.OIDC.BrowserClientSecret, RedirectURI: callbackURL, RequestedScopes: cfg.OIDC.BrowserScopes}
				browserIDTokens, err = authn.NewIDTokenValidator(keyCache, authn.IDTokenOptions{
					Issuer: cfg.OIDC.Issuer, ClientID: cfg.OIDC.BrowserClientID,
					AllowedSigningAlgorithms: cfg.OIDC.AllowedSigningAlgorithms, ClockSkew: cfg.OIDC.ClockSkew,
					GroupClaim: cfg.Authorization.GroupClaim, MaxTokenSize: cfg.OIDC.MaxTokenSize,
					MaxClaimsSize: cfg.OIDC.MaxClaimsSize, MaxClaimValueSize: cfg.OIDC.MaxClaimValueSize, MaxListItems: cfg.OIDC.MaxListItems,
				})
				if err != nil {
					return nil, fmt.Errorf("initialize browser ID-token validator: %w", err)
				}
				browserSessions, err = session.New(session.Options{Keys: cfg.Session.Keys, CookieName: cfg.Session.CookieName, Lifetime: cfg.Session.Lifetime, MaxListItems: cfg.OIDC.MaxListItems, MaxValueSize: cfg.OIDC.MaxClaimValueSize})
				if err != nil {
					return nil, fmt.Errorf("initialize browser sessions: %w", err)
				}
			}
		} else if ctx.Err() != nil {
			return nil, fmt.Errorf("OIDC discovery canceled: %w", ctx.Err())
		} else {
			discoveryReason = "oidc_discovery_unavailable"
			telemetry.Audit(logger, slog.LevelWarn, "discovery", "error", slog.String("issuer", cfg.OIDC.Issuer), slog.String("error_code", discoveryReason))
			logger.Error("OIDC discovery failed", "error", discoveryErr)
		}
	}
	protected := http.Handler(upstream)
	if !cfg.Development.AllowUnauthenticated {
		protected = authenticateAndAuthorize(logger, metrics, validator, authz.Policy{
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
		jsonResponse(w, http.StatusOK, publicMetadata)
	})
	mux.Handle("GET /_oidcgate/metrics", metrics.Handler())
	mux.HandleFunc("GET /_oidcgate/login", func(w http.ResponseWriter, r *http.Request) {
		if browserLogin == nil {
			apierror.WriteJSON(w, http.StatusServiceUnavailable, apierror.Error{Code: apierror.CodeOIDCProviderUnavailable, Message: "Browser login is unavailable."})
			return
		}
		_, cookie, location, beginErr := browserLogin.Begin(r.URL.Query().Get("return_to"), http.MethodGet)
		if beginErr != nil {
			apierror.WriteJSON(w, http.StatusBadRequest, apierror.Error{Code: apierror.CodeLoginTransactionInvalid, Message: "The post-login return path is invalid."})
			return
		}
		http.SetCookie(w, cookie)
		telemetry.Audit(logger, slog.LevelInfo, "browser_login", "initiated")
		http.Redirect(w, r, location, http.StatusFound)
	})
	mux.HandleFunc("GET /_oidcgate/callback", func(w http.ResponseWriter, r *http.Request) {
		if browserExchange == nil || browserIDTokens == nil || browserSessions == nil {
			apierror.WriteJSON(w, http.StatusServiceUnavailable, apierror.Error{Code: apierror.CodeOIDCProviderUnavailable, Message: "Browser login is unavailable."})
			return
		}
		http.SetCookie(w, browserflow.ClearLoginCookie(cfg.Session.CookieName))
		cookie, cookieErr := r.Cookie(cfg.Session.CookieName + "-login")
		if cookieErr != nil {
			writeCallbackError(w, browserflow.ErrInvalidTransaction)
			return
		}
		exchangeCtx, cancel := context.WithTimeout(r.Context(), cfg.OIDC.DiscoveryTimeout)
		tx, tokens, exchangeErr := browserExchange.Complete(exchangeCtx, cookie.Value, r.URL.Query().Get("state"), r.URL.Query().Get("code"), r.URL.Query().Get("error"))
		cancel()
		if exchangeErr != nil {
			writeCallbackError(w, exchangeErr)
			telemetry.Audit(logger, slog.LevelWarn, "browser_login", "denied", slog.String("error_code", callbackErrorCode(exchangeErr)))
			return
		}
		principal, validationErr := browserIDTokens.Validate(r.Context(), tokens.IDToken, tx.Nonce, tokens.Scopes)
		if validationErr != nil {
			writeCallbackError(w, validationErr)
			telemetry.Audit(logger, slog.LevelWarn, "browser_login", "denied", slog.String("error_code", "invalid_id_token"))
			return
		}
		policy := authz.Policy{RequiredScopes: cfg.Authorization.RequiredScopes, AllowedGroups: cfg.Authorization.AllowedGroups, GroupMatch: authz.GroupMatch(cfg.Authorization.GroupMatch)}
		if denied := policy.Authorize(principal); denied != nil {
			apierror.WriteJSON(w, http.StatusForbidden, *denied)
			telemetry.Audit(logger, slog.LevelWarn, "browser_login", "denied", slog.String("error_code", string(denied.Code)), slog.String("principal_subject_hash", telemetry.SubjectHash(principal.Subject)))
			return
		}
		sessionCookie, sessionErr := browserSessions.NewCookie(principal)
		if sessionErr != nil {
			apierror.WriteJSON(w, http.StatusBadRequest, apierror.Error{Code: apierror.CodeLoginTransactionInvalid, Message: "The authenticated identity is too large for a browser session."})
			telemetry.Audit(logger, slog.LevelWarn, "browser_login", "denied", slog.String("error_code", "session_creation_failed"), slog.String("principal_subject_hash", telemetry.SubjectHash(principal.Subject)))
			return
		}
		http.SetCookie(w, sessionCookie)
		telemetry.Audit(logger, slog.LevelInfo, "browser_login", "validated", slog.String("principal_subject_hash", telemetry.SubjectHash(principal.Subject)))
		http.Redirect(w, r, tx.ReturnPath, http.StatusSeeOther)
	})
	mux.HandleFunc("GET /_oidcgate/user", func(w http.ResponseWriter, r *http.Request) {
		principal, ok := restoreBrowserSession(w, r, browserSessions, cfg.Session.CookieName)
		if !ok {
			apierror.WriteJSON(w, http.StatusUnauthorized, apierror.Error{Code: apierror.CodeAuthenticationRequired, Message: "A valid browser session is required."})
			return
		}
		policy := authz.Policy{RequiredScopes: cfg.Authorization.RequiredScopes, AllowedGroups: cfg.Authorization.AllowedGroups, GroupMatch: authz.GroupMatch(cfg.Authorization.GroupMatch)}
		if denied := policy.Authorize(principal); denied != nil {
			apierror.WriteJSON(w, http.StatusForbidden, *denied)
			telemetry.Audit(logger, slog.LevelWarn, "authorization", "denied", slog.String("auth_method", "browser"), slog.String("error_code", string(denied.Code)), slog.String("principal_subject_hash", telemetry.SubjectHash(principal.Subject)))
			return
		}
		telemetry.Audit(logger, slog.LevelInfo, "authentication", "allowed", slog.String("auth_method", "browser"), slog.String("principal_subject_hash", telemetry.SubjectHash(principal.Subject)))
		jsonResponse(w, http.StatusOK, map[string]any{"subject": principal.Subject, "issuer": principal.Issuer, "username": principal.Username, "email": principal.Email, "display_name": principal.DisplayName, "groups": principal.Groups, "scopes": principal.Scopes, "auth_time": principal.AuthTime, "expires_at": principal.ExpiresAt, "auth_method": principal.AuthMethod})
	})
	mux.HandleFunc("GET /_oidcgate/logout", func(w http.ResponseWriter, r *http.Request) {
		if browserSessions != nil {
			http.SetCookie(w, browserSessions.ClearCookie())
		} else {
			http.SetCookie(w, clearSessionCookie(cfg.Session.CookieName))
		}
		telemetry.Audit(logger, slog.LevelInfo, "browser_logout", "success")
		http.Redirect(w, r, "/", http.StatusSeeOther)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		protected.ServeHTTP(w, r)
	})
	return requestLog(logger, metrics, mux), nil
}

func restoreBrowserSession(w http.ResponseWriter, r *http.Request, manager *session.Manager, cookieName string) (authn.Principal, bool) {
	if manager == nil {
		return authn.Principal{}, false
	}
	cookie, err := r.Cookie(cookieName)
	if err != nil {
		return authn.Principal{}, false
	}
	principal, err := manager.Load(cookie.Value)
	if err != nil {
		http.SetCookie(w, manager.ClearCookie())
		return authn.Principal{}, false
	}
	return principal, true
}

func clearSessionCookie(name string) *http.Cookie {
	return &http.Cookie{Name: name, Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: -1, Expires: time.Unix(1, 0).UTC()}
}

func authenticateAndAuthorize(logger *slog.Logger, metrics *telemetry.Metrics, validator *authn.TokenValidator, policy authz.Policy, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, present, publicErr := authn.ParseBearer(r.Header)
		if publicErr != nil {
			metrics.Authentication("bearer", "denied")
			metrics.TokenValidation("invalid", string(publicErr.Code))
			writeAuthenticationError(w, *publicErr)
			telemetry.Audit(logger, slog.LevelWarn, "authentication", "denied", slog.String("auth_method", "bearer"), slog.String("error_code", string(publicErr.Code)))
			return
		}
		if !present {
			publicErr = &apierror.Error{Code: apierror.CodeAuthenticationRequired, Message: "Send a valid bearer access token."}
			metrics.Authentication("none", "required")
			writeAuthenticationError(w, *publicErr)
			telemetry.Audit(logger, slog.LevelInfo, "authentication", "required", slog.String("auth_method", "none"), slog.String("error_code", string(publicErr.Code)))
			return
		}
		if validator == nil {
			publicErr = &apierror.Error{Code: apierror.CodeOIDCProviderUnavailable, Message: "The identity provider is temporarily unavailable."}
			metrics.Authentication("bearer", "unavailable")
			metrics.TokenValidation("unavailable", string(publicErr.Code))
			apierror.WriteJSON(w, http.StatusServiceUnavailable, *publicErr)
			telemetry.Audit(logger, slog.LevelWarn, "authentication", "unavailable", slog.String("auth_method", "bearer"), slog.String("error_code", string(publicErr.Code)))
			return
		}

		principal, err := validator.Validate(r.Context(), token)
		if err != nil {
			var validationErr *authn.ValidationError
			code := apierror.CodeInvalidBearerToken
			if errors.As(err, &validationErr) {
				code = validationErr.Code
			}
			if code == apierror.CodeOIDCProviderUnavailable {
				metrics.Authentication("bearer", "unavailable")
				metrics.TokenValidation("unavailable", string(code))
				apierror.WriteJSON(w, http.StatusServiceUnavailable, apierror.Error{Code: code, Message: "The identity provider is temporarily unavailable."})
				telemetry.Audit(logger, slog.LevelWarn, "authentication", "unavailable", slog.String("auth_method", "bearer"), slog.String("error_code", string(code)))
				return
			}
			metrics.Authentication("bearer", "denied")
			metrics.TokenValidation("invalid", string(code))
			publicErr = &apierror.Error{Code: code, Message: authenticationMessage(code)}
			writeAuthenticationError(w, *publicErr)
			telemetry.Audit(logger, slog.LevelWarn, "authentication", "denied", slog.String("auth_method", "bearer"), slog.String("error_code", string(code)))
			return
		}
		metrics.Authentication("bearer", "allowed")
		metrics.TokenValidation("valid", "none")
		subjectHash := telemetry.SubjectHash(principal.Subject)
		telemetry.Audit(logger, slog.LevelInfo, "authentication", "allowed", slog.String("auth_method", principal.AuthMethod), slog.String("principal_subject_hash", subjectHash), slog.String("issuer", principal.Issuer))
		if denied := policy.Authorize(principal); denied != nil {
			metrics.Authorization("denied", string(denied.Code))
			apierror.WriteJSON(w, http.StatusForbidden, *denied)
			telemetry.Audit(logger, slog.LevelWarn, "authorization", "denied", slog.String("error_code", string(denied.Code)), slog.String("principal_subject_hash", subjectHash), slog.String("policy_name", "global"))
			return
		}
		metrics.Authorization("allowed", "none")
		telemetry.Audit(logger, slog.LevelInfo, "authorization", "allowed", slog.String("principal_subject_hash", subjectHash), slog.String("policy_name", "global"))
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

func writeCallbackError(w http.ResponseWriter, err error) {
	public := apierror.Error{Code: apierror.CodeLoginTransactionInvalid, Message: "The browser login callback is invalid or has already been used."}
	status := http.StatusBadRequest
	var validationErr *authn.ValidationError
	if errors.Is(err, browserflow.ErrExpiredTransaction) {
		public = apierror.Error{Code: apierror.CodeLoginTransactionExpired, Message: "The browser login transaction has expired."}
	}
	if errors.Is(err, browserflow.ErrProviderResponse) {
		status = http.StatusBadGateway
		public = apierror.Error{Code: apierror.CodeOIDCProviderUnavailable, Message: "The identity provider did not complete browser login."}
	}
	if errors.As(err, &validationErr) && validationErr.Code == apierror.CodeOIDCProviderUnavailable {
		status = http.StatusServiceUnavailable
		public = apierror.Error{Code: apierror.CodeOIDCProviderUnavailable, Message: "The identity provider is temporarily unavailable."}
	}
	apierror.WriteJSON(w, status, public)
}

func callbackErrorCode(err error) string {
	switch {
	case errors.Is(err, browserflow.ErrExpiredTransaction):
		return string(apierror.CodeLoginTransactionExpired)
	case errors.Is(err, browserflow.ErrProviderResponse):
		return string(apierror.CodeOIDCProviderUnavailable)
	default:
		return string(apierror.CodeLoginTransactionInvalid)
	}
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

func requestLog(logger *slog.Logger, metrics *telemetry.Metrics, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		requestID := r.Header.Get("X-Request-ID")
		if requestID == "" {
			var b [16]byte
			_, _ = rand.Read(b[:])
			requestID = hex.EncodeToString(b[:])
		}
		w.Header().Set("X-Request-ID", requestID)
		captured := httpsnoop.CaptureMetrics(next, w, r)
		duration := time.Since(start)
		route := telemetry.Route(r.URL.Path)
		metrics.ObserveHTTP(r.Method, route, captured.Code, duration)
		logger.Info("request completed", "request_id", requestID, "method", r.Method, "route", route, "status", captured.Code, "duration_ms", duration.Milliseconds())
	})
}

func observeUpstream(logger *slog.Logger, metrics *telemetry.Metrics, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		captured := httpsnoop.CaptureMetrics(next, w, r)
		duration := time.Since(start)
		metrics.ObserveUpstream(captured.Code, duration)
		attrs := []slog.Attr{slog.Int("upstream_status", captured.Code), slog.Int64("duration_ms", duration.Milliseconds())}
		if principal, ok := authn.PrincipalFromContext(r.Context()); ok {
			attrs = append(attrs, slog.String("principal_subject_hash", telemetry.SubjectHash(principal.Subject)))
		}
		level, result := slog.LevelInfo, "success"
		if captured.Code >= http.StatusBadGateway {
			level, result = slog.LevelWarn, "error"
		}
		telemetry.Audit(logger, level, "proxy", result, attrs...)
	})
}

func jsonResponse(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
