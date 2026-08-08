# OIDCGate Project Plan

> A Kubernetes-friendly authentication sidecar and reverse proxy for protecting HTTP services that do not implement authentication themselves.

## 1. Project Summary

OIDCGate is a lightweight reverse proxy written in Go. It sits in front of an otherwise unauthenticated HTTP service and requires users to authenticate through an OpenID Connect (OIDC) provider before requests are forwarded upstream.

The initial identity provider target is Okta, but the core server should use standards-based OIDC and OAuth 2.0 behavior wherever practical so that support for other compliant providers remains possible.

OIDCGate supports two first-class access patterns:

1. **Browser access**
   - Uses the OIDC Authorization Code flow with PKCE.
   - Establishes an encrypted, HTTP-only browser session.
   - Redirects unauthenticated users to the identity provider and then back to their original URL.

2. **CLI and API access**
   - Uses the OAuth 2.0 Device Authorization Grant through an OIDCGate CLI.
   - Obtains an access token from Okta.
   - Sends the Okta access token directly to OIDCGate as a bearer token.
   - Does not require conversion into an OIDCGate-specific JWT.

The device-flow-based CLI experience is the project's primary differentiator from browser-oriented authentication proxies such as Vouch Proxy.

---

## 2. Goals

### 2.1 Primary goals

- Protect an unauthenticated HTTP service without modifying that service.
- Operate naturally as a Kubernetes sidecar.
- Support both browser users and command-line users.
- Validate Okta access tokens locally using the authorization server's JWKS.
- Support authorization based on token claims, scopes, and groups.
- Forward authenticated identity to the upstream through trusted headers.
- Be straightforward to configure, deploy, observe, and troubleshoot.
- Follow secure defaults and deny access when configuration or validation is ambiguous.
- Keep the core architecture provider-neutral where doing so does not undermine the Okta experience.

### 2.2 Secondary goals

- Run as a standalone reverse proxy outside Kubernetes.
- Support WebSocket upgrades, streaming responses, and large request bodies.
- Provide a Helm chart and reusable Kubernetes manifests.
- Offer machine-readable diagnostics for CLI users.
- Provide an optional authenticated `curl`-like execution mode.
- Make local development possible with a generic OIDC provider or a test identity server.

### 2.3 Non-goals for the first release

- Replacing a full API gateway.
- Acting as an identity provider or authorization server.
- Implementing username/password authentication.
- Storing or managing Okta user passwords.
- Supporting SAML directly.
- Minting a second OIDCGate JWT for ordinary requests.
- Providing a general-purpose policy language in the MVP.
- Supporting multiple unrelated upstream services in one process.
- Providing end-user account management.
- Performing TLS termination inside the sidecar by default.
- Guaranteeing immediate access-token revocation when using local JWT validation.

---

## 3. Working Product Principles

1. **Standards first**  
   Use OIDC Discovery, OAuth 2.0 Authorization Code with PKCE, the Device Authorization Grant, JWT validation, and JWKS rather than Okta-specific APIs when standards are sufficient.

2. **Okta-ready, not Okta-locked**  
   The first tested provider is Okta. Provider-specific workarounds should be isolated behind clear interfaces.

3. **One proxy, two client experiences**  
   Browser and CLI authentication are separate entry flows that converge on the same authorization and proxy pipeline.

4. **No unnecessary token exchange**  
   A valid Okta access token should be accepted directly. OIDCGate should not mint another token unless a future requirement clearly justifies it.

5. **Deny by default**  
   Unknown issuers, audiences, algorithms, keys, claims, routes, and redirect destinations fail closed.

6. **The upstream is not a security boundary**  
   OIDCGate must ensure that incoming identity headers are removed and regenerated. Deployment documentation must ensure that clients cannot bypass the sidecar.

7. **CLI behavior is a product, not an afterthought**  
   Error messages, login state, token storage, automation compatibility, and exit codes are part of the public interface.

---

## 4. High-Level Architecture

```text
                             ┌───────────────────────┐
                             │ Okta Authorization    │
                             │ Server                │
                             └───────────┬───────────┘
                                         │
                    Authorization Code    │    Device Authorization
                    with PKCE             │    Grant
                                         │
              ┌──────────────────────────┴─────────────────────────┐
              │                                                    │
       Browser client                                       OIDCGate CLI
              │                                                    │
              │ session cookie                     Authorization: Bearer <token>
              │                                                    │
              └──────────────────────────┬─────────────────────────┘
                                         │
                                         ▼
                              ┌───────────────────────┐
                              │ OIDCGate server       │
                              │                       │
                              │ Authentication        │
                              │ Authorization         │
                              │ Session management    │
                              │ Header sanitation     │
                              │ Reverse proxy         │
                              │ Audit/metrics         │
                              └───────────┬───────────┘
                                          │ HTTP
                                          ▼
                              ┌───────────────────────┐
                              │ Unauthenticated       │
                              │ upstream service      │
                              │ localhost:<port>      │
                              └───────────────────────┘
```

### 4.1 Kubernetes deployment model

A typical pod contains:

- The existing application container, listening on a localhost or pod-only port.
- The OIDCGate sidecar, listening on the port exposed by the Kubernetes Service.
- An Ingress or external load balancer that terminates TLS.
- Network and Service configuration that prevents direct access to the application port.

```text
Internet or corporate network
          │
          ▼
Ingress: TLS termination
          │ HTTP inside cluster
          ▼
Kubernetes Service: OIDCGate port only
          │
          ▼
Pod
 ├─ OIDCGate :4180
 └─ App      :8080
```

OIDCGate must still understand the external request scheme and host through trusted forwarded headers so that it can construct correct callback and redirect URLs.

---

## 5. Authentication Flows

## 5.1 Browser flow

### 5.1.1 Intended behavior

1. A user requests a protected URL.
2. OIDCGate checks for a valid browser session.
3. When no valid session exists, OIDCGate creates a short-lived login transaction.
4. OIDCGate redirects the browser to Okta's authorization endpoint.
5. The request uses:
   - Authorization Code flow
   - PKCE with `S256`
   - `state`
   - `nonce`
   - A registered callback URI
6. Okta authenticates the user.
7. Okta redirects the browser to OIDCGate's callback endpoint.
8. OIDCGate verifies the login transaction and exchanges the authorization code for tokens.
9. OIDCGate validates the returned tokens and extracts the authenticated identity.
10. OIDCGate creates an encrypted browser session.
11. The browser is redirected to the original protected URL.
12. OIDCGate applies authorization policy and proxies the request upstream.

### 5.1.2 Browser endpoints

Reserve an internal URL prefix that cannot be proxied upstream:

```text
/_oidcgate/login
/_oidcgate/callback
/_oidcgate/logout
/_oidcgate/user
/_oidcgate/health/live
/_oidcgate/health/ready
/_oidcgate/metrics
```

The prefix should be configurable only if necessary. A fixed default reduces routing ambiguity.

### 5.1.3 Login transaction

A login transaction contains:

- Random transaction identifier.
- OAuth `state`.
- OIDC `nonce`.
- PKCE verifier.
- Creation and expiration timestamps.
- Sanitized post-login redirect path.
- Optional original HTTP method metadata for diagnostics.

Initial implementation options:

- Encrypted and authenticated temporary cookie.
- Short-lived in-memory store keyed by an opaque cookie.

Recommended MVP: encrypted/authenticated temporary cookie, avoiding a required external datastore. The callback must reject expired, missing, malformed, or replayed transactions.

### 5.1.4 Browser session

The browser session should contain only the data needed to authorize requests:

- Subject identifier.
- Issuer.
- Email or preferred username, when present.
- Display name, when present.
- Groups, when configured.
- Scopes.
- Token/session expiration.
- Authentication time, when present.
- A session version.

Avoid placing raw refresh tokens in a client-readable cookie. Two implementation models should be evaluated:

**Stateless encrypted session**
- Easy sidecar deployment.
- No shared session database.
- Cookie size can become a problem when group claims are large.
- Revocation is limited until expiration.

**Server-side session**
- Browser receives only an opaque session ID.
- Tokens remain server-side.
- Requires memory affinity or an external store when replicas share a hostname.
- Easier logout and forced invalidation.

MVP recommendation: stateless encrypted session with a strict cookie-size check and no refresh token. Use short session lifetimes and require reauthentication at expiration.

### 5.1.5 Browser handling for API-like requests

OIDCGate must not blindly return an HTML redirect for every unauthenticated request.

Suggested behavior:

- Requests that accept HTML and resemble browser navigation receive a `302` or `303` redirect.
- Requests with `Authorization` headers never receive browser redirects.
- Requests that prefer JSON receive `401 Unauthorized` with a machine-readable response.
- Configuration may force either redirect or `401` behavior for selected routes.

Example error body:

```json
{
  "error": "authentication_required",
  "message": "Authenticate with oidcgate login and send a bearer token."
}
```

---

## 5.2 CLI device flow

### 5.2.1 Intended user experience

```console
$ oidcgate login https://tool.example.internal

Open https://company.okta.com/activate
and enter code: ABCD-EFGH

Waiting for authentication...
Authenticated as alice@example.com
Token expires at 2026-07-21T18:42:00+03:00
```

Subsequent options:

```console
$ oidcgate request https://tool.example.internal/api/status
```

```console
$ oidcgate token https://tool.example.internal
eyJ...
```

```console
$ curl -H "Authorization: Bearer $(oidcgate token https://tool.example.internal)" \
    https://tool.example.internal/api/status
```

Potential convenience mode:

```console
$ oidcgate exec https://tool.example.internal -- \
    curl -H "Authorization: Bearer $OIDCGATE_TOKEN" \
    https://tool.example.internal/api/status
```

The exact command surface should be validated through an early CLI prototype.

### 5.2.2 Device authorization sequence

1. The CLI resolves the OIDCGate server profile.
2. The CLI obtains non-secret public authentication metadata.
3. [x] The CLI sends a device authorization request to Okta using the configured native-app client ID and scopes.
4. [x] Okta returns:
   - Device code.
   - User code.
   - Verification URI.
   - Optional complete verification URI.
   - Expiration.
   - Polling interval.
5. [x] The CLI displays instructions and optionally opens the system browser.
6. [x] The CLI polls the token endpoint at the required interval.
7. [x] It handles the standard pending and slow-down responses without aggressive polling.
8. [x] After authentication, the CLI validates basic token metadata.
9. [x] It stores the access token and optional refresh token in an operating-system credential store.
10. [x] Requests send the access token directly to OIDCGate in the `Authorization` header.

### 5.2.3 How the CLI discovers configuration

The CLI should not require users to manually copy Okta issuer and client IDs for every service.

Expose a public metadata endpoint:

```text
GET /_oidcgate/config
```

Example response:

```json
{
  "version": 1,
  "issuer": "https://company.okta.com/oauth2/default",
  "device_client_id": "0oa...",
  "scopes": ["openid", "profile", "email", "offline_access"],
  "audience": "api://oidcgate",
  "token_transport": "authorization_bearer",
  "service_id": "grafana-internal"
}
```

Security properties:

- The endpoint exposes no client secret.
- Device clients are public clients.
- The response must not contain session encryption keys or other secrets.
- The CLI keys cached credentials by issuer, client ID, audience, scopes, and service ID—not hostname alone.
- Redirects while fetching configuration must be constrained to avoid credential confusion.

### 5.2.4 Token storage

Preferred storage order:

1. Native OS credential store:
   - macOS Keychain.
   - Windows Credential Manager.
   - Linux Secret Service.
2. Explicitly configured encrypted credential helper.
3. Restricted local file only as a documented fallback.

Requirements:

- Never print a token unless the user explicitly requests it.
- Never log tokens.
- Restrict fallback file permissions.
- Clearly identify token expiration.
- Keep access and refresh tokens separate from non-secret profiles.
- Support `oidcgate logout` to remove credentials and optionally revoke tokens.
- Provide `--no-store` for ephemeral environments.
- Provide stable behavior in headless CI environments.

### 5.2.5 Refresh behavior

When `offline_access` and refresh tokens are enabled:

- Refresh shortly before access-token expiration.
- Use refresh-token rotation when configured by the provider.
- Serialize concurrent refreshes for the same credential.
- Replace stored refresh tokens atomically.
- Delete credentials after terminal refresh failures such as invalid grant.
- Never send refresh tokens to the protected OIDCGate server.
- Treat refresh-token support as optional and provider-policy-dependent.

When no refresh token is available, the CLI starts a new device flow after expiry.

### 5.2.6 CLI exit codes

Define stable exit codes early:

| Code | Meaning |
|---:|---|
| 0 | Success |
| 1 | General failure |
| 2 | Invalid CLI usage |
| 3 | Authentication required |
| 4 | Authentication denied or expired |
| 5 | Token storage failure |
| 6 | Network or provider unavailable |
| 7 | Authorization denied by OIDCGate |
| 8 | Upstream request failed |

Machine-readable JSON output should be available with `--output json`.

---

## 6. Request Authentication Pipeline

For every protected request:

1. Assign or accept a trusted request ID.
2. Sanitize inbound forwarded and identity headers.
3. Determine authentication mode:
   - Bearer token present: use bearer authentication.
   - Valid session cookie present: use browser session.
   - Neither: choose browser redirect or `401`.
4. Validate authentication.
5. Normalize identity into an internal principal.
6. Evaluate authorization policy.
7. Add trusted upstream identity headers.
8. Proxy the request.
9. Emit metrics and an audit event without credentials or sensitive token data.

### 6.1 Authentication precedence

Recommended precedence:

1. `Authorization: Bearer`
2. Browser session cookie
3. Unauthenticated behavior

A malformed bearer token must fail with `401`; it must not fall back to a browser cookie. This avoids surprising credential substitution.

### 6.2 Internal principal model

```go
type Principal struct {
    Subject       string
    Issuer        string
    Username      string
    Email         string
    DisplayName   string
    Groups        []string
    Scopes        []string
    Audience      []string
    ClientID      string
    AuthTime      time.Time
    ExpiresAt     time.Time
    TokenID       string
    AuthMethod    string // "bearer" or "session"
}
```

Do not expose the raw token through this abstraction.

---

## 7. Access-Token Validation

OIDCGate is a resource server. It should authorize requests using access tokens, not ID tokens.

### 7.1 Required validation

- Token parses as a JWT when local validation is configured.
- Signing algorithm is explicitly allowed.
- Signature is valid.
- Issuer exactly matches configured issuer.
- Audience includes the configured audience.
- Expiration is in the future, allowing only small configured clock skew.
- Not-before is satisfied.
- Issued-at is plausible when present.
- Required scopes are present.
- Required claims are present.
- Authorized client/client ID is accepted when configured.
- Token type is acceptable when available.
- Subject is non-empty.
- Token is not unreasonably large.

### 7.2 Discovery and JWKS

On startup:

1. [x] Fetch the issuer's OIDC discovery document with a bounded, cancellable startup request.
2. [x] Verify that the discovered issuer exactly matches configuration.
3. [x] Resolve and validate HTTPS authorization, token, device authorization, revocation, and JWKS endpoints.
4. [x] Cache a bounded JWKS obtained only from the discovered URI.
5. [x] Fail readiness when mandatory metadata cannot be obtained and no valid cache exists.

At runtime:

- [x] Cache keys according to HTTP cache headers with a safe upper bound.
- [x] Refresh periodically with conditional requests when validators are available.
- [x] Refresh once immediately when an unknown `kid` is encountered.
- [x] Deduplicate and rate-limit forced refreshes to prevent excessive provider traffic.
- [x] Continue using unexpired cached keys during transient provider failures.
- Reject the token if the key remains unknown.

### 7.3 Custom versus org authorization server

Document and test the use of an Okta custom authorization server for tokens intended for OIDCGate-protected resources.

Do not assume that tokens from the Okta org authorization server have stable locally validated claims for this resource server. The deployment guide must make the issuer and audience choice explicit.

### 7.4 Introspection mode

Optional future mode:

```yaml
token_validation:
  mode: introspection
```

Use cases:

- Immediate revocation awareness.
- Opaque access tokens.
- Provider requirements that prohibit local token validation.

Tradeoffs:

- Adds network latency.
- Makes Okta availability part of every request path unless aggressively cached.
- Requires secure client authentication.
- Needs careful caching bounded by token expiration.

MVP: local JWT validation only, with a documented limitation around revocation latency.

---

## 8. Authorization

Authentication answers who the caller is. Authorization decides whether the caller may access a resource.

### 8.1 MVP policy model

Global requirements:

```yaml
authorization:
  required_scopes:
    - oidcgate.access
  allowed_groups:
    - engineering
    - platform
  group_claim: groups
  group_match: any
```

Semantics:

- All required scopes must be present.
- At least one allowed group must match when `allowed_groups` is non-empty.
- When both `required_scopes` and `allowed_groups` are empty, authorization denies by default. An empty `allowed_groups` list otherwise means no group restriction.
- Missing configured claims deny access.
- Matching is case-sensitive by default.

### 8.2 Route-specific policy

Implemented after the MVP baseline:

```yaml
authorization:
  default:
    required_scopes: [oidcgate.access]
    allowed_groups: [engineering]
  routes:
    - path_prefix: /admin/
      methods: [GET, POST, PUT, PATCH, DELETE]
      required_scopes: [oidcgate.admin]
      allowed_groups: [platform-admins]
    - path_prefix: /api/read/
      methods: [GET]
      required_scopes: [oidcgate.read]
```

Policy ordering must be deterministic. Prefer longest matching path prefix, followed by declaration order only as a documented tie-breaker.

### 8.3 Future policy extensions

- Exact path and regular-expression matching.
- Claim-value matching.
- Deny rules.
- CEL or Rego integration.
- Per-route unauthenticated health checks.
- Service-to-service client credentials.
- Multiple issuers.
- External authorization service.

Do not implement these before the core flows are stable.

---

## 9. Reverse Proxy Behavior

Use Go's `net/http` and `httputil.ReverseProxy` as the base unless testing reveals a concrete limitation.

### 9.1 Required capabilities

- HTTP/1.1 upstream support.
- WebSocket upgrade forwarding.
- Streaming request and response bodies.
- Server-sent events.
- Configurable upstream timeout behavior.
- Request cancellation propagation.
- Graceful shutdown.
- Preservation of query strings.
- Correct handling of escaped paths.
- Configurable maximum header size.
- Configurable request-body limit, disabled by default.
- Clear `502` and `504` responses.

### 9.2 Header sanitation

Always remove client-supplied versions of:

```text
X-OIDCGate-User
X-OIDCGate-Email
X-OIDCGate-Groups
X-OIDCGate-Subject
X-OIDCGate-Issuer
X-OIDCGate-Auth-Method
X-Authenticated-User
X-Authenticated-Email
X-Authenticated-Groups
X-Authenticated-Subject
```

Then add only configured trusted headers.

Suggested defaults:

```text
X-OIDCGate-Subject
X-OIDCGate-User
X-OIDCGate-Email
X-OIDCGate-Groups
X-OIDCGate-Auth-Method
```

Avoid forwarding:

- Raw access tokens.
- ID tokens.
- Refresh tokens.
- Entire claim sets.
- Sensitive claims not explicitly selected.

### 9.3 Forwarded headers

Support trusted ingress configuration:

```yaml
proxy:
  trusted_proxies:
    - 10.0.0.0/8
  external_url: https://tool.example.internal
```

Preferred approach: configure an explicit external URL. When inferring from `Forwarded` or `X-Forwarded-*`, trust those headers only from configured proxy networks.

---

## 10. Session and Cookie Security

Default browser cookie properties:

- `Secure=true`
- `HttpOnly=true`
- `SameSite=Lax`
- `Path=/`
- Host-only cookie when possible
- Short expiration
- Cryptographically authenticated encryption
- Key rotation support

Suggested cookie name:

```text
__Host-oidcgate
```

This requires:

- Secure transport from the browser.
- Path `/`.
- No `Domain` attribute.

Because TLS may terminate at ingress, OIDCGate must use its configured external URL when deciding whether secure cookies are valid.

### 10.1 Session key configuration

Support multiple keys:

```yaml
session:
  keys:
    - id: "2026-07"
      value_from_env: OIDCGATE_SESSION_KEY_CURRENT
    - id: "2026-06"
      value_from_env: OIDCGATE_SESSION_KEY_PREVIOUS
```

The first key encrypts new sessions. All configured keys may decrypt existing sessions. Never accept short or weak keys.

---

## 11. Redirect Safety

The post-login destination must be a relative path on the protected origin.

Reject:

- Absolute external URLs.
- Scheme-relative URLs such as `//evil.example`.
- Control characters.
- Invalid encodings.
- Paths targeting reserved OIDCGate endpoints when inappropriate.
- Oversized redirect values.

When validation fails, redirect to `/`.

OIDCGate must never use an untrusted `Host` or forwarded host to construct callback URLs.

---

## 12. Configuration

### 12.1 Configuration sources

Precedence:

1. Command-line flags.
2. Environment variables.
3. YAML configuration file.
4. Secure defaults.

Avoid exposing every field through all three sources in the first iteration. Provide flags for operational essentials and environment-variable expansion for secrets.

### 12.2 Example configuration

```yaml
server:
  listen_address: 0.0.0.0:4180
  external_url: https://tool.example.internal
  shutdown_timeout: 15s
  read_header_timeout: 10s
  idle_timeout: 2m
  max_header_bytes: 1048576

upstream:
  url: http://127.0.0.1:8080
  preserve_host: true
  dial_timeout: 10s
  response_header_timeout: 30s
  idle_connection_timeout: 90s
  flush_interval: 100ms
  max_request_body_bytes: 0

oidc:
  issuer: https://company.okta.com/oauth2/default
  audience: api://oidcgate
  browser_client_id: ${OIDCGATE_BROWSER_CLIENT_ID}
  browser_client_secret: ${OIDCGATE_BROWSER_CLIENT_SECRET}
  device_client_id: ${OIDCGATE_DEVICE_CLIENT_ID}
  scopes:
    - openid
    - profile
    - email
    - groups
  device_scopes:
    - openid
    - profile
    - email
    - offline_access
    - oidcgate.access
  allowed_signing_algorithms:
    - RS256
  clock_skew: 30s

session:
  lifetime: 8h
  cookie_name: __Host-oidcgate
  keys:
    - ${OIDCGATE_SESSION_KEY_CURRENT}
    - ${OIDCGATE_SESSION_KEY_PREVIOUS}

authorization:
  required_scopes:
    - oidcgate.access
  group_claim: groups
  allowed_groups:
    - engineering
    - platform
  group_match: any

headers:
  user: X-OIDCGate-User
  email: X-OIDCGate-Email
  subject: X-OIDCGate-Subject
  groups: X-OIDCGate-Groups
  auth_method: X-OIDCGate-Auth-Method

observability:
  log_format: json
  log_level: info
  metrics_enabled: true
  request_id_header: X-Request-ID
```

### 12.3 Separate Okta applications

Recommended initial setup:

1. **OIDCGate Browser**
   - Web application.
   - Authorization Code enabled.
   - Registered callback and logout URIs.
   - Client authentication appropriate for a server-side web app.
   - PKCE used in addition to normal code-flow protections.

2. **OIDCGate CLI**
   - Native/public application.
   - Device Authorization Grant enabled.
   - No client secret distributed to users.
   - Refresh Token enabled only when organizational policy permits.

This separation gives clearer policy, lifecycle, logging, and compromise boundaries.

---

## 13. Server Commands

Initial server binary:

```console
oidcgate serve --config /etc/oidcgate/config.yaml
oidcgate validate-config --config /etc/oidcgate/config.yaml
oidcgate version
```

Potential diagnostic commands:

```console
oidcgate discover --issuer https://company.okta.com/oauth2/default
oidcgate verify-token --token-file ./token.txt
```

`verify-token` must avoid accidentally printing sensitive claims by default and should be clearly marked as an administrative diagnostic.

---

## 14. CLI Commands

A single `oidcgate` binary may contain both server and client commands:

```console
oidcgate serve
oidcgate login <service-url>
oidcgate logout <service-url>
oidcgate status <service-url>
oidcgate token <service-url>
oidcgate request <url>
oidcgate exec <service-url> -- <command...>
```

Advantages:

- One release artifact.
- Shared configuration and token code.
- Easier version reporting.

Disadvantages:

- Larger CLI installation.
- Server dependencies may leak into the client.
- Harder privilege and packaging separation.

Recommendation: start with one repository and two binaries:

```text
oidcgate       # server
oidcgate-cli   # user client
```

Before v1.0, reconsider naming based on real usage. The CLI may ultimately be installed as `oidcgate` and the server as `oidcgate-server`.

---

## 15. Repository Layout

```text
oidcgate/
├── cmd/
│   ├── oidcgate/
│   │   └── main.go
│   └── oidcgate-cli/
│       └── main.go
├── internal/
│   ├── authn/
│   │   ├── bearer/
│   │   ├── browser/
│   │   ├── device/
│   │   ├── discovery/
│   │   ├── jwks/
│   │   └── principal/
│   ├── authz/
│   │   └── policy/
│   ├── cli/
│   │   ├── credentials/
│   │   ├── profile/
│   │   └── request/
│   ├── config/
│   ├── proxy/
│   ├── session/
│   ├── server/
│   └── telemetry/
├── pkg/
│   └── protocol/
│       └── metadata.go
├── api/
│   └── metadata.schema.json
├── deploy/
│   ├── docker/
│   ├── kubernetes/
│   └── helm/
├── docs/
│   ├── architecture.md
│   ├── cli.md
│   ├── configuration.md
│   ├── okta-setup.md
│   ├── operations.md
│   └── threat-model.md
├── test/
│   ├── integration/
│   └── e2e/
├── .github/
│   └── workflows/
├── PLAN.md
├── README.md
├── SECURITY.md
├── CONTRIBUTING.md
├── go.mod
└── go.sum
```

Keep reusable public packages to a minimum until stable extension points are known.

---

## 16. Suggested Go Components

Prefer small, well-maintained standards-oriented libraries and Go's standard library.

Evaluate rather than pre-commit to:

- OIDC discovery and ID-token handling: `coreos/go-oidc` or equivalent maintained fork/library.
- OAuth client behavior: `golang.org/x/oauth2`.
- JWT validation: a maintained JOSE/JWT library with strict algorithm controls.
- CLI: standard `flag`, Cobra, or Kong.
- Configuration: YAML parser plus explicit validation.
- OS credential store: a cross-platform keyring library.
- Logging: `log/slog`.
- Metrics: Prometheus client library.
- Testing: standard `testing`, `httptest`, and testcontainers where useful.

Selection criteria:

- Active maintenance.
- Minimal transitive dependency risk.
- Correct context cancellation.
- Strict parsing and verification APIs.
- No implicit acceptance of unsafe JWT algorithms.
- Good support for custom transports and tests.
- Clear license.

Pin dependencies and enable automated vulnerability scanning.

---

## 17. Observability

### 17.1 Logs

Structured fields:

```text
timestamp
level
message
request_id
method
path_template_or_sanitized_path
status
duration_ms
auth_method
principal_subject_hash
issuer
client_id
authorization_result
policy_name
upstream_status
error_code
```

Never log:

- Authorization headers.
- Cookies.
- Access, ID, or refresh tokens.
- Authorization codes.
- Device codes.
- PKCE verifiers.
- Session encryption keys.
- Full sensitive claim sets.
- User codes at normal server log levels.

### 17.2 Metrics

Suggested metrics:

```text
oidcgate_http_requests_total
oidcgate_http_request_duration_seconds
oidcgate_authentication_total
oidcgate_authorization_total
oidcgate_token_validation_total
oidcgate_jwks_refresh_total
oidcgate_jwks_refresh_errors_total
oidcgate_browser_logins_total
oidcgate_browser_login_duration_seconds
oidcgate_active_sessions_estimate
oidcgate_upstream_requests_total
oidcgate_upstream_request_duration_seconds
```

Keep metric labels low-cardinality. Do not use raw users, paths, token IDs, or groups as labels.

### 17.3 Health endpoints

- Liveness: process and event loop are functioning.
- Readiness: configuration valid, upstream policy initialized, discovery/JWKS available or valid cache present.
- Do not require the upstream service to be healthy for OIDCGate's liveness.
- Optionally include upstream health in readiness through configuration.

---

## 18. Error Model

Use stable public error codes:

```text
authentication_required
invalid_bearer_token
token_expired
invalid_issuer
invalid_audience
missing_scope
group_not_allowed
login_transaction_invalid
login_transaction_expired
oidc_provider_unavailable
upstream_unavailable
configuration_error
```

Browser errors may render a minimal HTML page. API errors should return JSON when appropriate.

Do not expose:

- Token contents.
- Cryptographic failure internals.
- Client secrets.
- Provider responses containing sensitive information.
- Stack traces.

Detailed causes belong in sanitized server logs.

---

## 19. Threat Model

Create `docs/threat-model.md` during the first milestone, not after implementation.

At minimum, cover:

### 19.1 Bypass of the proxy

Threat: a client reaches the upstream port directly.

Mitigations:

- Kubernetes Service targets only OIDCGate.
- Application listens on loopback when possible.
- NetworkPolicy restricts pod access.
- Deployment examples make the protected port non-public.
- Documentation treats bypass prevention as mandatory.

### 19.2 Forged identity headers

Threat: a client supplies headers trusted by the upstream.

Mitigations:

- Strip all configured identity headers before proxying.
- Generate them only after authentication and authorization.
- Test duplicate and differently cased headers.
- Document that the upstream must trust these headers only from OIDCGate.

### 19.3 Token substitution

Threat: an ID token or token for another audience is accepted as an API access token.

Mitigations:

- Accept only access tokens.
- Enforce issuer and audience.
- Enforce scopes.
- Optionally restrict client IDs.
- Never infer trust from a valid signature alone.

### 19.4 Key confusion and algorithm downgrade

Mitigations:

- Explicit algorithm allow-list.
- Match key type and algorithm.
- Reject `none`.
- Reject unexpected symmetric algorithms.
- Do not trust token-provided key URLs.
- Retrieve keys only from discovered/configured issuer metadata.

### 19.5 Open redirect

Mitigations:

- Store relative return paths only.
- Validate before storage and before use.
- Never redirect to arbitrary query-supplied origins.

### 19.6 Session theft

Mitigations:

- Secure, HTTP-only, host-only cookies.
- Short session lifetime.
- Authenticated encryption.
- Key rotation.
- No tokens in URLs.
- TLS required externally.
- Logout clears cookies.

### 19.7 CSRF

Mitigations:

- OAuth `state` protects login callback correlation.
- `SameSite=Lax` session cookie.
- OIDCGate does not claim to add CSRF protection to the upstream application.
- Document that authenticated browser access can expose an upstream app to CSRF if that app performs state changes without CSRF defenses.

This limitation is important: authentication at a proxy does not automatically make a legacy web application safe against CSRF.

### 19.8 Device-flow phishing

Mitigations:

- Display the provider verification domain clearly.
- Prefer `verification_uri_complete` when supported.
- Warn users not to enter codes on unexpected domains.
- Do not log user or device codes.
- Respect expiration and polling intervals.
- Consider displaying the expected organization/issuer.

### 19.9 Credential leakage through CLI

Mitigations:

- OS keyring by default.
- No token output by default.
- Redacted diagnostics.
- Avoid passing tokens as command-line arguments because process lists may expose them.
- Prefer environment or stdin only when integrating with external commands, with warnings.
- Clear inherited token variables where practical.

### 19.10 Denial of service

Mitigations:

- Header and body limits.
- Server timeouts compatible with streaming needs.
- Rate-limited JWKS refresh.
- Login endpoint rate limits.
- Bounded login transaction data.
- Bounded token and claim sizes.
- Graceful overload responses.

---

## 20. Testing Strategy

### 20.1 Unit tests

- Configuration parsing and validation.
- Redirect-path validation.
- Cookie encryption, decryption, expiry, and key rotation.
- Claim normalization.
- Scope parsing.
- Group matching.
- Route-policy precedence.
- Header sanitation.
- JWT validation failure cases.
- JWKS cache refresh and unknown-key behavior.
- Device polling state machine.
- Credential-profile key generation.
- CLI exit-code mapping.

### 20.2 Integration tests

Use local HTTP test servers to simulate:

- OIDC discovery.
- Authorization endpoint redirects.
- Token endpoint.
- Device authorization endpoint.
- JWKS endpoint and key rotation.
- Revocation endpoint.
- Upstream service.

Test:

- Complete browser callback exchange.
- Complete device flow.
- Pending, slow-down, denied, and expired device flow.
- Expired tokens.
- Wrong issuer and audience.
- Missing scopes and groups.
- Unknown `kid`, successful refresh, and failed refresh.
- Provider temporarily unavailable.
- Session key rotation.
- Browser versus API unauthenticated behavior.
- WebSocket proxying.
- Streaming and cancellation.
- Duplicate identity headers.

### 20.3 End-to-end tests

Run against:

- A dedicated Okta development tenant.
- A disposable local Kubernetes cluster such as Kind.
- A small unauthenticated echo service.
- A real browser automation framework for the browser flow where practical.
- The compiled CLI on Linux, macOS, and Windows in CI where feasible.

Avoid placing long-lived Okta secrets in pull-request workflows. Use protected environments for provider-backed tests.

### 20.4 Security tests

- Fuzz token and cookie parsers.
- Fuzz redirect validation.
- Fuzz forwarded-header parsing.
- Test malformed and oversized JWTs.
- Test JWT algorithm confusion attempts.
- Test stale and rotated signing keys.
- Test cookie tampering.
- Test path normalization and encoded traversal.
- Run `govulncheck`.
- Run static analysis and dependency scanning.
- Add a security review gate before the first production release.

---

## 21. Development Milestones

### Execution protocol

`TODO.md` is the canonical implementation sequence for these milestones. Work through one row at a time; later rows may rely only on completed earlier rows. Every row must leave the repository in a usable, tested state and must include its implementation, tests, documentation, and relevant checklist updates.

For each row:

1. Start from a clean worktree and confirm all earlier rows are complete.
2. Implement only the row's stated increment, including negative and security tests where applicable.
3. Run the row-specific checks from `TODO.md` plus `gofmt`, `go vet ./...`, `go test -race ./...`, and builds of both shipped binaries.
4. Update `PLAN.md`, `TODO.md`, the threat model, and user documentation when the increment changes behavior or a trust boundary.
5. Commit only after every required check passes, using the explicit commit message recorded in the row. The completion marker and implementation belong in the same commit.

Do not combine unfinished rows, commit failing tests, or mark a row complete based only on partial implementation. If a row's design changes, update its scope and commit message in `TODO.md` before implementing it.

The execution order intentionally completes the bearer-token and device-flow vertical slice before browser login, following the recommendation in [Section 28](#28-recommended-first-vertical-slice). Milestone numbers describe product areas; they do not override the dependency order in `TODO.md`.

## Milestone 0: Decisions and project skeleton

Current status: complete. The repository skeleton, Apache 2.0 license, commands, strict configuration, health endpoints, development proxy, structured request logging, echo upstream, initial threat model, architecture decision records, pinned Go toolchain, verification CI, vulnerability scanning, and dependency-update automation are present.

Deliverables:

- Repository initialized.
- License selected.
- `README.md`, `PLAN.md`, `SECURITY.md`, and contribution guide.
- Go module and basic commands.
- CI for test, lint, format, build, and vulnerability checks.
- Architecture decision records for:
  - Two Okta applications versus one.
  - Stateless versus server-side browser sessions.
  - OIDC/JWT libraries.
  - One versus two binaries.
  - External URL and forwarded-header trust.
- Initial threat model.
- Minimal echo upstream for development.

Exit criteria:

- `go test ./...` passes.
- Server starts, exposes health endpoints, and proxies an unprotected request in development mode.
- Security-sensitive decisions are recorded.

## Milestone 1: Core authenticated reverse proxy

Current status: bearer authentication and global scope/group authorization are
enforced in the production request pipeline. The authenticated proxy boundary
now strips credentials and forged identity, injects configured normalized
identity fields, preserves upstream cookies and path/query behavior, propagates
cancellation, supports WebSockets and streaming, enforces configurable limits
and timeouts, and drains active requests during graceful shutdown. Baseline
metrics are also complete.

Deliverables:

- Configuration loading and strict validation.
- OIDC discovery.
- JWKS caching.
- Access-token validation.
- Internal principal.
- Global scope/group authorization.
- Header sanitation and identity injection.
- Reverse proxy behavior.
- JSON errors.
- Structured logging and baseline metrics.

Exit criteria:

- A valid Okta access token reaches the upstream.
- Invalid issuer, audience, signature, expiration, scope, or group is rejected.
- Client-supplied identity headers cannot reach the upstream unchanged.
- Unit and integration tests cover validation failures.

## Milestone 2: Browser login

Deliverables:

- Login endpoint.
- Authorization Code with PKCE.
- State and nonce verification.
- Callback endpoint.
- Encrypted session cookie.
- Return-path handling.
- Logout.
- Browser/API response negotiation.
- Minimal user/error pages.

Exit criteria:

- A browser can visit a protected URL, authenticate in Okta, return to the original URL, and reach the upstream.
- Tampered, expired, or replayed login transactions are rejected.
- Session cookie uses secure defaults.
- Open-redirect test suite passes.

## Milestone 3: Device-flow CLI

Deliverables:

- Public metadata endpoint.
- `oidcgate-cli login`.
- Device authorization and standards-compliant polling.
- Browser-opening helper with graceful fallback.
- OS credential storage.
- `status`, `logout`, and `token`.
- `request` command.
- Structured JSON output.
- Stable exit codes.
- Optional refresh-token support.

Exit criteria:

- A new CLI installation can discover a service's authentication profile.
- A user completes Okta authentication using the device flow.
- The CLI stores credentials safely and accesses a protected resource.
- Token expiry and refresh behavior are tested.
- No OIDCGate-specific JWT exchange is needed.

## Milestone 4: Kubernetes packaging and operations

Current status: container, example Kubernetes packaging, and Helm packaging are complete. The
multi-stage OCI build emits a static, version-stamped server in a minimal
`scratch` image, runs as a numeric non-root user, supports a read-only root
filesystem, includes a shell-free liveness check, and can reproducibly target
Linux amd64 and arm64. The documented sidecar example exposes only OIDCGate,
uses restricted container settings and probes, and constrains ingress with a
NetworkPolicy. The versioned Helm chart adds strict values validation,
configuration-triggered safe rollouts, metrics discovery, and tested install
and upgrade behavior alongside operator, Okta, and troubleshooting guides.

Deliverables:

- [x] Minimal container images.
- [x] Non-root execution.
- [x] Read-only root filesystem support.
- [x] Kubernetes example manifests.
- [x] NetworkPolicy example.
- [x] Helm chart.
- [x] Prometheus annotations or ServiceMonitor example.
- [x] Pod security context.
- [x] Graceful shutdown documentation.
- [x] Okta setup guide.
- [x] Troubleshooting guide.

Exit criteria:

- Example deployment works in Kind.
- Only the OIDCGate port is reachable through the Service.
- Browser and CLI flows work through an Ingress.
- Rolling updates do not cause unacceptable disruption.

## Milestone 5: Hardening and release candidate

Deliverables:

- [x] Full threat-model review.
- [x] Fuzz tests.
- [x] WebSocket and streaming verification.
- [x] Load and latency tests.
- [x] Key-rotation tests.
- [x] Session-size and group-claim limits.
- [x] Rate limiting for authentication and forced JWKS refresh paths.
- [x] SBOM and signed release artifacts.
- [x] Upgrade and compatibility policy.
- [x] Release checklist.

Exit criteria:

- No unresolved critical/high security findings.
- Performance targets are met.
- Documentation can be followed by a new operator.
- Release candidate has run in at least one non-production company environment.

## Milestone 6: Route policies and post-MVP work

Candidate deliverables:

- [x] Route-specific authorization.
- Config reload.
- Optional introspection.
- Multi-replica server-side sessions.
- Service-to-service authentication.
- Provider compatibility test matrix.
- Richer CLI credential-helper integrations.
- Audit sink integrations.
- Optional external policy engine.

---

## 22. Initial Backlog

### P0: Bootstrap

- [x] Initialize Go module.
- [x] Add server and CLI command skeletons.
- [x] Add CI.
- [x] Add linting, formatting, `govulncheck`, and dependency update automation.
- [x] Define configuration structs.
- [x] Add strict configuration validation.
- [x] Add `validate-config`.
- [x] Add live and ready endpoints.
- [x] Add structured logging.
- [x] Add request IDs.
- [x] Build a development echo upstream.
- [x] Draft threat model.

### P0: Bearer authentication

- [x] Implement OIDC discovery.
- [x] Verify configured and discovered issuer equality.
- [x] Implement JWKS cache.
- [x] Implement forced refresh for unknown `kid`.
- [x] Add refresh rate limiting.
- [x] Parse bearer headers strictly.
- [x] Validate signature and algorithm.
- [x] Validate issuer.
- [x] Validate audience.
- [x] Validate time claims.
- [x] Validate required scopes.
- [x] Extract groups.
- [x] Normalize principal.
- [x] Add authorization middleware.
- [x] Add structured authentication errors.
- [x] Add validator unit tests; request-pipeline integration tests remain in Step 6.

### P0: Proxy

- [x] Configure one upstream.
- [x] Strip identity headers.
- [x] Inject normalized identity headers.
- [x] Handle upstream errors.
- [x] Support request cancellation.
- [x] Test WebSockets.
- [x] Test streaming.
- [x] Test escaped paths and query strings.
- [x] Add proxy metrics.

### P0: Browser flow

- [x] Implement login transaction type.
- [x] Generate state, nonce, verifier, and challenge.
- [x] Build authorization redirect.
- [x] Implement callback.
- [x] Exchange authorization code.
- [x] Validate ID token for the client authentication result.
- [x] Validate/retain the access token as required.
- [x] Implement session encryption.
- [x] Add secure cookie handling.
- [x] Implement redirect-path validator.
- [x] Add logout.
- [x] Add HTML versus JSON unauthenticated response selection.
- [x] Test replay, tampering, expiry, and open redirects.

### P0: CLI flow

- [x] Define metadata endpoint schema.
- [x] Implement service profile discovery.
- [x] Implement device authorization request.
- [x] Implement polling state machine.
- [x] Handle authorization pending.
- [x] Handle slow down.
- [x] Handle access denied.
- [x] Handle expired token/device code.
- [x] Add optional browser launch.
- [x] Add keyring storage.
- [x] Add fallback storage policy.
- [x] Implement login/status/logout/token.
- [x] Implement request.
- [x] Add JSON output.
- [x] Define and test exit codes.
- [x] Add refresh-token rotation support.
- [x] Redact credentials in all output.

### P1: Deployment

- [ ] Write multi-stage Dockerfile.
- [ ] Run as non-root.
- [ ] Support read-only filesystem.
- [x] Add Kubernetes sidecar example.
- [x] Add Ingress example.
- [x] Add NetworkPolicy.
- [x] Add Helm chart.
- [x] Add PodDisruptionBudget guidance where applicable.
- [x] Add resource requests and limits.
- [x] Add Prometheus integration example.

### P1: Operations and hardening

- [x] Add session-key rotation.
- [x] Add JWKS cache metrics.
- [x] Add login rate limits.
- [x] Add token-size limit.
- [x] Add group-count and claim-size limits.
- [x] Add sanitized audit events.
- [ ] Add profiling only behind an explicitly disabled-by-default admin listener.
- [x] Add fuzz tests.
- [x] Add load tests.
- [x] Produce SBOM.
- [x] Sign release artifacts.

### P2: Enhancements

- [x] Route-specific authorization.
- [ ] Introspection mode.
- [ ] Server-side shared sessions.
- [ ] Multiple providers.
- [ ] Multiple upstreams.
- [ ] External policy engine.
- [ ] Service-to-service client credentials.
- [ ] CLI shell completion.
- [ ] Credential-helper protocol.
- [ ] Config reload.

---

## 23. Acceptance Scenarios

### Browser

```gherkin
Given a user has no OIDCGate session
When the user opens a protected page in a browser
Then OIDCGate redirects the user to Okta
And the authorization request uses state, nonce, and PKCE
When the user completes authentication
Then OIDCGate returns the user to the original relative URL
And the upstream receives trusted identity headers
```

### CLI

```gherkin
Given a user has no cached CLI credential
When the user runs oidcgate-cli login for a protected service
Then the CLI displays the Okta verification URI and user code
When the user completes authentication in a browser
Then the CLI receives and securely stores an access token
When the user runs oidcgate-cli request
Then the CLI sends the Okta access token as a bearer token
And OIDCGate validates it without issuing an OIDCGate JWT
And the upstream request succeeds
```

### Wrong audience

```gherkin
Given a correctly signed token issued for another API
When it is sent to OIDCGate
Then OIDCGate returns 401
And does not proxy the request
```

### Missing group

```gherkin
Given a valid access token for a user outside all allowed groups
When it is sent to OIDCGate
Then OIDCGate returns 403
And records a sanitized authorization-denied event
```

### Forged identity header

```gherkin
Given a client sends X-OIDCGate-User with an arbitrary value
And the client has a valid token for a different user
When OIDCGate proxies the request
Then the arbitrary value is removed
And the upstream receives only the identity derived from the validated principal
```

### Provider outage

```gherkin
Given OIDCGate has a valid cached signing key
And Okta's discovery or JWKS endpoint is temporarily unavailable
When a token signed by the cached key is received
Then local validation can continue
And OIDCGate records the refresh failure
```

---

## 24. Performance Targets

Initial targets on modest container resources:

- Added proxy latency, excluding authentication redirects and upstream time: p95 under 10 ms for locally validated tokens.
- No provider network call on the normal authenticated request path.
- Sustained 500 requests/second per pod as an initial development target.
- Graceful handling of at least 1,000 concurrent streaming connections, subject to tuning and workload validation.
- Bounded memory use under invalid-token and unknown-key attacks.
- Startup readiness within 10 seconds when provider metadata is reachable.

These are working targets, not release guarantees. Establish a reproducible benchmark before setting firm SLOs.

---

## 25. Release and Compatibility

### 25.1 Versioning

Use semantic versioning after the first public release.

Before v1.0:

- Configuration and metadata schemas may change.
- Breaking changes must still be called out in release notes.
- Include a schema version in `/_oidcgate/config`.

### 25.2 Release artifacts

- Linux amd64 and arm64 server binaries.
- macOS amd64 and arm64 CLI binaries.
- Windows amd64 CLI binary.
- Multi-architecture OCI image.
- Checksums.
- SBOM.
- Signed artifacts and image attestations where practical.
- Helm chart.

### 25.3 Configuration compatibility

- Reject unknown fields by default to catch typos.
- Provide an explicit migration note for breaking changes.
- Avoid silently changing authorization semantics.
- Include sanitized effective configuration in diagnostics, never secrets.

---

## 26. Documentation Set

Before the first production release:

- `README.md`: overview and five-minute example.
- `docs/architecture.md`: components and request flows.
- `docs/okta-setup.md`: app integrations, authorization server, scopes, claims, and policies.
- `docs/configuration.md`: complete configuration reference.
- `docs/cli.md`: login, token storage, automation, and troubleshooting.
- `docs/kubernetes.md`: sidecar, Service, Ingress, NetworkPolicy, and TLS assumptions.
- `docs/security.md`: trust boundaries and secure deployment requirements.
- `docs/threat-model.md`: threats and mitigations.
- `docs/operations.md`: metrics, logs, key rotation, upgrades, and incident response.
- `docs/troubleshooting.md`: common browser, token, JWKS, audience, group, and ingress failures.

---

## 27. Open Design Questions

Resolve these through short architecture decision records:

1. Should the browser use a confidential web client with a client secret, PKCE, or both?
2. Should the first browser session be stateless or use an in-memory/server-side store?
3. Should access-token scopes and group claims be copied into the session, or should a shorter normalized authorization snapshot be stored?
4. Should the CLI binary be called `oidcgate`, `oidcgate-cli`, or another name?
5. Should `oidcgate request` be a minimal HTTP client or should the project focus on credential output/injection for existing tools?
6. Should refresh tokens be enabled by default for the CLI?
7. How should Linux systems without Secret Service store credentials?
8. Should the public metadata endpoint be enabled by default?
9. Should the server accept tokens from both browser and device client IDs?
10. Is a custom authorization server licensed and available in all intended Okta environments?
11. Which claim will contain groups, and what group-count limits apply?
12. Does the protected application need identity headers, or is authentication-only proxying enough?
13. Which forwarded proxies and headers are trusted in each cluster?
14. What CSRF assumptions does each protected legacy application make?
15. Are long-running WebSocket and streaming connections common enough to influence token-expiry behavior?

---

## 28. Recommended First Vertical Slice

Build the smallest end-to-end path that proves the differentiator:

1. Start an unauthenticated echo server.
2. Start OIDCGate in front of it.
3. Configure a custom Okta authorization server and audience.
4. Register a native Okta application with Device Authorization enabled.
5. Implement `oidcgate-cli login`.
6. Store the resulting access token temporarily in memory or a protected development file.
7. Implement bearer validation in the server.
8. Run `oidcgate-cli request`.
9. Confirm the echo server receives a normalized identity header.
10. Add wrong-audience, expired-token, and forged-header tests.

After that vertical slice works, implement the browser flow. This order validates the unique CLI value proposition before reproducing the more familiar browser-proxy behavior.

---

## 29. Definition of MVP

OIDCGate reaches MVP when:

- It protects one HTTP upstream.
- It runs as a Kubernetes sidecar.
- Browser users authenticate through Authorization Code with PKCE.
- CLI users authenticate through Device Authorization.
- CLI requests carry the provider-issued access token directly.
- The server validates signature, issuer, audience, expiration, and required scopes.
- Group authorization is available.
- Client-supplied identity headers are stripped.
- Trusted identity headers are injected.
- Sessions and CLI credentials use secure storage defaults.
- Health, readiness, logs, and metrics are present.
- Browser redirects, WebSockets, and streaming have integration tests.
- A documented Okta setup and Kubernetes example work from a clean environment.
- The threat model has been reviewed.
- The project does not depend on stealing or translating a browser proxy cookie for CLI access.

---

## 30. Reference Standards and Provider Documentation

- OAuth 2.0 Device Authorization Grant — RFC 8628  
  https://www.rfc-editor.org/rfc/rfc8628
- Proof Key for Code Exchange — RFC 7636  
  https://www.rfc-editor.org/rfc/rfc7636
- OAuth 2.0 Security Best Current Practice — RFC 9700  
  https://www.rfc-editor.org/rfc/rfc9700
- OAuth 2.0 for Native Apps — RFC 8252  
  https://www.rfc-editor.org/rfc/rfc8252
- Okta Device Authorization Grant guide  
  https://developer.okta.com/docs/guides/device-authorization-grant/main/
- Okta Authorization Code with PKCE guide  
  https://developer.okta.com/docs/guides/implement-grant-type/authcodepkce/main/
- Okta access-token validation guide  
  https://developer.okta.com/docs/guides/validate-access-tokens/
