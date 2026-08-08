# OIDCGate

> An OIDC authentication sidecar and reverse proxy for HTTP services that do not implement authentication themselves.

[![Status: Release candidate hardening](https://img.shields.io/badge/status-release--candidate%20hardening-blue)](#project-status)
[![Language: Go](https://img.shields.io/badge/language-Go-00ADD8)](https://go.dev/)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](./LICENSE)

OIDCGate protects otherwise unauthenticated web services by placing an authentication-aware reverse proxy in front of them.

It is designed primarily for Kubernetes sidecar deployments and supports two first-class access methods:

- **Browser access** using the OIDC Authorization Code flow with PKCE.
- **CLI and API access** using the OAuth 2.0 Device Authorization Grant.

The CLI flow is the project's main differentiator: a user can authenticate through Okta from a terminal, receive an Okta access token, and use that token directly against the protected service without borrowing a browser cookie or exchanging it for an OIDCGate-specific JWT.

> [!IMPORTANT]
> OIDCGate is under active pre-1.0 development. Core browser, CLI, proxy,
> container, Kubernetes, and Helm workflows are implemented, but interfaces may
> still change before the first release.

## Deploy with Helm

The versioned chart in [`charts/oidcgate`](charts/oidcgate) packages the secure
sidecar baseline with strict values validation, safe rolling updates,
NetworkPolicy, Prometheus integration, and externally managed secrets by
default. Start with the [Kubernetes operations guide](docs/kubernetes.md), then
configure the provider using the [Okta setup guide](docs/okta-setup.md).

```sh
helm lint charts/oidcgate -f production-values.yaml
helm upgrade --install protected-tool charts/oidcgate \
  --namespace protected-tool --create-namespace \
  -f production-values.yaml --wait
```

Operational procedures and common failures are covered in
[operations](docs/operations.md) and [troubleshooting](docs/troubleshooting.md).
Release consumers should also review the [compatibility policy](docs/compatibility.md),
[performance baseline](docs/performance.md), [threat model](docs/threat-model.md),
and [release checklist](docs/release-checklist.md).

## Why OIDCGate?

Many internal tools expose HTTP interfaces but have no built-in authentication. Modifying each tool is often impractical, especially when it is third-party software, a small operational utility, or a legacy application.

Existing OIDC proxies generally provide a good browser login experience. CLI access is often less convenient and may require copying browser cookies, manually extracting tokens, or building application-specific authentication support.

OIDCGate aims to provide one consistent security boundary for both use cases:

```mermaid
flowchart LR
    Browser["Browser"] -->|Authorization Code + PKCE| Gate["OIDCGate"]
    CLI["OIDCGate CLI"] -->|Okta access token| Gate
    Gate -->|Authenticated HTTP| App["Unauthenticated service"]
    Gate <-->|OIDC / OAuth 2.0| Okta["Okta authorization server"]
```

## Core principles

- **Standards first:** use OIDC Discovery and standard OAuth 2.0 flows.
- **Okta-ready, not Okta-locked:** Okta is the initial target, while provider-specific behavior remains isolated.
- **Two client experiences, one authorization pipeline:** browser sessions and bearer tokens produce the same normalized identity.
- **No unnecessary token exchange:** accept a valid provider-issued access token directly.
- **Deny by default:** invalid or ambiguous authentication and authorization state fails closed.
- **Secure the deployment boundary:** the protected upstream must not be reachable around OIDCGate.
- **Treat the CLI as a product:** credential storage, error output, automation, and exit codes are part of the public interface.

## Architecture

OIDCGate runs in front of a single HTTP upstream.

```mermaid
flowchart TB
    subgraph Clients
        B["Browser"]
        C["OIDCGate CLI / API client"]
    end

    subgraph Identity
        O["Okta authorization server"]
    end

    subgraph Pod["Kubernetes Pod"]
        G["OIDCGate<br/>:4180"]
        A["Application<br/>:8080"]
    end

    B -->|"Session cookie"| G
    C -->|"Authorization: Bearer &lt;access token&gt;"| G
    B <-->|"Authorization Code + PKCE"| O
    C <-->|"Device Authorization Grant"| O
    G -->|"Validated and authorized request"| A
    G -->|"Discovery and JWKS"| O
```

OIDCGate is responsible for:

1. Authenticating browser sessions or bearer tokens.
2. Normalizing identity claims into an internal principal.
3. Applying scope, group, and route authorization rules.
4. Removing client-supplied identity headers.
5. Injecting trusted identity headers.
6. Forwarding the request to the upstream service.
7. Producing sanitized logs, metrics, and audit events.

## Authentication flows

### Browser access

Browser users follow the standard OIDC Authorization Code flow with PKCE.

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant Browser
    participant Gate as OIDCGate
    participant Okta
    participant App as Upstream service

    User->>Browser: Open protected URL
    Browser->>Gate: GET /reports
    Gate-->>Browser: Redirect to Okta
    Browser->>Okta: Authorization request<br/>state + nonce + PKCE
    Okta->>User: Authenticate and authorize
    Okta-->>Browser: Redirect with authorization code
    Browser->>Gate: GET /_oidcgate/callback?code=...
    Gate->>Okta: Exchange code and PKCE verifier
    Okta-->>Gate: ID token and access token
    Gate->>Gate: Validate response and create session
    Gate-->>Browser: Set secure session cookie<br/>redirect to /reports
    Browser->>Gate: GET /reports with session cookie
    Gate->>Gate: Authorize normalized principal
    Gate->>App: Forward request with trusted identity headers
    App-->>Gate: Response
    Gate-->>Browser: Response
```

Expected behavior:

- Unauthenticated `GET` or `HEAD` navigation that explicitly prefers `text/html` is redirected to Okta.
- OAuth `state`, OIDC `nonce`, and PKCE `S256` are required.
- Login transactions are short-lived and protected against tampering.
- Sessions use secure, HTTP-only cookies.
- The user returns only to a validated relative path on the protected origin.
- Requests that prefer JSON, send no explicit HTML preference, use an unsafe method, or include an `Authorization` header receive a JSON `401` instead of a browser redirect.

Reserved endpoints are expected to live under:

```text
/_oidcgate/login
/_oidcgate/callback
/_oidcgate/logout
/_oidcgate/user
/_oidcgate/config
/_oidcgate/health/live
/_oidcgate/health/ready
/_oidcgate/metrics
```

### CLI and API access

The CLI uses the OAuth 2.0 Device Authorization Grant.

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant CLI as OIDCGate CLI
    participant Gate as OIDCGate
    participant Okta
    participant App as Upstream service

    User->>CLI: oidcgate login https://tool.example.internal
    CLI->>Gate: GET /_oidcgate/config
    Gate-->>CLI: Issuer, client ID, scopes, audience
    CLI->>Okta: Device authorization request
    Okta-->>CLI: Device code, user code, verification URI
    CLI-->>User: Display verification instructions
    User->>Okta: Authenticate in browser
    loop Until approved or expired
        CLI->>Okta: Poll token endpoint
        Okta-->>CLI: authorization_pending / tokens
    end
    CLI->>CLI: Store credentials securely
    User->>CLI: oidcgate request /api/status
    CLI->>Gate: Request with Okta bearer token
    Gate->>Gate: Validate JWT and authorize principal
    Gate->>App: Forward authenticated request
    App-->>Gate: Response
    Gate-->>CLI: Response
```

Intended CLI experience:

```console
$ oidcgate login https://tool.example.internal

Open https://company.okta.com/activate
and enter code: ABCD-EFGH

Waiting for authentication...
Authenticated as alice@example.com
Token expires at 2026-07-21T18:42:00+03:00
```

Then:

```console
$ oidcgate request https://tool.example.internal/api/status
```

Or, when explicit token output is appropriate:

```console
$ curl \
    -H "Authorization: Bearer $(oidcgate token https://tool.example.internal)" \
    https://tool.example.internal/api/status
```

OIDCGate does **not** need to mint another JWT for this flow. The server validates the Okta access token directly.

## Request processing

```mermaid
flowchart TD
    R["Incoming request"] --> S["Strip untrusted identity<br/>and forwarded headers"]
    S --> B{"Bearer token present?"}

    B -->|Yes| V["Validate access token"]
    B -->|No| C{"Valid session cookie?"}

    C -->|Yes| P["Load normalized principal"]
    C -->|No| N{"Browser navigation?"}

    N -->|Yes| L["Start browser login"]
    N -->|No| U["Return 401"]

    V --> X{"Token valid?"}
    X -->|No| U
    X -->|Yes| P

    P --> A{"Authorization allowed?"}
    A -->|No| F["Return 403"]
    A -->|Yes| H["Inject trusted identity headers"]
    H --> Q["Proxy to upstream"]
```

Authentication precedence is expected to be:

1. Bearer token.
2. Browser session.
3. Unauthenticated behavior.

A malformed bearer token must fail with `401`; it must not silently fall back to a browser session.

## Identity propagation

OIDCGate can inject a small set of trusted headers for upstream applications that need identity information:

```text
X-OIDCGate-Subject
X-OIDCGate-User
X-OIDCGate-Email
X-OIDCGate-Groups
X-OIDCGate-Auth-Method
```

Before proxying, OIDCGate removes all incoming versions of these headers and regenerates them from the validated principal.

Raw access tokens, ID tokens, refresh tokens, and complete claim sets should not be forwarded upstream by default.

## Token validation

OIDCGate acts as an OAuth resource server. Bearer authentication is based on access tokens, not ID tokens.

The local validation component enforces:

- An explicitly allowed signing algorithm.
- A valid signature.
- Exact issuer matching.
- Required audience.
- Expiration and not-before claims.
- A small configurable clock skew.
- Required scopes.
- Required claims and groups.
- Optional client ID restrictions.
- Reasonable token and claim-size limits.

OIDCGate discovers provider metadata and signing keys through the configured issuer:

```mermaid
flowchart LR
    Gate["OIDCGate"] --> Discovery["OIDC discovery document"]
    Discovery --> JWKS["JWKS URI"]
    Gate --> Cache["Local signing-key cache"]
    JWKS --> Cache
    Token["Incoming JWT"] --> Verify["Local validation"]
    Cache --> Verify
```

Normal authenticated requests should not require a network call to Okta. The JWKS cache is refreshed periodically and once, with rate limiting, when a previously unknown key ID is encountered.

JWT validation and principal normalization are implemented as a standalone,
bounded component. Server request-pipeline enforcement is the next execution
step; until then, production requests remain denied unless the explicitly unsafe
development bypass is enabled.

## Authorization

Authorization supports a default policy plus deterministic path/method
overrides. Every selected policy supports required scopes and allowed groups.

```yaml
authorization:
  group_claim: groups
  default:
    required_scopes: [oidcgate.access]
    allowed_groups: [engineering, platform]
    group_match: any
  routes:
    - path_prefix: /admin/
      methods: [GET, POST, PUT, PATCH, DELETE]
      required_scopes: [oidcgate.admin]
      allowed_groups: [platform-admins]
    - path_prefix: /api/read/
      methods: [GET]
      required_scopes: [oidcgate.read]
```

Expected semantics:

- Every required scope must be present.
- At least one allowed group must match when an allow-list is configured.
- Missing configured claims deny access.
- Matching is case-sensitive by default.
- Authorization failures return `403 Forbidden`.
- The longest matching path prefix wins. Declaration order breaks ties.
- An empty `methods` list matches every method; otherwise matching is exact.
- If no route matches both path and method, `default` applies.
- An empty selected policy denies access; route requirements do not inherit
  from `default`.

Existing flat authorization configuration remains supported. See the
[configuration migration guide](docs/configuration-migration.md) before adding
routes; flat fields and `default` cannot be mixed.

## Kubernetes deployment

A typical deployment places OIDCGate and the protected application in the same pod.

```mermaid
flowchart TB
    User["Corporate user"] --> Ingress["Ingress<br/>TLS termination"]
    Ingress --> Service["Kubernetes Service<br/>OIDCGate port only"]

    subgraph Pod["Pod"]
        Gate["OIDCGate :4180"]
        App["Application :8080"]
        Gate --> App
    end

    Service --> Gate
```

The upstream application port must not be reachable directly through the
Service or Ingress. Use the documented [Kubernetes sidecar example](./deploy/kubernetes/README.md),
which includes a ConfigMap, Secret shape, hardened Deployment, Service, TLS
Ingress, probes, resources, and an ingress-scoped NetworkPolicy. Its automated
checks ensure that the Service and Ingress route only to OIDCGate and that the
production configuration never enables the development authentication bypass.

The configured `server.external_url` is the canonical public HTTPS origin and
must exactly match the Ingress host and Okta callback registration. OIDCGate
does not use `Forwarded` or `X-Forwarded-*` headers to derive this value; it
strips them at the proxy boundary. This keeps TLS termination compatible with
the current explicit trust model without trusting client-controlled metadata.

## Configuration

The planned configuration format is YAML with environment-variable expansion for secrets.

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
  login_transaction_lifetime: 5m
  max_login_transactions: 10000
  keys:
    - ${OIDCGATE_SESSION_KEY_CURRENT}
    - ${OIDCGATE_SESSION_KEY_PREVIOUS}

authorization:
  group_claim: groups
  default:
    required_scopes: [oidcgate.access]
    allowed_groups: [engineering, platform]
    group_match: any
  routes: []

headers:
  subject: X-OIDCGate-Subject
  user: X-OIDCGate-User
  email: X-OIDCGate-Email
  groups: X-OIDCGate-Groups
  auth_method: X-OIDCGate-Auth-Method

observability:
  log_format: json
  log_level: info
  metrics_enabled: true
  request_id_header: X-Request-ID
```

Configuration precedence is planned as:

1. Command-line flags.
2. Environment variables.
3. YAML configuration file.
4. Secure defaults.

Unknown configuration fields should be rejected by default.

## Okta setup

The recommended initial setup uses two Okta application integrations.

### Browser application

- Application type: web application.
- Authorization Code enabled.
- Registered callback URI:
  `https://tool.example.internal/_oidcgate/callback`
- Registered logout URI.
- Client authentication appropriate for a server-side web application.
- PKCE enabled and used by OIDCGate.

### CLI application

- Application type: native/public application.
- Device Authorization Grant enabled.
- No client secret distributed with the CLI.
- Refresh Token enabled only when organizational policy permits it.

Both applications should request access tokens from an authorization server configured for the OIDCGate audience and scopes.

A complete setup guide is planned for `docs/okta-setup.md`.

## Public service metadata

To avoid requiring users to manually configure each protected service, OIDCGate exposes versioned, non-secret client metadata:

```http
GET /_oidcgate/config
```

Example response:

```json
{
  "version": 1,
  "issuer": "https://company.okta.com/oauth2/default",
  "device_client_id": "0oa...",
  "scopes": [
    "openid",
    "profile",
    "email",
    "offline_access",
    "oidcgate.access"
  ],
  "audience": "api://oidcgate",
  "token_transport": "authorization_bearer",
  "service_id": "grafana-internal"
}
```

This endpoint must not expose client secrets, session keys, or refresh tokens.
The server validates the complete response before it starts. The CLI strictly
decodes the schema, rejects unknown or incomplete fields, bounds the response,
and permits redirects only within the original HTTPS origin.

Inspect the discovered profile without acquiring or storing credentials:

```console
oidcgate-cli discover https://tool.example.internal
```

The resulting credential-profile key includes the issuer, device client ID,
audience, normalized scope set, and service ID. It is never keyed by hostname
alone.

Complete a device authorization flow against the discovered provider:

```console
oidcgate-cli login --open-browser https://tool.example.internal
oidcgate-cli login --output json https://tool.example.internal
```

The CLI honors the provider's polling interval, handles `authorization_pending`
and `slow_down`, and stops on denial, expiry, cancellation, or provider errors.
Its text output and newline-delimited JSON events include verification
instructions and token expiry, but never device codes, access tokens, or refresh
tokens. Successful login stores credentials in the native OS keyring by default;
use `--no-store` for an ephemeral login or explicitly select the protected file
fallback with `--credential-file <path>`.

## Commands

### Server

```console
oidcgate serve --config /etc/oidcgate/config.yaml
oidcgate validate-config --config /etc/oidcgate/config.yaml
oidcgate version
```

### Client

The final binary naming remains an open design decision. The intended command surface is:

```console
oidcgate-cli discover <service-url>
oidcgate-cli login [--output text|json] [--open-browser] [--no-store] [--credential-file <path>] <service-url>
oidcgate-cli logout [--credential-file <path>] <service-url>
oidcgate-cli status [--output text|json] [--credential-file <path>] <service-url>
oidcgate-cli token [--output text|json] [--credential-file <path>] <service-url>
oidcgate-cli request [--method <method>] [--header <name:value>] [--body] [--credential-file <path>] <url>
```

Potential convenience command:

```console
oidcgate exec <service-url> -- <command...>
```

Tokens are never printed unless the user explicitly invokes a command such as `oidcgate token`.

`request` discovers the profile for the target service, refreshes that profile's
credential when necessary, and sends the provider-issued access token directly
as a bearer token. It streams non-GET/HEAD request bodies from standard input
(`--body` enables a body for GET or HEAD) and streams the response body to
standard output. For example:

```console
printf '%s' '{"name":"report"}' | oidcgate-cli request \
  --method POST --header 'Content-Type: application/json' \
  https://tool.example.internal/api/reports
```

Caller-supplied `Authorization` headers and cross-origin authenticated redirects
are rejected. HTTP `401`, `403`, and `5xx` responses map to the documented
authentication, authorization, and upstream-failure exit codes; transport
failures and cancellation are also stable. Response bodies are preserved, but
credentials are never included in CLI diagnostics.

## Credential storage

The CLI uses the operating system credential store by default:

1. macOS Keychain.
2. Windows Credential Manager.
3. Linux Secret Service.
4. A restricted fallback file only when explicitly selected with
   `--credential-file <path>`.

The fallback file is replaced atomically and is created with owner-only `0600`
permissions (and an owner-only parent directory). It is a permission-protected
fallback, not an encrypted vault; use the native keyring whenever possible.
`--no-store` completes login without persisting either token.

Credential handling requirements:

- Never log access or refresh tokens.
- Restrict fallback file permissions.
- Store refresh tokens separately from non-secret profiles.
- Support `--no-store` for ephemeral use.
- Remove cached credentials during logout.
- Serialize concurrent refresh attempts.
- Replace rotated refresh tokens atomically.
- Avoid passing tokens in command-line arguments.

`status` reports presence, expiry, and refresh availability without exposing a
secret. `token` is the only command that emits the access token, because invoking
it is an explicit request for credential output. Shortly before expiry, `token`
serializes refreshes for the credential profile and atomically stores rotated
tokens. A terminal `invalid_grant` removes the unusable credential; transient
provider failures retain it for a later retry.

## Security model

OIDCGate is only effective when clients cannot bypass it.

```mermaid
flowchart LR
    Client["Client"] -->|"Allowed"| Gate["OIDCGate"]
    Gate --> App["Protected application"]
    Client -.->|"Must be blocked"| App
```

Important deployment and implementation requirements:

- Expose only the OIDCGate port.
- Bind the application to loopback when practical.
- Use Kubernetes NetworkPolicy where applicable.
- Strip and regenerate identity headers.
- Require exact issuer and audience matching.
- Allow-list signing algorithms.
- Never trust token-provided key URLs.
- Validate all post-login redirect paths.
- Use secure, HTTP-only, host-only cookies.
- Never put credentials in URLs or logs.
- Trust forwarded headers only from configured proxies.
- Rate-limit authentication endpoints and forced JWKS refresh.
- Keep metric labels low-cardinality.
- Treat authentication and CSRF as separate concerns.

> [!WARNING]
> Placing authentication in front of a legacy browser application does not automatically add CSRF protection to that application. State-changing upstream endpoints may still need their own CSRF defenses.

See [PLAN.md](./PLAN.md) for the initial threat model and hardening backlog.

## Observability

Planned operational endpoints:

```text
/_oidcgate/health/live
/_oidcgate/health/ready
/_oidcgate/metrics
```

The current baseline telemetry includes:

- Structured JSON or text request and audit logs.
- Request IDs and stable route classifications.
- Authentication and authorization result counters.
- Request and upstream latency histograms.
- JWKS refresh metrics.
- Sanitized authentication, authorization, proxy, discovery, and JWKS audit events.

Browser login and session metrics will be added with those features. Metric labels
use bounded classifications rather than raw paths, users, groups, token IDs, or
provider error strings. Audit logs use a one-way truncated subject hash for
correlation and pass through centralized field and credential redaction.

OIDCGate must never log authorization headers, cookies, tokens, authorization codes, device codes, PKCE verifiers, or encryption keys.

Browser login initiation is available at `/_oidcgate/login?return_to=/relative/path` when a browser client and session key are configured. OIDCGate accepts only relative return paths, creates a five-minute encrypted transaction cookie, and redirects with fresh `state`, `nonce`, and PKCE S256 values. `/_oidcgate/callback` consumes that transaction once, exchanges the code using PKCE and the configured client authentication, validates the signed ID token and nonce, applies the authorization policy, and creates a short-lived encrypted authorization snapshot before redirecting only to the validated relative path.

The browser session is a versioned AES-256-GCM `__Host-` cookie with `Secure`, `HttpOnly`, `SameSite=Lax`, and `Path=/`; it never contains provider tokens. The first configured 32-byte key encrypts new sessions and all configured keys can decrypt during rotation. Sessions are capped at 24 hours and by the provider identity and cookie-size limits. `GET /_oidcgate/user` returns the restored, reauthorized normalized identity, while `GET /_oidcgate/logout` clears the session and redirects to `/`.

Protected application requests enforce credential precedence strictly: any `Authorization` header is parsed and validated as bearer authentication without falling back to a cookie, then a valid browser session is considered, and only then is unauthenticated behavior selected. Valid session snapshots are reauthorized on every request before trusted identity is sent upstream. Safe HTML navigation starts login and retains only the relative path and query; API-like requests receive the stable JSON error contract. Every path under `/_oidcgate/` is reserved by OIDCGate, including unknown endpoints and unsupported endpoint methods, and can never be proxied upstream. Internal errors expose only minimal HTML or JSON messages without provider or cryptographic details.

## Development

### Bootstrap status

The repository now contains the complete device-flow authenticated proxy vertical slice: strict configuration, health and metadata endpoints, structured request logging, an authenticated reverse proxy, service discovery, RFC 8628 login, native-keyring storage, explicit protected-file fallback, refresh rotation, credential lifecycle commands, and a streaming authenticated `request` command.

Production requests now require a provider-issued bearer access token. OIDCGate
performs strict header parsing and local JWT validation, normalizes a principal,
then enforces the configured global scope/group policy before proxying. Invalid
credentials return stable JSON `401` responses, policy denials return stable
JSON `403` responses, and neither class of rejected request reaches the
upstream. A malformed bearer credential never falls back to another
authentication mode.

After authorization succeeds, the proxy removes all incoming built-in and
configured identity headers and the bearer credential. It then injects only the
configured subject, username, email, groups, and authentication-method headers
from the normalized principal. Upstream application cookies, escaped paths, and
query strings are preserved, and client cancellation propagates to the
upstream request.

The HTTP boundary is hardened without imposing whole-request read or write
deadlines that would break long-lived streams. Header reads, idle client
connections, upstream dialing, and upstream response headers have explicit
timeouts. The maximum request-header size is configurable, and request bodies
are unlimited by default or can be capped with `max_request_body_bytes`.
WebSocket upgrades are tunneled bidirectionally; server-sent events and other
streaming responses are flushed incrementally. A response-header timeout is a
stable JSON `504 upstream_timeout`, other connection failures are a stable
`502 upstream_unavailable`, and oversized bodies receive
`413 request_too_large`. On SIGINT or SIGTERM the listener stops accepting new
connections and active HTTP requests drain for `shutdown_timeout`.

Discovery and the bounded JWKS cache control readiness. Liveness remains
available during a provider outage, while readiness fails closed when discovery
metadata or a fresh usable key set is unavailable. Authentication and
authorization audit logs contain classifications and normalized identifiers,
never bearer tokens or authorization headers.

The public Prometheus endpoint now reports bounded request, authentication,
authorization, token-validation, JWKS-refresh, and upstream counters and
latencies. Structured audit events cover discovery through proxy completion.
Central redaction removes credential-bearing fields, and tests prevent raw
subjects, claims, cookies, bearer tokens, authorization codes, and secrets from
appearing in telemetry.

The CLI can now securely discover and validate the versioned public service
profile. Discovery requires HTTPS, strips the supplied path and query before
requesting `/_oidcgate/config`, constrains redirects to the service origin, and
derives a stable credential key from every security-relevant profile field.

The example configuration enables `development.allow_unauthenticated` only so
the proxy path can be tested locally. Never use that switch in a shared or
production environment.

To try the current slice, run these in separate terminals:

```console
make run-echo
make run
curl http://localhost:4180/hello
```

Validate a configuration without starting the server:

```console
go run ./cmd/oidcgate validate-config --config oidcgate.example.yaml
```

### Container image

The root [`Dockerfile`](./Dockerfile) produces a minimal `scratch` image containing
only the statically linked server binary and the system CA bundle. It runs as
numeric user and group `65532:65532`, writes no runtime files, and supports a
read-only root filesystem. Mount the configuration read-only at
`/etc/oidcgate/oidcgate.yaml`.

Build a local image with explicit, reproducible release metadata:

```console
make image VERSION=0.1.0 \
  SOURCE_DATE_EPOCH=1786147200 \
  CREATED=2026-08-08T00:00:00Z
docker run --read-only --init --stop-timeout 20 \
  --mount type=bind,src="$PWD/oidcgate.yaml",dst=/etc/oidcgate/oidcgate.yaml,readonly \
  -p 4180:4180 oidcgate:0.1.0
```

The image reports the supplied version through `oidcgate version` and OCI image
labels. Its shell-free health check calls the liveness endpoint with a
three-second timeout. If `server.listen_address` does not use port 4180, set
`OIDCGATE_HEALTHCHECK_URL` to the corresponding loopback liveness URL. Readiness
remains the correct orchestration traffic gate because it reflects OIDC discovery
and JWKS availability; liveness intentionally checks only the process.

Build both release architectures without loading or publishing them:

```console
make image-multiarch VERSION=0.1.0 \
  SOURCE_DATE_EPOCH=1786147200 \
  CREATED=2026-08-08T00:00:00Z
```

The build uses `linux/amd64` and `linux/arm64`, disables CGO and VCS stamping,
removes host paths and the Go build ID, and normalizes the binary timestamp.
The packaging targets disable BuildKit's time-varying provenance envelope so
identical inputs yield the same image manifest. Publishing and signed
provenance are deliberately left to the later signed-release step.

### Prerequisites

The supported development toolchain is pinned in [`.go-version`](./.go-version)
(currently Go 1.25.12). CI and local verification use that exact version. The
expected development environment also includes:

- Go.
- Docker or another OCI-compatible builder.
- An Okta development environment for provider-backed tests.
- Kind or another local Kubernetes environment for deployment tests.

### Repository layout

```text
oidcgate/
├── cmd/
│   ├── oidcgate/
│   └── oidcgate-cli/
├── internal/
│   ├── authn/
│   ├── authz/
│   ├── cli/
│   ├── config/
│   ├── proxy/
│   ├── server/
│   ├── session/
│   └── telemetry/
├── pkg/
│   └── protocol/
├── deploy/
│   ├── docker/
│   ├── kubernetes/
│   └── helm/
├── docs/
├── test/
│   ├── integration/
│   └── e2e/
├── PLAN.md
└── README.md
```

### Expected developer workflow

Once the project skeleton exists:

```console
go test ./...
go vet ./...
govulncheck ./...
go build ./cmd/oidcgate
go build ./cmd/oidcgate-cli
```

Install the pinned scanner with
`go install golang.org/x/vuln/cmd/govulncheck@v1.1.4`, or run `make verify` for
the complete local check set. See [CONTRIBUTING.md](./CONTRIBUTING.md) for the
development and smoke-test workflow and [the ADR index](./docs/adr/README.md)
for accepted architecture decisions.

Local development should use simulated OIDC endpoints for repeatable tests. Tests against a real Okta tenant should run only in an explicitly configured environment.

## Implementation roadmap

```mermaid
flowchart LR
    M0["0. Project skeleton"] --> M1["1. Bearer-token proxy"]
    M1 --> M2["2. Browser login"]
    M1 --> M3["3. Device-flow CLI"]
    M2 --> M4["4. Kubernetes packaging"]
    M3 --> M4
    M4 --> M5["5. Hardening and release candidate"]
    M5 --> M6["6. Route policies and extensions"]
```

The recommended first vertical slice is:

1. Start an unauthenticated echo service.
2. Run OIDCGate in front of it.
3. Configure an Okta authorization server, audience, and native application.
4. Implement device authorization in the CLI.
5. Obtain an Okta access token.
6. Send it to OIDCGate as a bearer token.
7. Validate it locally.
8. Forward a normalized identity header to the echo service.
9. Test wrong-audience, expired-token, and forged-header cases.

This validates the project's primary differentiator before implementing the more familiar browser proxy flow.

See [PLAN.md](./PLAN.md) for the detailed milestones, backlog, acceptance scenarios, and open design decisions.

## Project status

OIDCGate is currently a project design and bootstrap effort.

The initial MVP is expected to include:

- One protected HTTP upstream.
- Kubernetes sidecar operation.
- Browser Authorization Code flow with PKCE.
- CLI Device Authorization flow.
- Direct validation of provider-issued access tokens.
- Scope and group authorization.
- Trusted identity-header injection.
- Secure browser sessions and CLI credential storage.
- Health, readiness, metrics, and structured logs.
- WebSocket and streaming support with configurable limits and timeouts.
- Okta and Kubernetes setup documentation.

## Non-goals for the MVP

OIDCGate is not intended to be:

- A full API gateway.
- An identity provider.
- A SAML service provider.
- A password database.
- A general-purpose policy engine.
- A TLS termination proxy by default.
- A multi-upstream ingress controller.
- A system that guarantees immediate JWT revocation.

## Contributing

The project is not yet ready for general contributions. Early contributions should focus on:

- Reviewing the architecture and threat model.
- Validating Okta application and authorization-server assumptions.
- Testing CLI workflows across operating systems.
- Identifying compatibility requirements for real internal services.
- Reviewing security-sensitive implementation choices.

A complete contribution guide will be added in `CONTRIBUTING.md`.

## Security

Security issues should not be reported through a public issue.

A disclosure process and contact details will be documented in `SECURITY.md` before the repository is made public.

## Standards

OIDCGate is designed around:

- OpenID Connect Discovery.
- OAuth 2.0 Authorization Code flow.
- Proof Key for Code Exchange.
- OAuth 2.0 Device Authorization Grant.
- JSON Web Tokens and JSON Web Key Sets.
- OAuth 2.0 bearer-token usage.

Detailed references are listed in [PLAN.md](./PLAN.md).

## License

OIDCGate is licensed under the [Apache License 2.0](./LICENSE).
