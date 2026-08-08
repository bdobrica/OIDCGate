# Architecture decision records

Architecture decision records (ADRs) capture durable, security-sensitive
choices that implementation and future evolution rely on. Records are immutable
once accepted except for corrections; a changed decision should be documented
by a new ADR that supersedes the old one.

| ADR | Decision |
|---|---|
| [0001](0001-separate-okta-applications.md) | Separate Okta applications for browser and CLI clients |
| [0002](0002-stateless-browser-sessions.md) | Stateless encrypted browser sessions for the MVP |
| [0003](0003-oidc-and-jwt-libraries.md) | Standards-oriented OIDC and JWT libraries |
| [0004](0004-separate-server-and-cli-binaries.md) | Separate server and CLI binaries |
| [0005](0005-external-url-and-forwarded-headers.md) | Explicit external URL and bounded forwarded-header trust |
| [0006](0006-local-jwt-validation-and-bounded-jwks.md) | Local JWT validation with bounded JWKS caching |
| [0007](0007-unified-principal-and-credential-precedence.md) | Unified principal and explicit credential precedence |
| [0008](0008-kubernetes-sidecar-isolation.md) | Kubernetes sidecar isolation for one protected upstream |
| [0009](0009-deterministic-route-authorization.md) | Deterministic default and route authorization policies |
| [0010](0010-cli-discovery-and-credential-binding.md) | Secure CLI discovery and credential-profile binding |
