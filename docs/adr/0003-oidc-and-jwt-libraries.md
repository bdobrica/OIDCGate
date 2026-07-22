# ADR 0003: OIDC and JWT libraries

- Status: Accepted
- Date: 2026-07-22

## Context

OIDC discovery, ID-token verification, OAuth flows, and access-token JWT
validation are security-critical and should not be implemented as bespoke
cryptography. Access-token validation also needs strict algorithm and key-type
controls plus testable JWKS behavior.

## Decision

Use `github.com/coreos/go-oidc/v3` for OIDC discovery and ID-token verification,
`golang.org/x/oauth2` for authorization-code and device-flow protocol support,
and `github.com/lestrrat-go/jwx/v3` for local JWT/JWK parsing and verification.
Wrap these libraries behind small internal interfaces. OIDCGate owns issuer,
audience, algorithm, claim, size, cache, and authorization policy enforcement;
library defaults are not treated as policy.

The original decision named `jwx/v2`; implementation moved to the maintained
`v3` major after the module proxy marked `v2` deprecated.

## Consequences

The project gains maintained standards implementations at the cost of additional
dependencies. Wrappers keep provider simulation and negative tests practical
and limit library coupling. Versions remain pinned in `go.mod`, reviewed by
Dependabot, and scanned with `govulncheck` before use and on every change.
