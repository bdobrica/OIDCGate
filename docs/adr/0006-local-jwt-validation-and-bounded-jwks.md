# ADR 0006: Local JWT validation with bounded JWKS caching

- Status: Accepted
- Date: 2026-08-08

## Context

OIDCGate must validate access tokens on every protected request. Provider token
introspection would add network latency and make provider availability part of
the request path, while accepting JWTs without strict resource-server checks
would permit issuer, audience, algorithm, or key-confusion attacks.

## Decision

Validate access-token JWTs locally against an explicitly configured HTTPS
issuer and exact audience. Discovery supplies the provider endpoints and JWKS
location, but token-controlled key URLs are never followed. Signing algorithms
and key types are allow-listed, claims and tokens are size-bounded, and unknown
key IDs may trigger only a deduplicated, rate-limited refresh. Cached keys have
bounded freshness; unusable discovery or keys fail readiness and authentication
closed.

Use a dedicated custom Okta authorization server for tokens intended for an
OIDCGate-protected resource. Online introspection is not part of this decision
and would require a separate ADR.

## Consequences

Normal authenticated requests do not depend on an Okta network round trip and
can continue briefly through provider outages while cached keys remain fresh.
Token revocation is not immediate, so token lifetime is part of the risk bound.
Operators must configure issuer, audience, algorithms, and claims explicitly.
