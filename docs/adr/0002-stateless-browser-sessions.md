# ADR 0002: Stateless encrypted browser sessions

- Status: Accepted
- Date: 2026-07-22

## Context

Browser requests need a session after OIDC login. A server-side store simplifies
revocation and large session data but adds shared state and an operational
dependency for multiple replicas. The MVP should remain easy to run as a
sidecar.

## Decision

The MVP uses a versioned, authenticated-encryption session stored in a secure,
HTTP-only, host-only cookie. It contains only a bounded normalized authorization
snapshot and expiry, never provider tokens. Current and previous encryption keys
support rotation. Sessions are short-lived and are not refreshed.

## Consequences

Replicas remain stateless and need only shared key material. Individual sessions
cannot be centrally revoked, cookie size strictly bounds identity data, and key
rotation or expiry is the revocation mechanism. Server-side sessions remain a
post-MVP option requiring a new ADR.
