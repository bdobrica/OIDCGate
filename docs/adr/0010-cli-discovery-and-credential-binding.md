# ADR 0010: Secure CLI discovery and credential-profile binding

- Status: Accepted
- Date: 2026-08-08

## Context

The CLI needs provider and OAuth client settings without copying server secrets
or relying on a manually synchronized configuration. Discovery redirects and
credential lookup can otherwise confuse one service or issuer with another.

## Decision

OIDCGate publishes a versioned, non-secret service profile. The CLI discovers
it only over HTTPS, constrains redirects to the original origin, strictly
validates the schema, and rejects unsupported versions or credential-like
fields. Stored credentials are keyed by the normalized tuple of issuer, device
client ID, audience, scopes, and service ID.

Refresh tokens use the operating-system credential store when available, with a
strict-permission file fallback. Access tokens remain short-lived and are never
placed in command-line arguments, URLs, or logs.

## Consequences

Server and CLI configuration stay aligned without exposing the confidential
browser client secret. Profile changes intentionally select a different stored
credential, which may require login again. The public metadata version is a
protocol compatibility boundary.
