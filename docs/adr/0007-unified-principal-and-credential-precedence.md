# ADR 0007: Unified principal and explicit credential precedence

- Status: Accepted
- Date: 2026-08-08

## Context

Browser sessions and bearer tokens enter through different protocols but must
produce identical authorization and upstream identity behavior. Falling back
from a malformed or invalid bearer credential to a browser cookie would create
ambiguous authentication and could hide attacks or client mistakes. Upstream
identity headers supplied by clients are untrusted.

## Decision

Both authentication flows produce one bounded, normalized internal principal.
If an `Authorization` header is present, it must be one unambiguous Bearer
credential and is authoritative: parsing or validation failure is terminal and
never falls back to a browser session. Without that header, a valid browser
session may restore the same principal shape.

Authorization consumes only this principal. Before proxying, OIDCGate removes
all built-in and configured identity headers plus credentials, then regenerates
only configured identity headers from the authorized principal.

## Consequences

Authorization and proxy behavior do not depend on the login mechanism. Clients
cannot override trusted identity with forged or differently cased headers.
Callers that accidentally send an invalid bearer token receive an explicit
authentication failure even if they also hold a valid browser cookie.
