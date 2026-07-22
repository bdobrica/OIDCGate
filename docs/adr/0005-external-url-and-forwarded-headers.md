# ADR 0005: External URL and forwarded-header trust

- Status: Accepted
- Date: 2026-07-22

## Context

OIDCGate may run behind an ingress that terminates TLS. Callback URLs and secure
cookie decisions need the browser-visible scheme and host, while request `Host`,
`Forwarded`, and `X-Forwarded-*` values can be attacker-controlled. Trusting them
globally enables redirect and callback poisoning.

## Decision

Production browser flow requires an explicit canonical HTTPS external URL.
OIDCGate strips inbound forwarding headers before proxying. A future opt-in mode
may infer request metadata only from explicitly configured proxy CIDRs, using a
documented single parsing strategy and hop boundary; it must never silently
trust forwarding headers from arbitrary peers. Redirect targets remain relative
paths validated independently of these headers.

## Consequences

Operators must configure the externally reachable URL and keep it aligned with
the provider redirect URI. Default behavior is deterministic and resistant to
host-header poisoning. More dynamic ingress topologies require explicit trusted
proxy configuration and dedicated security tests before that mode is enabled.
