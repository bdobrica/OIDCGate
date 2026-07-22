# ADR 0001: Separate Okta applications

- Status: Accepted
- Date: 2026-07-22

## Context

Browser login is a confidential web-client flow with a callback and client
secret. Device authorization is a native/public-client flow that cannot safely
hold a client secret. Combining them broadens grants and redirect URIs on one
provider registration and obscures which client received a token.

## Decision

Deployments use two Okta application integrations: a confidential web
application for browser authorization-code flow and a public native application
for CLI device authorization. Both may use the same authorization server,
audience, scopes, and group policy. OIDCGate validates the expected client
identity when provider claims make it available.

## Consequences

Operators manage two client IDs and only the browser application has a secret.
Grant types and redirect URIs remain least-privileged per client. Setup is
slightly longer, but compromise or misconfiguration of one client has a smaller
blast radius.
