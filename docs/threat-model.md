# Threat model

This is the bootstrap threat model. It must evolve with each authentication feature.

## Trust boundaries

- The public client and all request headers are untrusted.
- OIDCGate is the authentication boundary.
- The upstream trusts identity only when received from OIDCGate and must not be independently reachable.
- The configured issuer, discovered provider metadata, and signing keys form the identity-provider boundary.

## Initial threats and controls

| Threat | Bootstrap control | Follow-up |
| --- | --- | --- |
| Proxy bypass | Sidecar documentation requires exposing only the gate port | Add Kubernetes and NetworkPolicy examples |
| Forged identity | All known identity headers are removed before proxying | Inject only validated principal data |
| Credential leakage | Authorization and Cookie headers are not forwarded or logged | Add redaction regression tests |
| Open access | Authentication is deny-by-default; unauthenticated proxying requires an explicit development switch | Remove the switch from production examples |
| Upstream failure disclosure | Clients receive a stable, generic JSON error | Add sanitized internal failure logging |
| Open redirect | No browser redirects exist yet | Add relative-path validation before browser flow |
| Token substitution | No token is accepted yet | Enforce signature, issuer, audience, type, scopes, and algorithm |

## Known bootstrap limitation

OIDC discovery, bearer validation, authorization, browser sessions, and device authorization are not implemented. The development bypass is solely for local proxy testing and is unsafe for shared environments.
