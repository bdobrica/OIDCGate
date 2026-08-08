# Threat model

This threat model was reviewed for the MVP release-candidate hardening pass.

## Trust boundaries

- The public client and all request headers are untrusted.
- OIDCGate is the authentication boundary.
- The upstream trusts identity only when received from OIDCGate and must not be independently reachable.
- The configured issuer, discovered provider metadata, and signing keys form the identity-provider boundary.

## Initial threats and controls

| Threat | Bootstrap control | Follow-up |
| --- | --- | --- |
| Proxy bypass | Sidecar documentation requires exposing only the gate port | Add Kubernetes and NetworkPolicy examples |
| Forged identity | Built-in and configured identity headers are removed case-insensitively, then only normalized principal fields are injected | Extend coverage when additional identity fields or route policies are added |
| Credential leakage | Authorization and Cookie headers are not forwarded; centralized structured-log redaction covers credentials, codes, secrets, and claims; request-pipeline tests assert tokens, cookies, raw subjects, and claims are absent from audit logs | Extend centralized redaction regression tests as telemetry grows |
| Telemetry cardinality exhaustion | Prometheus labels use fixed method, route, result, reason, trigger, and status-class sets; raw paths, users, groups, token IDs, and provider errors are excluded | Review every new metric label against the bounded-label tests |
| CLI credential-profile confusion | Public metadata is strictly schema-versioned and validated; CLI discovery requires HTTPS, constrains redirects to the original origin, and keys profiles by issuer, client ID, audience, normalized scopes, and service ID | Bind stored credentials to this profile key in the credential-storage step |
| Open access | Authentication is deny-by-default; unauthenticated proxying requires an explicit development switch | Remove the switch from production examples |
| Upstream failure disclosure | Clients receive a stable, generic JSON error | Add sanitized internal failure logging |
| Open redirect | Login transactions retain only validated relative paths and callback redirects use only the consumed transaction value | Keep redirect parsing fuzz coverage |
| Session theft or forgery | Versioned AES-256-GCM snapshots contain no provider tokens; secure HTTP-only host-only cookies, strict lifetime/size bounds, current/previous key rotation, and logout clearing limit exposure | Add browser-session request-pipeline precedence coverage |
| Token substitution | The request pipeline enforces signature, issuer, audience, access-token type when available, algorithm, key compatibility, and bounded claims without credential fallback; restored browser snapshots are authenticated and reauthorized | Add browser-session precedence regression coverage |
| Ambiguous credentials | The request pipeline rejects duplicate, combined, malformed, and non-Bearer Authorization values before validation and never falls back; precedence regression tests cover browser sessions | Keep bearer precedence explicit as authentication methods evolve |
| Missing or ambiguous authorization policy | The selected default or deterministic longest-prefix route policy runs after trusted principal creation; empty policies deny, and mixed legacy/default configuration is rejected | Review every complete route allow rule and its method fallback before deployment |
| Authentication traffic exhaustion | Browser-login initiation is limited per direct peer in bounded memory; pending transactions and token/claim/group sizes are capped; unknown-key JWKS refreshes are deduplicated and rate-limited | Configure the direct peer boundary correctly and monitor denials/provider failures |
| Provider outage and key rotation | Unexpired cached JWKS continue local validation during refresh failure; expired state fails readiness and closed; current/previous session keys provide a bounded rotation overlap | Drill provider and session-key rotation before release and retain evidence |
| Release artifact substitution | Signed source tag, checksums, deterministic CycloneDX SBOM, keyless Sigstore bundles, and workflow identity bind release evidence | Verify signatures and bundles from a clean environment before deployment |

## Accepted MVP limitations

Browser sessions are stateless and cannot be individually revoked before
expiry. Rate limiting is per process and direct peer, so replicas do not share
counters and an ingress may aggregate clients; it is a defense-in-depth bound,
not a replacement for edge controls. Local JWT validation cannot provide
immediate token revocation. The development bypass remains unsafe for shared
environments.
