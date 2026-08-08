# Operations

Monitor readiness, authentication/authorization denial rates, upstream latency
and errors, JWKS refresh failures, restarts, and rollout availability. Logs are
structured and sanitized, but access should still be restricted as security
telemetry.

Alerts should cover sustained readiness failure, discovery/JWKS failure,
unexpected authentication spikes, upstream 5xx errors, and replicas below the
desired count. During an identity-provider incident, do not enable the
development authentication bypass; preserve existing evidence and fail closed.

For planned Okta signing-key rotation, no action should be needed: OIDCGate
refreshes bounded JWKS state. Watch refresh error metrics and readiness. Rotate
browser secrets through the external Secret mechanism, restart the deployment,
and revoke the old secret after validation. See `docs/kubernetes.md` for Helm
upgrade and session-key procedures.

Incident response: capture chart/image versions, sanitized events and metrics,
provider status, and rollout history; revoke exposed credentials; then restore
with a reviewed release. Never collect tokens, cookies, authorization codes,
session keys, or client secrets in diagnostics.
