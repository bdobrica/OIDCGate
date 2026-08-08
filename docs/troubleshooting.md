# Troubleshooting

| Symptom | Check | Safe action |
| --- | --- | --- |
| Pod is not ready | Discovery/JWKS reachability, issuer URL, DNS and egress | Correct network or issuer; do not bypass authentication |
| Browser callback error | Exact external URL and Okta redirect URI, TLS host, client ID | Make origins match exactly and retry a new login |
| CLI receives `401` | Discovery metadata, device client policy, audience and scope | Re-authenticate; inspect sanitized error code |
| Valid user receives `403` | `oidcgate.access`, group claim/value and match mode | Correct Okta claims or explicit authorization policy |
| Upstream is reachable directly | Service/Ingress target and application bind address | Remove exposed upstream ports and bind it to loopback |
| Helm rejects values | Misspelled/removed field or invalid secure constraint | Compare against the chart version's `values.yaml` and migration notes |
| Upgrade stalls | Readiness logs, provider access, image pull and resources | Fix the cause or `helm rollback`; do not force traffic to unready pods |
| Metrics absent | Service annotations or ServiceMonitor CRD/selectors | Enable exactly one supported discovery method and verify Prometheus policy |

Start with `kubectl describe pod`, sanitized container logs, `helm status`, and
`helm history`. Never paste Secret objects, tokens, cookies, or raw identity
claims into issues.
