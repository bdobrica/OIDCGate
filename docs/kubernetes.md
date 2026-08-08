# Kubernetes and Helm operations

## Trust boundary

The only supported path is `client -> TLS Ingress -> Service -> OIDCGate :4180
-> application on 127.0.0.1`. The Service and Ingress emitted by the chart have
one named `http` port and never expose the application port. Containers share a
pod network namespace, so NetworkPolicy cannot isolate the application from
OIDCGate; the application itself must bind to loopback.

Set `oidcgateConfig.server.externalURL` to the exact HTTPS Ingress origin.
OIDCGate strips forwarded headers and does not use them to establish its public
origin. Adapt the NetworkPolicy selectors to the actual ingress controller and
verify that the cluster CNI enforces policies.

## Secret provisioning

The default `secret.existingSecret: oidcgate` expects these keys:

- `browser-client-id`
- `browser-client-secret`
- `device-client-id`
- `session-key-current` (a base64-encoded 32-byte value)

Provision it through your secret controller, or from protected files:

```sh
kubectl -n protected-tool create secret generic oidcgate \
  --from-file=browser-client-id=/secure/browser-client-id \
  --from-file=browser-client-secret=/secure/browser-client-secret \
  --from-file=device-client-id=/secure/device-client-id \
  --from-file=session-key-current=/secure/session-key-current
```

Do not use `--set` for secrets: Helm stores release values in the cluster.

## Install and verify

Copy `charts/oidcgate/values.yaml` to a private production values file. Set the
two images, external URL, host, TLS secret, issuer, audience, service ID, scopes,
groups, and ingress selectors. Pin images by digest and retain the restricted
security contexts and resource bounds.

```sh
helm lint charts/oidcgate -f production-values.yaml
kubectl create namespace protected-tool --dry-run=client -o yaml | kubectl apply -f -
kubectl label namespace protected-tool pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/audit=restricted pod-security.kubernetes.io/warn=restricted
helm template protected-tool charts/oidcgate -n protected-tool \
  -f production-values.yaml | kubectl apply --dry-run=server -f -
helm upgrade --install protected-tool charts/oidcgate \
  -n protected-tool -f production-values.yaml --wait
kubectl -n protected-tool rollout status deployment/protected-tool-oidcgate
```

Confirm the Service exposes only `80:http`, the Ingress backend names that port,
the pod passes Restricted Pod Security, and port 8080 cannot be reached from
another pod. Test browser and CLI flows through the public HTTPS host.

## Upgrades and rollback

Read release notes and compare `helm diff` or rendered manifests before every
upgrade. The values schema rejects unknown fields. Chart configuration changes
trigger a rollout through a checksum annotation; `maxUnavailable: 0`, the
PodDisruptionBudget, pre-stop delay, and shutdown grace period preserve
availability and in-flight requests. Keep at least two replicas in production.

Rotate session keys by first deploying a configuration that can read both the
new and previous key, waiting at least one session lifetime, and only then
removing the old key. The current chart's Secret interface exposes one key, so a
multi-key rotation requires managing the rendered config outside this chart
until that interface is added. Roll back application/chart changes with
`helm rollback protected-tool <revision> --wait`; do not roll back a revoked
credential or security fix without incident-owner approval.

## Metrics

Prometheus scrape annotations are enabled on the Service by default and point to
`/_oidcgate/metrics`. With Prometheus Operator CRDs installed, disable those
annotations if desired and enable `metrics.serviceMonitor.enabled`. Restrict
metrics reachability with cluster policy; labels are bounded and contain no raw
subjects or tokens.
