# OIDCGate Helm chart

This chart deploys OIDCGate and one protected application in the same pod. The
Service always targets only OIDCGate; the application must listen on
`127.0.0.1:<application.port>` so it cannot be reached around the gate.

## Install

Create a values file containing the non-secret settings shown in `values.yaml`,
provision the four-key Secret described in `docs/kubernetes.md`, then run:

```sh
helm lint charts/oidcgate -f production-values.yaml
helm upgrade --install protected-tool charts/oidcgate \
  --namespace protected-tool --create-namespace \
  -f production-values.yaml --wait
```

The chart uses semantic chart versions independently of the OIDCGate image
version. An empty `image.tag` uses `appVersion`; production installations should
pin both containers by digest. Unknown values are rejected. Configuration
changes alter the pod-template checksum and trigger a safe rolling update.

Authorization values use `authorization.default` plus an ordered `routes`
list. Routes are complete policies selected by longest matching path prefix,
then declaration order, and optionally by exact HTTP method. See the repository
[migration guide](../../docs/configuration-migration.md) when moving from the
legacy flat server configuration.

Secrets are not managed by Helm by default, avoiding credentials in release
history. `secret.create` exists for disposable development environments only.
See `docs/kubernetes.md` for all operational assumptions, upgrades, rollback,
metrics, and verification.
