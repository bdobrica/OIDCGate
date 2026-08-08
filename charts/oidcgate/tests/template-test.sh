#!/bin/sh
set -eu

helm_bin=${HELM:-helm}
temporary_dir=$(mktemp -d)
trap 'rm -rf "$temporary_dir"' EXIT INT TERM

"$helm_bin" lint charts/oidcgate
"$helm_bin" template default charts/oidcgate --namespace protected-tool >"$temporary_dir/default.yaml"

grep -q 'kind: Deployment' "$temporary_dir/default.yaml"
grep -q 'kind: PodDisruptionBudget' "$temporary_dir/default.yaml"
grep -q 'replicas: 2' "$temporary_dir/default.yaml"
grep -q 'automountServiceAccountToken: false' "$temporary_dir/default.yaml"
grep -q 'readOnlyRootFilesystem: true' "$temporary_dir/default.yaml"
grep -q 'maxUnavailable: 0' "$temporary_dir/default.yaml"
grep -q 'checksum/config:' "$temporary_dir/default.yaml"
grep -q 'port: 80' "$temporary_dir/default.yaml"
grep -q 'targetPort: http' "$temporary_dir/default.yaml"
grep -q 'port: 4180' "$temporary_dir/default.yaml"
grep -q 'prometheus.io/path: /_oidcgate/metrics' "$temporary_dir/default.yaml"
! grep -q 'kind: Secret' "$temporary_dir/default.yaml"
! grep -q 'kind: ServiceMonitor' "$temporary_dir/default.yaml"

"$helm_bin" template options charts/oidcgate --namespace protected-tool \
  --set ingress.enabled=false \
  --set networkPolicy.enabled=false \
  --set metrics.annotations.enabled=false \
  --set metrics.serviceMonitor.enabled=true >"$temporary_dir/options.yaml"
grep -q 'kind: ServiceMonitor' "$temporary_dir/options.yaml"
grep -q 'path: /_oidcgate/metrics' "$temporary_dir/options.yaml"
! grep -q 'kind: Ingress' "$temporary_dir/options.yaml"
! grep -q 'kind: NetworkPolicy' "$temporary_dir/options.yaml"

if "$helm_bin" template invalid charts/oidcgate --set unsupported=true >"$temporary_dir/invalid.yaml" 2>/dev/null; then
  echo 'values schema accepted an unknown field' >&2
  exit 1
fi

echo 'Helm lint, schema, defaults, supported options, and rendered resource checks passed.'
