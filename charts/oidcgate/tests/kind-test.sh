#!/bin/sh
set -eu

for command in docker kind kubectl helm curl jq; do
  command -v "$command" >/dev/null 2>&1 || { echo "required command not found: $command" >&2; exit 1; }
done

cluster=oidcgate-helm-test
cleanup() {
  test -z "${forward_pid:-}" || kill "$forward_pid" 2>/dev/null || true
  kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

kind create cluster --name "$cluster" --wait 60s
docker build -t oidcgate-kind:test .
docker build -f deploy/kubernetes/kind/Dockerfile -t oidcgate-kind-echo:test .
kind load docker-image --name "$cluster" oidcgate-kind:test oidcgate-kind-echo:test

helm install protected-tool charts/oidcgate --namespace oidcgate-helm-test --create-namespace -f charts/oidcgate/tests/kind-values.yaml --wait --timeout 90s
test "$(kubectl -n oidcgate-helm-test get service protected-tool-oidcgate -o jsonpath='{.spec.ports[0].port}:{.spec.ports[0].targetPort}')" = '80:http'

helm upgrade protected-tool charts/oidcgate --namespace oidcgate-helm-test -f charts/oidcgate/tests/kind-values.yaml --set oidcgateConfig.upstream.maxRequestBodyBytes=1048576 --wait --timeout 90s
test "$(helm history protected-tool -n oidcgate-helm-test -o json | jq 'length')" = 2
kubectl -n oidcgate-helm-test rollout status deployment/protected-tool-oidcgate --timeout=90s

kubectl -n oidcgate-helm-test port-forward service/protected-tool-oidcgate 18419:80 >/tmp/oidcgate-helm-port-forward.log 2>&1 &
forward_pid=$!
i=0
until curl --fail --silent http://127.0.0.1:18419/_oidcgate/health/ready >/dev/null; do
  i=$((i + 1)); test "$i" -lt 30 || { cat /tmp/oidcgate-helm-port-forward.log >&2; exit 1; }; sleep 1
done
curl --fail --silent http://127.0.0.1:18419/upgrade-check | grep '"path":"/upgrade-check"' >/dev/null
echo 'Helm Kind install and upgrade check passed.'
