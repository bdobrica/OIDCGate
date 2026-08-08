#!/bin/sh
set -eu

for command in docker kind kubectl curl; do
  command -v "$command" >/dev/null 2>&1 || {
    echo "required command not found: $command" >&2
    exit 1
  }
done

cluster=oidcgate-kubernetes-test
cleanup() {
  test -z "${forward_pid:-}" || kill "$forward_pid" 2>/dev/null || true
  kind delete cluster --name "$cluster" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

kind create cluster --name "$cluster" --wait 60s
docker build -t oidcgate-kind:test .
docker build -f deploy/kubernetes/kind/Dockerfile -t oidcgate-kind-echo:test .
kind load docker-image --name "$cluster" oidcgate-kind:test oidcgate-kind-echo:test
kubectl apply --dry-run=client -f deploy/kubernetes/oidcgate.yaml >/dev/null
kubectl apply -f deploy/kubernetes/kind/workload.yaml >/dev/null
kubectl -n oidcgate-kind-test rollout status deployment/protected-tool --timeout=90s

ports=$(kubectl -n oidcgate-kind-test get service protected-tool -o jsonpath='{range .spec.ports[*]}{.port}:{.targetPort}{"\n"}{end}')
test "$ports" = "80:http" || {
  echo "upstream is exposed by Service: $ports" >&2
  exit 1
}
backend=$(kubectl -n oidcgate-kind-test get ingress protected-tool -o jsonpath='{.spec.rules[0].http.paths[0].backend.service.name}:{.spec.rules[0].http.paths[0].backend.service.port.name}')
test "$backend" = "protected-tool:http" || {
  echo "Ingress bypasses OIDCGate: $backend" >&2
  exit 1
}

kubectl -n oidcgate-kind-test port-forward service/protected-tool 18418:80 >/tmp/oidcgate-kind-port-forward.log 2>&1 &
forward_pid=$!
i=0
until curl --fail --silent http://127.0.0.1:18418/_oidcgate/health/ready >/dev/null; do
  i=$((i + 1))
  test "$i" -lt 30 || {
    cat /tmp/oidcgate-kind-port-forward.log >&2
    exit 1
  }
  sleep 1
done
curl --fail --silent http://127.0.0.1:18418/browser-check | grep '"path":"/browser-check"' >/dev/null
curl --fail --silent -H 'Accept: application/json' http://127.0.0.1:18418/cli-check | grep '"path":"/cli-check"' >/dev/null
echo "Kind check passed: Service and Ingress expose only OIDCGate; browser and CLI-style requests reached the loopback upstream through the gate."
