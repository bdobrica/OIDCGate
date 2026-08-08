# Kubernetes sidecar example

This example is a security baseline for placing OIDCGate and one protected HTTP
application in the same pod. Review every placeholder before applying it.

## Trust boundary

Traffic must follow `client -> TLS Ingress -> Service :80 -> OIDCGate :4180 ->
127.0.0.1:8080`. The Service and Ingress expose only OIDCGate. The application
should bind to loopback because containers in a pod share a network namespace;
a NetworkPolicy cannot distinguish between containers in that pod. The policy
also admits only port 4180 from ingress-nginx pods. Adapt its namespace and pod
selectors to your controller, and confirm that your CNI enforces NetworkPolicy.

`server.external_url` is the authoritative, browser-visible HTTPS origin. Set it
to exactly the Ingress host and register
`https://<host>/_oidcgate/callback` with Okta. OIDCGate deliberately strips
`Forwarded` and `X-Forwarded-*` headers and does not infer its public URL from
them. TLS may terminate at the Ingress, but its headers are not a trust input.

## Configure and deploy

1. Replace the image names, Okta issuer/client settings, external host, group,
   ingress class, and TLS secret in `oidcgate.yaml`. Pin deployable images by
   digest in production.
2. Remove the example Secret document and provision the same four keys from a
   secret manager, or create it without putting values in shell history:

   ```sh
   kubectl -n protected-tool create secret generic oidcgate \
     --from-file=browser-client-id=/secure/browser-client-id \
     --from-file=browser-client-secret=/secure/browser-client-secret \
     --from-file=device-client-id=/secure/device-client-id \
     --from-file=session-key-current=/secure/session-key-current
   ```

   `session-key-current` must contain a base64-encoded 32-byte random key. Keep
   the previous key during rotation so existing sessions remain readable.
3. Validate server-side and deploy:

   ```sh
   kubectl apply --dry-run=server -f deploy/kubernetes/oidcgate.yaml
   kubectl apply -f deploy/kubernetes/oidcgate.yaml
   kubectl -n protected-tool rollout status deployment/protected-tool
   ```

4. Verify that the Service has only one port targeting `http`/4180, no Ingress
   backend names the upstream port, and direct connections to pod port 8080 are
   denied from other pods. Test browser and CLI requests only through the HTTPS
   Ingress hostname.

The pod uses the restricted Pod Security profile, no service-account token,
non-root containers, dropped capabilities, read-only root filesystems, bounded
resources, health probes, and a rolling-update strategy. The five-second
`preStop` delay lets endpoints stop sending new traffic before OIDCGate receives
SIGTERM; its configured 15-second shutdown timeout fits inside the 30-second pod
grace period.

The static security checks run with `make kubernetes-validate`. If `kind` and
`kubectl` are installed, `make kubernetes-kind-test` creates a disposable cluster
and performs the live reachability checks; see `kind-test.sh` for prerequisites.
