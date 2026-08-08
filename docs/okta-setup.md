# Okta setup

Use a dedicated custom authorization server and two Okta application
integrations. Do not use an ID token as a bearer access token.

1. Create an OIDC web application for browser login. Enable Authorization Code,
   require PKCE, and register exactly
   `https://<external-host>/_oidcgate/callback`. Record its client ID and secret.
2. Create a Native Application for the CLI. Enable Device Authorization and
   record its public client ID; it must not have a client secret.
3. On the authorization server, set the access-token audience to the chart's
   `oidcgateConfig.oidc.audience`. Add the `oidcgate.access` scope and a `groups`
   claim to both ID and access tokens. Restrict the claim to the groups actually
   used by policy to keep tokens and sessions bounded.
4. Create access policies that permit the web client to request `openid`,
   `profile`, `email`, and `groups`, and the device client to request those plus
   `offline_access` and `oidcgate.access`. Assign only intended users/groups.
5. Set `issuer` to the authorization-server issuer (commonly
   `https://<org>.okta.com/oauth2/default`), not the organization URL. Confirm
   its discovery document and JWKS endpoint are reachable from the pod.

Store client IDs and the browser secret in the Kubernetes Secret. Treat client
secrets, session keys, authorization codes, tokens, and cookies as credentials;
never put them in Helm values, Git, logs, or support bundles.

After deployment, use `oidcgate-cli discover https://<external-host>` and a
browser login to validate both clients. A callback mismatch generally means the
Okta redirect URI and `server.external_url` differ byte-for-byte.
