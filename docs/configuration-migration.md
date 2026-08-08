# Authorization configuration migration

The original flat authorization policy remains compatible and keeps exactly
the same default-policy behavior:

```yaml
authorization:
  required_scopes: [oidcgate.access]
  allowed_groups: [engineering]
  group_claim: groups
  group_match: any
```

Before adding route policies, move the allow rules under `default`. Keep
`group_claim` at the authorization level because it controls principal
normalization for every policy:

```yaml
authorization:
  group_claim: groups
  default:
    required_scopes: [oidcgate.access]
    allowed_groups: [engineering]
    group_match: any
  routes:
    - path_prefix: /admin/
      methods: [GET, POST]
      required_scopes: [oidcgate.admin]
      allowed_groups: [platform-admins]
      group_match: any
```

Do not configure flat `required_scopes`, `allowed_groups`, or `group_match`
together with `default`; startup rejects that ambiguous combination. Route
policies replace rather than extend the default policy. Each route must
therefore contain its complete allow rule, and an empty selected policy denies
access.

Routes use literal, case-sensitive prefixes of the escaped request path.
OIDCGate chooses the longest path prefix that also matches the request method;
declaration order wins a same-length tie. An omitted or empty `methods` list
matches every method. If no route matches both dimensions, `default` applies.

For Helm deployments, migrate `oidcgateConfig.authorization.requiredScopes`,
`allowedGroups`, and `groupMatch` into
`oidcgateConfig.authorization.default`, then add the required `routes` list.
