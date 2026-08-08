# ADR 0009: Deterministic route authorization policies

- Status: Accepted
- Date: 2026-08-08

## Context

A single global scope/group policy is insufficient when administrative and
read-only paths need different privileges. Overlapping prefixes and method
constraints must resolve predictably, and partial route configuration must not
accidentally inherit an allow rule.

## Decision

Authorization has one default policy and an ordered list of route policies.
Routes match literal, case-sensitive prefixes of the escaped request path and
optionally exact HTTP methods. The longest matching prefix wins; declaration
order breaks equal-length ties. If no route matches both path and method, the
default applies.

Every route is a complete replacement policy, not an overlay on the default.
An empty selected policy denies access. The legacy flat policy remains a
compatibility alias for the default, but mixing both forms is rejected.

## Consequences

Policy selection is deterministic and inexpensive, and missing allow rules fail
closed. Operators must repeat shared requirements in each route and review
declaration order for same-length overlaps. Exact-path, regular-expression,
explicit deny, or external-policy semantics require separate decisions.
