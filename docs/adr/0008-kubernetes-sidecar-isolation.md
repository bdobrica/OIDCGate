# ADR 0008: Kubernetes sidecar isolation for a single upstream

- Status: Accepted
- Date: 2026-08-08

## Context

An authentication proxy protects an application only when clients cannot reach
the application around it. Supporting multiple independently reachable
upstreams would also expand routing and policy complexity beyond the initial
deployment model.

## Decision

Deploy OIDCGate and one protected HTTP application in the same Kubernetes pod.
The application binds to loopback when practical, the Service and Ingress expose
only OIDCGate, and NetworkPolicy provides an additional boundary. OIDCGate has a
single configured upstream and is the only component that creates trusted
identity headers.

Multiple upstreams or externally reachable protected applications are outside
this decision and require a new ADR defining their trust and routing boundaries.

## Consequences

The trust boundary is simple and independently testable, and the protected
application does not need native OIDC support. The proxy and application share
pod lifecycle and scaling. Operators must preserve loopback binding and service
port isolation or authentication can be bypassed.
