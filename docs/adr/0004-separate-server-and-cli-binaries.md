# ADR 0004: Separate server and CLI binaries

- Status: Accepted
- Date: 2026-07-22

## Context

The proxy and end-user CLI have different deployment environments, privileges,
dependencies, and release consumers. A single binary would simplify naming but
ship server-only code to workstations and credential-store/client code into the
server image.

## Decision

Ship `oidcgate` as the server and administrative configuration command, and
`oidcgate-cli` as the end-user device-flow client. Shared wire types may live in
small stable packages, but server and client dependency graphs remain separated
where practical.

## Consequences

Releases contain two artifacts and documentation must identify the correct one.
Each artifact is smaller in responsibility, server containers avoid desktop
credential-store dependencies, and CLI installation does not expose server
configuration surfaces.
