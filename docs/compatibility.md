# Release and compatibility policy

OIDCGate uses semantic versions for published releases. Before v1.0, configuration
and the public service-metadata schema may change, but every breaking change must
be identified in release notes with a migration example. Unknown configuration
fields remain errors, and authorization meaning is never changed silently.

Patch releases preserve configuration and protocol behavior. Minor pre-1.0
releases may remove deprecated fields only after at least one minor release of
warning. The metadata `version` field is the negotiation boundary for CLI/server
compatibility; clients must reject versions they do not understand.

Session cookies are versioned but are not promised to survive a breaking minor
release. Operators should expect users to authenticate again. During ordinary
key rotation, deploy the new key first and the previous key second, wait one
maximum session lifetime, then remove the previous key.

Release artifacts cover Linux amd64/arm64 servers and CLIs, macOS amd64/arm64
CLIs, Windows amd64 CLI, a multi-architecture image, Helm chart, checksums,
CycloneDX SBOM, and Sigstore bundles. Verify bundles with `cosign verify-blob`.
