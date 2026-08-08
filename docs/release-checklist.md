# MVP release checklist

- [ ] Tag is `vX.Y.Z`, points at reviewed source, and has a verified maintainer signature.
- [ ] `make release-dry-run` passes with the pinned Go toolchain.
- [ ] Race, fuzz-smoke, vulnerability, Helm, and Kubernetes checks are green.
- [ ] Benchmark/load evidence meets the documented targets on a named host.
- [ ] Dependency and container scans have no unresolved high/critical findings.
- [ ] CycloneDX SBOM verifies and matches the released source revision.
- [ ] Checksums, SBOM, binaries, image digest, chart, and Sigstore bundles are published.
- [ ] Image and checksum signatures are verified from a clean environment.
- [ ] Breaking configuration/protocol changes have migration notes.
- [ ] Threat model and security disclosure information were reviewed.
- [ ] Okta browser and device flows passed in a non-production environment.
- [ ] Upgrade, rollback, provider-outage, key rotation, and session rotation drills passed.
