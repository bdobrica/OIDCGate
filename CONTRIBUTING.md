# Contributing

## Development environment

OIDCGate supports the exact Go toolchain recorded in `.go-version`. Install that
version (currently Go 1.25.12), then confirm it with `go version`. CI uses the
same file, so a toolchain update is an explicit, reviewable project change.

Install the vulnerability scanner used by CI:

```sh
go install golang.org/x/vuln/cmd/govulncheck@v1.1.4
```

No live identity provider is needed for the bootstrap test suite. Future OIDC
tests should use simulated providers by default; tests against a real Okta
tenant must be explicitly configured and must not use long-lived credentials in
pull-request workflows.

## Local workflow

Create a focused branch and keep each change self-contained. During development:

```sh
make fmt
make test
```

Before committing, run the same baseline checks required by `TODO.md`:

```sh
gofmt -w $(find cmd internal pkg -name '*.go')
go vet ./...
go test -race ./...
go build ./cmd/oidcgate ./cmd/oidcgate-cli
govulncheck ./...
```

`make verify` runs the equivalent formatting, vetting, race, build, and
vulnerability checks. Use `go run ./cmd/echo-upstream` and, in another terminal,
`go run ./cmd/oidcgate serve --config oidcgate.example.yaml` for the local proxy
smoke test. The example configuration is development-only and must not be
exposed on a shared network.

For release-sensitive changes, `make release-dry-run` additionally runs parser
fuzz smoke tests, generates and verifies the CycloneDX SBOM, records the proxy
benchmark, and validates the Helm chart. See the
[release checklist](docs/release-checklist.md) and
[compatibility policy](docs/compatibility.md).

Security-sensitive changes should include negative tests and an update to `docs/threat-model.md` when they alter a trust boundary.

Architecture decisions live in `docs/adr`. Add or supersede an ADR when a change
revises one of those decisions; do not silently rewrite an accepted decision.
