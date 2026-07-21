# Contributing

The project is in bootstrap. Before submitting a change, run:

```sh
gofmt -w $(find cmd internal pkg -name '*.go')
go vet ./...
go test -race ./...
go build ./cmd/oidcgate ./cmd/oidcgate-cli
```

Security-sensitive changes should include negative tests and an update to `docs/threat-model.md` when they alter a trust boundary.
