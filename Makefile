.PHONY: build test test-race vet fmt fmt-check vuln verify run-echo run

build:
	go build ./cmd/oidcgate ./cmd/oidcgate-cli

test:
	go test ./...

test-race:
	go test -race ./...

vet:
	go vet ./...

fmt:
	gofmt -w $$(find cmd internal pkg -name '*.go')

fmt-check:
	test -z "$$(gofmt -l $$(find cmd internal pkg -name '*.go'))"

vuln:
	govulncheck ./...

verify: fmt-check vet test-race build vuln

run-echo:
	go run ./cmd/echo-upstream

run:
	go run ./cmd/oidcgate serve --config oidcgate.example.yaml
