.PHONY: build test vet fmt run-echo run

build:
	go build ./cmd/oidcgate ./cmd/oidcgate-cli

test:
	go test ./...

vet:
	go vet ./...

fmt:
	gofmt -w $$(find cmd internal pkg -name '*.go')

run-echo:
	go run ./cmd/echo-upstream

run:
	go run ./cmd/oidcgate serve --config oidcgate.example.yaml
