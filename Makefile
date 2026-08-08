.PHONY: build test test-race vet fmt fmt-check vuln fuzz-smoke benchmark-report sbom sbom-verify release-dry-run verify run-echo run image image-multiarch kubernetes-validate kubernetes-kind-test helm-test helm-kind-test

VERSION ?= dev
SOURCE_DATE_EPOCH ?= 0
CREATED ?= 1970-01-01T00:00:00Z
IMAGE ?= oidcgate:$(VERSION)
SBOM ?= /tmp/oidcgate.cdx.json
BENCHMARK_REPORT ?= /tmp/oidcgate-benchmark.txt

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

fuzz-smoke:
	go test ./internal/authn -run '^$$' -fuzz FuzzTokenParserFailsClosed -fuzztime 3s
	go test ./internal/browserflow -run '^$$' -fuzz FuzzValidateReturnPath -fuzztime 3s
	go test ./internal/jwks -run '^$$' -fuzz FuzzJWKSParserIsBounded -fuzztime 3s
	go test ./internal/session -run '^$$' -fuzz FuzzSessionCookieParserFailsClosed -fuzztime 3s

benchmark-report:
	{ go version; go env GOOS GOARCH; go test ./internal/proxy -run '^$$' -bench BenchmarkProxyRequest -benchmem -count 5; } > $(BENCHMARK_REPORT)
	@echo "benchmark report: $(BENCHMARK_REPORT)"

sbom:
	go run ./internal/releasecmd -output $(SBOM)

sbom-verify: sbom
	go run ./internal/releasecmd -verify $(SBOM)

release-dry-run: fmt-check vet test-race build vuln fuzz-smoke sbom-verify benchmark-report helm-test

verify: fmt-check vet test-race build vuln

run-echo:
	go run ./cmd/echo-upstream

run:
	go run ./cmd/oidcgate serve --config oidcgate.example.yaml

image:
	docker build --provenance=false --build-arg VERSION=$(VERSION) --build-arg SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) --build-arg CREATED=$(CREATED) --tag $(IMAGE) .

image-multiarch:
	docker buildx build --provenance=false --platform linux/amd64,linux/arm64 --build-arg VERSION=$(VERSION) --build-arg SOURCE_DATE_EPOCH=$(SOURCE_DATE_EPOCH) --build-arg CREATED=$(CREATED) .

kubernetes-validate:
	go test ./deploy/kubernetes

kubernetes-kind-test: kubernetes-validate
	sh deploy/kubernetes/kind-test.sh

helm-test:
	sh charts/oidcgate/tests/template-test.sh

helm-kind-test: helm-test
	sh charts/oidcgate/tests/kind-test.sh
