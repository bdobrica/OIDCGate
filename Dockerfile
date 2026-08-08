# syntax=docker/dockerfile:1@sha256:87999aa3d42bdc6bea60565083ee17e86d1f3339802f543c0d03998580f9cb89

ARG GO_VERSION=1.25.12
FROM --platform=$BUILDPLATFORM golang:${GO_VERSION}-bookworm@sha256:908f8ff2ec296df2f349563072c7925775cd28b50361a52ed834a8a37399b9bf AS build

ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG SOURCE_DATE_EPOCH=0
ARG CREATED=1970-01-01T00:00:00Z

WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd ./cmd
COPY internal ./internal
COPY pkg ./pkg

RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -buildvcs=false \
    -ldflags="-s -w -buildid= -X main.version=${VERSION}" \
    -o /out/oidcgate ./cmd/oidcgate && \
    touch -d "@${SOURCE_DATE_EPOCH}" /out/oidcgate

FROM scratch

ARG VERSION=dev
ARG CREATED=1970-01-01T00:00:00Z
LABEL org.opencontainers.image.title="OIDCGate" \
      org.opencontainers.image.description="OIDC authentication sidecar and reverse proxy" \
      org.opencontainers.image.source="https://github.com/bdobr/oidcgate" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.created="${CREATED}"

COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /out/oidcgate /oidcgate

USER 65532:65532
EXPOSE 4180
ENTRYPOINT ["/oidcgate"]
CMD ["serve", "--config", "/etc/oidcgate/oidcgate.yaml"]
HEALTHCHECK --interval=10s --timeout=3s --start-period=5s --retries=3 CMD ["/oidcgate", "healthcheck"]
