# syntax=docker/dockerfile:1
FROM golang:1.25.12-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd/echo-upstream ./cmd/echo-upstream
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o /echo-upstream ./cmd/echo-upstream

FROM scratch
COPY --from=build /echo-upstream /echo-upstream
USER 65532:65532
ENTRYPOINT ["/echo-upstream"]
