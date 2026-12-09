# shieldd: one static binary, no shell, non-root. Build context is the repo root.
FROM golang:1.27-alpine@sha256:cf2fc05a29c7c40e7e14c6528ed5ca016d2b82daa1104c8004d9679589c7ed4d AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOOS=linux GOFLAGS=-mod=readonly

# go.work lists every module, so each directory must exist; only server is built.
COPY go.work go.work.sum ./
COPY agent/go.mod ./agent/
COPY tools/ransim/go.mod ./tools/ransim/
COPY contracts/gen/go ./contracts/gen/go
COPY contracts/policyguard ./contracts/policyguard
COPY server ./server

WORKDIR /src/server
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath -ldflags="-s -w -buildid=" -o /out/shieldd ./cmd/shieldd

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/shieldd /shieldd
USER 65532:65532
ENTRYPOINT ["/shieldd"]
