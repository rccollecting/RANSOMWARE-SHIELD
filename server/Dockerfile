# shieldd (plano de control). El contexto es la RAÍZ del repo porque el
# módulo usa contracts/ por replace:
#
#   docker build -f server/Dockerfile -t ransomware-shield/shieldd:local .
#
# syntax=docker/dockerfile:1

FROM golang:1.27-alpine AS build
WORKDIR /src
ENV CGO_ENABLED=0 GOWORK=off GOFLAGS=-trimpath
# Primero los go.mod: la descarga de dependencias queda en caché.
COPY contracts/gen/go/go.mod contracts/gen/go/
COPY contracts/policyguard/go.mod contracts/policyguard/
COPY server/go.mod server/go.sum server/
RUN cd server && go mod download
COPY contracts/gen/go/ contracts/gen/go/
COPY contracts/policyguard/ contracts/policyguard/
COPY server/ server/
ARG VERSION=dev
RUN cd server && go build -ldflags "-s -w -X main.version=${VERSION}" -o /out/shieldd ./cmd/shieldd

# Imagen final: sin shell ni gestor de paquetes, usuario sin privilegios (65532).
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/shieldd /usr/local/bin/shieldd
USER 65532:65532
EXPOSE 8080 8081
ENTRYPOINT ["/usr/local/bin/shieldd"]
CMD ["all"]
HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=5 \
  CMD ["/usr/local/bin/shieldd", "healthcheck", "-q"]
