# syntax=docker/dockerfile:1.7
# Web サービスの例: 静的PIEバイナリを base-static に載せる。
ARG GO_IMAGE=golang:1.25-trixie
ARG BASE_IMAGE=ghcr.io/OWNER/secureos/base-static:latest
FROM ${GO_IMAGE} AS build
WORKDIR /src
COPY src/ .
# static-pie: libc 無しのイメージで動き、かつ ASLR が効くバイナリにする。
# CGO を外部リンカ用にだけ有効化し、netgo/osusergo で glibc の NSS には依存させない。
ENV CGO_ENABLED=1 GOFLAGS=-trimpath
ARG LDFLAGS="-s -w -buildid= -linkmode=external -extldflags=-static-pie"
RUN go build -buildmode=pie -tags netgo,osusergo -ldflags="${LDFLAGS}" -o /out/web . \
 && go build -buildmode=pie -tags netgo,osusergo -ldflags="${LDFLAGS}" -o /out/healthcheck ./cmd/healthcheck

FROM ${BASE_IMAGE}
COPY --from=build /out/web /out/healthcheck /app/
USER 65532:65532
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD ["/app/healthcheck"]
ENTRYPOINT ["/app/web"]
