# syntax=docker/dockerfile:1.7
# Web アプリの例: static-pie の Go バイナリを最小OS(base-static)に載せる。
# 名前付きコンテキスト: base = base-static イメージ, tools = images/tools
ARG GO_IMAGE=golang:1.25-trixie

FROM ${GO_IMAGE} AS build
WORKDIR /src
COPY src/ .
# static-pie: libc 無しのイメージで動き、かつ ASLR が効くバイナリにする。
# CGO は外部リンカのためだけに有効化し、netgo/osusergo で glibc の NSS には依存させない。
ENV CGO_ENABLED=1 GOFLAGS=-trimpath
ARG LDFLAGS="-s -w -buildid= -linkmode=external -extldflags=-static-pie"
RUN go build -buildmode=pie -tags netgo,osusergo -ldflags="${LDFLAGS}" -o /rootfs/app/web . \
 && go build -buildmode=pie -tags netgo,osusergo -ldflags="${LDFLAGS}" -o /rootfs/app/healthcheck ./cmd/healthcheck

FROM base AS runtime
COPY --from=build /rootfs/ /

FROM ${GO_IMAGE} AS check
COPY --from=tools harden-check.sh /usr/local/bin/harden-check.sh
COPY --from=runtime / /target
RUN harden-check.sh /target /app/web /app/healthcheck > /hardened.txt

FROM runtime
COPY --from=check /hardened.txt /etc/secureos/hardened
USER 65532:65532
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD ["/app/healthcheck"]
ENTRYPOINT ["/app/web"]
