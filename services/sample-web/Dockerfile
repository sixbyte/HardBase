# syntax=docker/dockerfile:1.7
# Web app example: a static-pie Go binary on the minimal OS (base-static).
# Named contexts: base = base-static image, tools = os/tools
ARG GO_IMAGE=golang:1.27-trixie

FROM ${GO_IMAGE} AS build
WORKDIR /src
COPY src/ .
# static-pie: runs in an image without libc and still gets full ASLR.
# CGO is enabled only for the external linker; netgo/osusergo avoid depending on glibc NSS.
ENV CGO_ENABLED=1 GOFLAGS=-trimpath
ARG LDFLAGS="-s -w -buildid= -linkmode=external -extldflags=-static-pie"
RUN go build -buildmode=pie -tags netgo,osusergo -ldflags="${LDFLAGS}" -o /rootfs/app/web . \
 && go build -buildmode=pie -tags netgo,osusergo -ldflags="${LDFLAGS}" -o /rootfs/app/healthcheck ./cmd/healthcheck
COPY --from=tools collect-licenses.sh /usr/local/bin/collect-licenses.sh
# Licenses of what the static binaries contain: Go and glibc
RUN collect-licenses.sh /rootfs go /usr/local/go/LICENSE /usr/local/go/PATENTS /usr/local/go/src/vendor \
 && collect-licenses.sh /rootfs glibc /usr/share/doc/libc6-dev/copyright /usr/share/doc/libgcc-*-dev/copyright

FROM base AS runtime
COPY --from=build /rootfs/ /

FROM ${GO_IMAGE} AS check
COPY --from=tools harden-check.sh /usr/local/bin/harden-check.sh
COPY --from=runtime / /target
# Allowed executables come from policy.yaml (anything else fails the build)
COPY policy.yaml /policy.yaml
RUN harden-check.sh --policy /policy.yaml /target > /hardened.txt

FROM runtime
COPY --from=check /hardened.txt /etc/hardbase/hardened
COPY policy.yaml /etc/hardbase/policy.yaml
# Read by `sentinel status`: set only after harden-check.sh passed
LABEL io.hardbase.hardened="passed"
USER 65532:65532
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD ["/app/healthcheck"]
ENTRYPOINT ["/app/web"]
