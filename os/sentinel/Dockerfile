# syntax=docker/dockerfile:1.7
# HardBase sentinel: monitoring agent that sends detections and container start/stop logs to stdout / syslog / SIEM (webhook).
# It runs on the minimal OS (base-static) itself, as non-root with a read-only root.
# Named contexts: base = base-static image, tools = os/tools
ARG GO_IMAGE=golang:1.27-trixie

FROM ${GO_IMAGE} AS build
WORKDIR /src
COPY src/ .
ENV CGO_ENABLED=1 GOFLAGS=-trimpath
ARG LDFLAGS="-s -w -buildid= -linkmode=external -extldflags=-static-pie"
RUN go vet ./... \
 && go build -buildmode=pie -tags netgo,osusergo -ldflags="${LDFLAGS}" -o /rootfs/app/sentinel .
COPY --from=tools collect-licenses.sh /usr/local/bin/collect-licenses.sh
# Licenses of what the static binary contains: Go, glibc and the vendored modules
RUN collect-licenses.sh /rootfs go /usr/local/go/LICENSE /usr/local/go/PATENTS /usr/local/go/src/vendor \
 && collect-licenses.sh /rootfs glibc /usr/share/doc/libc6-dev/copyright /usr/share/doc/libgcc-*-dev/copyright \
 && collect-licenses.sh /rootfs go-modules /src/vendor
# Mount point for the compiled policies (a new named volume inherits this owner)
RUN mkdir -p /rootfs/etc/hardbase/policies && chown 65532:65532 /rootfs/etc/hardbase/policies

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
EXPOSE 2801
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD ["/app/sentinel", "healthcheck"]
ENTRYPOINT ["/app/sentinel"]
CMD ["run"]
