# syntax=docker/dockerfile:1.7
# SecureOS sentinel: monitoring agent that sends detections and container start/stop logs to stdout / syslog / SIEM (webhook).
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

FROM base AS runtime
COPY --from=build /rootfs/ /

FROM ${GO_IMAGE} AS check
COPY --from=tools harden-check.sh /usr/local/bin/harden-check.sh
COPY --from=runtime / /target
RUN harden-check.sh /target /app/sentinel > /hardened.txt

FROM runtime
COPY --from=check /hardened.txt /etc/secureos/hardened
# Read by `sentinel status`; keep the list in sync with harden-check.sh above
LABEL io.secureos.hardened="passed" \
      io.secureos.allowed-executables="/app/sentinel"
USER 65532:65532
EXPOSE 2801
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD ["/app/sentinel", "healthcheck"]
ENTRYPOINT ["/app/sentinel"]
CMD ["run"]
