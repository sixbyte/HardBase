# syntax=docker/dockerfile:1.7
# The attack demo (see compose.yaml): the same program in an ordinary image and in a HardBase image.
# Never published. Named contexts: base = base-static image, tools = os/tools
ARG GO_IMAGE=golang:1.27-trixie

FROM ${GO_IMAGE} AS build
WORKDIR /src
COPY src/ .
RUN CGO_ENABLED=1 go build -trimpath -buildmode=pie -tags netgo,osusergo \
      -ldflags='-s -w -linkmode=external -extldflags=-static-pie' -o /rootfs/app/app .
COPY --from=tools collect-licenses.sh /usr/local/bin/collect-licenses.sh
RUN collect-licenses.sh /rootfs go /usr/local/go/LICENSE /usr/local/go/PATENTS /usr/local/go/src/vendor \
 && collect-licenses.sh /rootfs glibc /usr/share/doc/libc6-dev/copyright /usr/share/doc/libgcc-*-dev/copyright

# An ordinary image: the app on Debian
FROM debian:trixie-slim AS ordinary
COPY --from=build /rootfs/app/app /app/app
ENTRYPOINT ["/app/app"]

# The HardBase image, with the usual stages of templates/static-app
FROM base AS runtime
COPY --from=build /rootfs/ /

FROM ${GO_IMAGE} AS check
COPY --from=tools harden-check.sh /usr/local/bin/harden-check.sh
COPY --from=runtime / /target
COPY policy.yaml /policy.yaml
RUN harden-check.sh --policy /policy.yaml /target > /hardened.txt

FROM runtime AS hardbase
COPY --from=check /hardened.txt /etc/hardbase/hardened
COPY policy.yaml /etc/hardbase/policy.yaml
LABEL io.hardbase.hardened="passed"
USER 65532:65532
ENTRYPOINT ["/app/app"]
