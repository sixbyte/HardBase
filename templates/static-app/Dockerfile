# syntax=docker/dockerfile:1.7
# Template: apps that can be linked statically (Go / Rust / C ...) -> base-static.
# Copy to services/<name>/Dockerfile and fill in every TODO.
# Named contexts: base = base-static image, tools = os/tools
# TODO: build image for your language
ARG BUILD_IMAGE=golang:1.27-trixie

# 1) build: install and compile freely (nothing here ends up in the final image)
FROM ${BUILD_IMAGE} AS build
WORKDIR /src
COPY src/ .
# TODO: build and put the output under /rootfs at its runtime path
RUN CGO_ENABLED=1 go build -trimpath -buildmode=pie -tags netgo,osusergo \
      -ldflags='-s -w -linkmode=external -extldflags=-static-pie' -o /rootfs/app/server .
COPY --from=tools collect-licenses.sh /usr/local/bin/collect-licenses.sh
# Licenses of what the static binary contains: Go and glibc.
# TODO: add your dependencies, e.g. after `go mod vendor`: collect-licenses.sh /rootfs go-modules /src/vendor
RUN collect-licenses.sh /rootfs go /usr/local/go/LICENSE /usr/local/go/PATENTS /usr/local/go/src/vendor \
 && collect-licenses.sh /rootfs glibc /usr/share/doc/libc6-dev/copyright /usr/share/doc/libgcc-*-dev/copyright

# 2) runtime: minimal OS + build output only
FROM base AS runtime
COPY --from=build /rootfs/ /

# 3) hardening check against policy.yaml
FROM ${BUILD_IMAGE} AS check
COPY --from=tools harden-check.sh /usr/local/bin/harden-check.sh
COPY --from=runtime / /target
# Allowed executables come from policy.yaml (anything else fails the build)
COPY policy.yaml /policy.yaml
RUN harden-check.sh --policy /policy.yaml /target > /hardened.txt

# 4) final image
FROM runtime
COPY --from=check /hardened.txt /etc/hardbase/hardened
COPY policy.yaml /etc/hardbase/policy.yaml
# Read by `sentinel status`: set only after harden-check.sh passed
LABEL io.hardbase.hardened="passed"
USER 65532:65532
# TODO
EXPOSE 8080
# TODO
ENTRYPOINT ["/app/server"]
