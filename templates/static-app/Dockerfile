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

# 2) runtime: minimal OS + build output only
FROM base AS runtime
COPY --from=build /rootfs/ /

# 3) hardening check: list the allowed executables (anything else fails the build)
FROM ${BUILD_IMAGE} AS check
COPY --from=tools harden-check.sh /usr/local/bin/harden-check.sh
COPY --from=runtime / /target
# TODO: list your executables
RUN harden-check.sh /target /app/server > /hardened.txt

# 4) final image
FROM runtime
COPY --from=check /hardened.txt /etc/secureos/hardened
# Read by `sentinel status`; keep the list in sync with harden-check.sh above
LABEL io.secureos.hardened="passed" \
      io.secureos.allowed-executables="/app/server"
USER 65532:65532
# TODO
EXPOSE 8080
# TODO
ENTRYPOINT ["/app/server"]
