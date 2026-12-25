# syntax=docker/dockerfile:1.7
# Template: dynamically linked apps or existing software (official images / apt packages) -> base-glibc.
# services/nginx, services/postgres and services/redis are built this way; use them as references.
# Copy to services/<name>/Dockerfile and fill in every TODO.
# Named contexts: base = base-glibc image, tools = os/tools
# TODO: an official image (e.g. nginx:stable-trixie; prefer a tag that keeps getting fixes) or plain Debian
ARG SRC_IMAGE=debian:trixie-slim

# 1) build: apt install or compile freely, then gather what is needed into /rootfs with collect.sh
FROM ${SRC_IMAGE} AS build
# Take the latest Debian (and upstream apt) fixes on every build, even when the official image lags behind.
# APT_UPGRADE=0: for builds without apt access; uses the packages already in the official image.
ARG APT_UPGRADE=1
RUN if [ "$APT_UPGRADE" = "1" ]; then \
      apt-get update && DEBIAN_FRONTEND=noninteractive apt-get -y upgrade && rm -rf /var/lib/apt/lists/*; fi
COPY --from=tools collect.sh /usr/local/bin/collect.sh
# TODO: apt-get install -y --no-install-recommends <packages>, if needed
# TODO: list executables plus config / data files (their .so dependencies are copied automatically)
RUN collect.sh /rootfs /usr/sbin/TODO-server /etc/TODO
# TODO: software that is not a Debian package: record it for the vulnerability scan and copy its
# license with collect-licenses.sh (see services/redis)
# TODO: create directories that must be writable and give them to the runtime user
RUN mkdir -p /rootfs/data && chown 65532:65532 /rootfs/data
# COPY app.conf /rootfs/etc/TODO/app.conf

# 2) runtime
FROM base AS runtime
COPY --from=build /rootfs/ /

# 3) hardening check (runs in an image that has a shell)
FROM ${SRC_IMAGE} AS check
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
# TODO: to keep an existing software's UID, also ship a matching /etc/passwd (see services/postgres/prepare.sh)
USER 65532:65532
# TODO
EXPOSE 8080
# TODO: run in the foreground
ENTRYPOINT ["/usr/sbin/TODO-server"]
