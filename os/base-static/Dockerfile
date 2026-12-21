# syntax=docker/dockerfile:1.7
# SecureOS base-static: for statically linked binaries only. No shell, libc or package manager.
# BUILDER_IMAGE can be any Debian trixie based image (missing packages are installed with apt).
ARG BUILDER_IMAGE=debian:trixie-slim
FROM ${BUILDER_IMAGE} AS build
# APT_UPGRADE=1 (default): pull security updates with apt on every build, so scheduled rebuilds pick up fixes.
# APT_UPGRADE=0: for builds without apt access; uses the packages already in the builder image.
ARG APT_UPGRADE=1
RUN if [ "$APT_UPGRADE" = "1" ]; then \
      apt-get update && apt-get -y upgrade \
      && apt-get install -y --no-install-recommends ca-certificates tzdata \
      && rm -rf /var/lib/apt/lists/*; \
    else dpkg -s ca-certificates tzdata >/dev/null; fi
COPY tools/common-rootfs.sh /usr/local/bin/common-rootfs.sh
RUN common-rootfs.sh /rootfs

FROM scratch
COPY --from=build /rootfs/ /
USER 65532:65532
WORKDIR /home/nonroot
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt TZ=UTC
LABEL org.opencontainers.image.title="secureos/base-static" \
      org.opencontainers.image.description="SecureOS minimal base for static binaries"
