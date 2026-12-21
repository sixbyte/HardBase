# syntax=docker/dockerfile:1.7
# SecureOS base-glibc: for dynamically linked binaries. Only glibc / libstdc++ / OpenSSL / zlib.
# No shell, coreutils or package manager.
ARG BUILDER_IMAGE=debian:trixie-slim
FROM ${BUILDER_IMAGE} AS build
ARG PACKAGES="libc6 libgcc-s1 libstdc++6 libssl3t64 zlib1g"
# APT_UPGRADE=1 (default): pull security updates with apt on every build, so scheduled rebuilds pick up fixes.
# APT_UPGRADE=0: for builds without apt access; uses the packages already in the builder image.
ARG APT_UPGRADE=1
RUN if [ "$APT_UPGRADE" = "1" ]; then \
      apt-get update && apt-get -y upgrade \
      && apt-get install -y --no-install-recommends ${PACKAGES} ca-certificates tzdata \
      && rm -rf /var/lib/apt/lists/*; \
    else dpkg -s ${PACKAGES} ca-certificates tzdata >/dev/null; fi
COPY tools/common-rootfs.sh /usr/local/bin/common-rootfs.sh
COPY tools/copy-packages.sh /usr/local/bin/copy-packages.sh
RUN copy-packages.sh /rootfs ${PACKAGES} \
 # C.UTF-8 locale (shipped in libc-bin; used by databases and others)
 && mkdir -p /rootfs/usr/lib/locale && cp -a /usr/lib/locale/C.utf8 /rootfs/usr/lib/locale/ \
 && common-rootfs.sh /rootfs

FROM scratch
COPY --from=build /rootfs/ /
USER 65532:65532
WORKDIR /home/nonroot
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt TZ=UTC LANG=C.UTF-8
LABEL org.opencontainers.image.title="secureos/base-glibc" \
      org.opencontainers.image.description="SecureOS minimal base for dynamically linked binaries"
