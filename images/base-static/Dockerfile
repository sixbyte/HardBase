# syntax=docker/dockerfile:1.7
# SecureOS base-static: 静的リンクバイナリ専用。シェル・libc・パッケージマネージャなし。
# BUILDER_IMAGE は Debian trixie 系なら何でもよい（必要パッケージが無ければ apt で入れる）。
ARG BUILDER_IMAGE=debian:trixie-slim
FROM ${BUILDER_IMAGE} AS build
RUN dpkg -s ca-certificates tzdata >/dev/null 2>&1 || { \
      apt-get update && apt-get install -y --no-install-recommends ca-certificates tzdata \
      && rm -rf /var/lib/apt/lists/*; }
COPY tools/common-rootfs.sh /usr/local/bin/common-rootfs.sh
RUN common-rootfs.sh /rootfs

FROM scratch
COPY --from=build /rootfs/ /
USER 65532:65532
WORKDIR /home/nonroot
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt TZ=UTC
LABEL org.opencontainers.image.title="secureos/base-static" \
      org.opencontainers.image.description="SecureOS minimal base for static binaries"
