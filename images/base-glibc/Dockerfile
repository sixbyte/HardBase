# syntax=docker/dockerfile:1.7
# SecureOS base-glibc: 動的リンクバイナリ向け。glibc / libstdc++ / OpenSSL / zlib のみ。
# シェル・coreutils・パッケージマネージャは含めない。
ARG BUILDER_IMAGE=debian:trixie-slim
FROM ${BUILDER_IMAGE} AS build
ARG PACKAGES="libc6 libgcc-s1 libstdc++6 libssl3t64 zlib1g"
RUN dpkg -s ${PACKAGES} ca-certificates tzdata >/dev/null 2>&1 || { \
      apt-get update && apt-get install -y --no-install-recommends ${PACKAGES} ca-certificates tzdata \
      && rm -rf /var/lib/apt/lists/*; }
COPY tools/common-rootfs.sh /usr/local/bin/common-rootfs.sh
COPY tools/copy-packages.sh /usr/local/bin/copy-packages.sh
RUN copy-packages.sh /rootfs ${PACKAGES} \
 # C.UTF-8 ロケール（libc-bin 同梱。DB などが利用）
 && mkdir -p /rootfs/usr/lib/locale && cp -a /usr/lib/locale/C.utf8 /rootfs/usr/lib/locale/ \
 && common-rootfs.sh /rootfs

FROM scratch
COPY --from=build /rootfs/ /
USER 65532:65532
WORKDIR /home/nonroot
ENV SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt TZ=UTC LANG=C.UTF-8
LABEL org.opencontainers.image.title="secureos/base-glibc" \
      org.opencontainers.image.description="SecureOS minimal base for dynamically linked binaries"
