# syntax=docker/dockerfile:1.7
# SecureOS base-static: 静的リンクバイナリ専用。シェル・libc・パッケージマネージャなし。
# BUILDER_IMAGE は Debian trixie 系なら何でもよい（必要パッケージが無ければ apt で入れる）。
ARG BUILDER_IMAGE=debian:trixie-slim
FROM ${BUILDER_IMAGE} AS build
# APT_UPGRADE=1（既定）: 毎回 apt でセキュリティ更新を取り込む。定期再ビルドで修正が反映される。
# APT_UPGRADE=0: apt に出られない環境用。ビルダーに入っているパッケージをそのまま使う。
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
