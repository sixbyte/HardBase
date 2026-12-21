# syntax=docker/dockerfile:1.7
# Web(リバースプロキシ)の例: 公式 nginx から実行に必要なものだけを最小OSへ移す。
# 名前付きコンテキスト: base = base-glibc イメージ, tools = images/tools
ARG NGINX_IMAGE=nginx:1.29-trixie

# 1) ビルド段階: シェル・apt が使える普通のイメージ。ここで自由にインストールしてよい
FROM ${NGINX_IMAGE} AS build
COPY --from=tools collect.sh /usr/local/bin/collect.sh
RUN collect.sh /rootfs /usr/sbin/nginx /etc/nginx/mime.types
COPY nginx.conf /rootfs/etc/nginx/nginx.conf
COPY static/ /rootfs/usr/share/nginx/static/

# 2) 実行段階: 最小OSに成果物だけを載せる
FROM base AS runtime
COPY --from=build /rootfs/ /

# 3) 硬化チェック: 条件を満たさなければビルド失敗
FROM ${NGINX_IMAGE} AS check
COPY --from=tools harden-check.sh /usr/local/bin/harden-check.sh
COPY --from=runtime / /target
RUN harden-check.sh /target /usr/sbin/nginx > /hardened.txt

# 4) 最終イメージ
FROM runtime
COPY --from=check /hardened.txt /etc/secureos/hardened
USER 65532:65532
EXPOSE 8080
STOPSIGNAL SIGQUIT
ENTRYPOINT ["/usr/sbin/nginx", "-e", "stderr", "-g", "daemon off;"]
