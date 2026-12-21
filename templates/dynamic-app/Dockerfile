# syntax=docker/dockerfile:1.7
# ひな形: 動的リンクのアプリや既存ソフト（公式イメージ・apt パッケージ）→ base-glibc に載せる。
# nginx / postgres / redis はこの形で作っている。images/nginx などを実例として参照。
# 名前付きコンテキスト: base = base-glibc イメージ, tools = images/tools
# TODO: 公式イメージ（例 nginx:1.29-trixie）か Debian
ARG SRC_IMAGE=debian:trixie-slim

# 1) ビルド段階: apt install やコンパイルを自由に行い、必要なものを collect.sh で /rootfs に集める
FROM ${SRC_IMAGE} AS build
COPY --from=tools collect.sh /usr/local/bin/collect.sh
# TODO: 必要なら apt-get install -y --no-install-recommends <パッケージ>
# TODO: 実行ファイルと設定・データファイルを列挙（依存 .so は自動でコピーされる）
RUN collect.sh /rootfs /usr/sbin/TODO-server /etc/TODO
# TODO: 書き込みが必要なディレクトリを作り、実行ユーザーの所有にする
RUN mkdir -p /rootfs/data && chown 65532:65532 /rootfs/data
# COPY app.conf /rootfs/etc/TODO/app.conf

# 2) 実行段階
FROM base AS runtime
COPY --from=build /rootfs/ /

# 3) 硬化チェック（シェル入りのイメージで実行）
FROM ${SRC_IMAGE} AS check
COPY --from=tools harden-check.sh /usr/local/bin/harden-check.sh
COPY --from=runtime / /target
RUN harden-check.sh /target /usr/sbin/TODO-server > /hardened.txt

# 4) 最終イメージ
FROM runtime
COPY --from=check /hardened.txt /etc/secureos/hardened
# TODO: 既存ソフトのUIDに合わせる場合は passwd も用意
USER 65532:65532
# TODO
EXPOSE 8080
# TODO: フォアグラウンドで動くオプションを付ける
ENTRYPOINT ["/usr/sbin/TODO-server"]
