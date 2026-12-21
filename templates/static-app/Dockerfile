# syntax=docker/dockerfile:1.7
# ひな形: 静的リンクできるアプリ（Go / Rust / C など）→ base-static に載せる。
# 「TODO」の箇所を書き換えて images/<サービス名>/Dockerfile として使う。
# 名前付きコンテキスト: base = base-static イメージ, tools = images/tools
# TODO: 言語に合わせたビルド用イメージ
ARG BUILD_IMAGE=golang:1.27-trixie

# 1) ビルド段階: 自由にインストール・ビルドしてよい（ここは最終イメージに残らない）
FROM ${BUILD_IMAGE} AS build
WORKDIR /src
COPY src/ .
# TODO: ビルドして、成果物を /rootfs 配下の実行時パスに置く
RUN CGO_ENABLED=1 go build -trimpath -buildmode=pie -tags netgo,osusergo \
      -ldflags='-s -w -linkmode=external -extldflags=-static-pie' -o /rootfs/app/server .

# 2) 実行段階: 最小OS + 成果物だけ
FROM base AS runtime
COPY --from=build /rootfs/ /

# 3) 硬化チェック: 許可する実行ファイルを列挙（それ以外があれば失敗）
FROM ${BUILD_IMAGE} AS check
COPY --from=tools harden-check.sh /usr/local/bin/harden-check.sh
COPY --from=runtime / /target
# TODO: 実行ファイルを列挙
RUN harden-check.sh /target /app/server > /hardened.txt

# 4) 最終イメージ
FROM runtime
COPY --from=check /hardened.txt /etc/secureos/hardened
USER 65532:65532
# TODO
EXPOSE 8080
# TODO
ENTRYPOINT ["/app/server"]
