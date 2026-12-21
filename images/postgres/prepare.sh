#!/bin/sh
# postgres サーバー・拡張モジュール・依存ライブラリを $1 (rootfs) に集める。ビルドステージ専用。
set -eu
R="$1"; V="$2"
P=/usr/lib/postgresql/$V
mods=$(ls "$P"/lib/*.so | grep -v llvmjit)
# shellcheck disable=SC2086
collect.sh "$R" "$P/bin/postgres" "$P/bin/pg_isready" $mods "/usr/share/postgresql/$V"
rm -rf "$R/usr/share/postgresql/$V/man"
mkdir -p "$R/var/lib/postgresql/data" "$R/etc"
# 実行ユーザー (UID 999) を passwd/group に追加（base の内容 + postgres）
cat > "$R/etc/passwd" <<'P'
root:x:0:0:root:/root:/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/sbin/nologin
nonroot:x:65532:65532:nonroot:/home/nonroot:/sbin/nologin
postgres:x:999:999:postgres:/var/lib/postgresql:/sbin/nologin
P
cat > "$R/etc/group" <<'G'
root:x:0:
nobody:x:65534:
nonroot:x:65532:
postgres:x:999:
G
chown -R 999:999 "$R/var/lib/postgresql"
chmod 700 "$R/var/lib/postgresql/data"
