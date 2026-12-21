#!/bin/sh
# postgres サーバーと必要な共有ライブラリだけを $1 (rootfs) に集める。ビルドステージ専用。
set -eu
R="$1"; V="$2"
P=/usr/lib/postgresql/$V
mkdir -p "$R$P/bin" "$R$P/lib" "$R/usr/share/postgresql" "$R/var/lib/postgresql/data" "$R/etc"
cp -a "$P/bin/postgres" "$P/bin/pg_isready" "$R$P/bin/"
# 拡張モジュール（LLVM JIT は除外）
for f in "$P"/lib/*.so; do
  case "$f" in *llvmjit*) continue ;; esac
  cp -a "$f" "$R$P/lib/"
done
cp -a "$P/lib/bitcode" "$R$P/lib/" 2>/dev/null || true
rm -rf "$R$P/lib/bitcode"
cp -a /usr/share/postgresql/$V "$R/usr/share/postgresql/"
rm -rf "$R/usr/share/postgresql/$V/man"
# 依存ライブラリを解決してコピー
{ ldd "$P/bin/postgres"; ldd "$P/bin/pg_isready"; for f in "$R$P"/lib/*.so; do ldd "$f" 2>/dev/null || true; done; } \
  | awk '/=> \//{print $3} /^\t\/.*ld-linux/{print $1}' | sort -u | while read -r lib; do
    # usrmerge: /lib, /lib64 はベース側でシンボリックリンクなので /usr 配下の実パスに揃える
    case "$lib" in /lib/*|/lib64/*) lib="/usr$lib" ;; esac
    for f in "$lib" "$(readlink -f "$lib")"; do
      mkdir -p "$R$(dirname "$f")"; cp -a "$f" "$R$f"
    done
  done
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
