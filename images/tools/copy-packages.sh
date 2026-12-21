#!/bin/sh
# インストール済みDebianパッケージのファイルだけを $1 (rootfs) へコピーする。ビルドステージ専用。
# 実行ファイル・ドキュメント・ロケールは除外し、スキャナ用に dpkg の status.d を残す。
set -eu
R="$1"; shift
mkdir -p "$R/var/lib/dpkg/status.d"
for p in "$@"; do
  dpkg -L "$p" | while read -r f; do
    [ -f "$f" ] || [ -L "$f" ] || continue
    case "$f" in
      /usr/share/doc/*|/usr/share/lintian/*|/usr/share/locale/*|/usr/share/man/*) continue ;;
      /bin/*|/sbin/*|/usr/bin/*|/usr/sbin/*|/usr/libexec/*) continue ;;
      */gconv/*) continue ;;
    esac
    mkdir -p "$R$(dirname "$f")"
    cp -a "$f" "$R$f"
  done
  name=$(dpkg-query -W -f='${Package}' "$p")
  dpkg-query -s "$p" > "$R/var/lib/dpkg/status.d/$name"
done
# usrmerge: /lib, /lib64 は /usr 配下へのシンボリックリンク
for d in lib lib64; do
  if [ -L "/$d" ] && [ ! -e "$R/$d" ]; then ln -s "$(readlink "/$d")" "$R/$d"; fi
done
