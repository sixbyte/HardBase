#!/bin/sh
# 指定したファイル/ディレクトリと、その ELF が依存する共有ライブラリを $1 (rootfs) にコピーする。
# 使い方: collect.sh /rootfs /usr/sbin/nginx /etc/nginx/mime.types ...
# ビルドステージ専用（シェルのあるイメージで実行する）。
set -eu
R="$1"; shift

copy_path() {
  src="$1"
  # usrmerge: /lib, /lib64, /bin, /sbin はベース側で /usr へのリンクなので実パスに揃える
  case "$src" in /lib/*|/lib64/*|/bin/*|/sbin/*) src="/usr$src" ;; esac
  mkdir -p "$R$(dirname "$src")"
  cp -a "$src" "$R$src"
  if [ -L "$src" ]; then
    real=$(readlink -f "$src")
    mkdir -p "$R$(dirname "$real")"
    cp -a "$real" "$R$real"
  fi
}

list=$(mktemp)
for p in "$@"; do
  if [ -d "$p" ]; then
    mkdir -p "$R$p"
    cp -a "$p/." "$R$p/"
    find "$p" -type f >> "$list"
  else
    copy_path "$p"
    echo "$p" >> "$list"
  fi
done

# ELF の依存ライブラリを解決してコピー
while read -r f; do
  head -c 4 "$f" 2>/dev/null | grep -q 'ELF' || continue
  ldd "$f" 2>/dev/null | awk '/=> \//{print $3} /^\t\/.*ld-linux/{print $1}'
done < "$list" | sort -u | while read -r lib; do
  copy_path "$lib"
done
