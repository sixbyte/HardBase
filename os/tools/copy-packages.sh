#!/bin/sh
# Copies the files of installed Debian packages into $1 (rootfs). Build stage only.
# Leaves out executables, docs and locales. Keeps the licenses, and dpkg status.d entries for vulnerability scanners.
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
  mkdir -p "$R/usr/share/doc/$name"
  cp -L "/usr/share/doc/$name/copyright" "$R/usr/share/doc/$name/copyright"
done
# usrmerge: /lib and /lib64 are symlinks into /usr
for d in lib lib64; do
  if [ -L "/$d" ] && [ ! -e "$R/$d" ]; then ln -s "$(readlink "/$d")" "$R/$d"; fi
done
