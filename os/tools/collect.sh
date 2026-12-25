#!/bin/sh
# Copies the given files / directories and every shared library their ELF binaries need into $1 (rootfs).
# Usage: collect.sh /rootfs /usr/sbin/nginx /etc/nginx/mime.types ...
# Build stage only (runs in an image that has a shell).
set -eu
R="$1"; shift

copy_path() {
  src="$1"
  # usrmerge: /lib, /lib64, /bin, /sbin are symlinks into /usr in the base, so use the real paths
  case "$src" in /lib/*|/lib64/*|/bin/*|/sbin/*) src="/usr$src" ;; esac
  mkdir -p "$R$(dirname "$src")"
  cp -a "$src" "$R$src"
  readlink -f "$src" >> "$copied"
  if [ -L "$src" ]; then
    real=$(readlink -f "$src")
    mkdir -p "$R$(dirname "$real")"
    cp -a "$real" "$R$real"
  fi
}

list=$(mktemp)
copied=$(mktemp)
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

# Resolve and copy the shared libraries of every ELF file
while read -r f; do
  head -c 4 "$f" 2>/dev/null | grep -q 'ELF' || continue
  ldd "$f" 2>/dev/null | awk '/=> \//{print $3} /^\t\/.*ld-linux/{print $1}'
done < "$list" | sort -u | while read -r lib; do
  copy_path "$lib"
done

# Record the Debian package (and its license) that owns each copied file, so that vulnerability scanners see it.
# This replaces the entry of the base image where a newer or older copy of a library overwrites it.
mkdir -p "$R/var/lib/dpkg/status.d"
sort -u "$copied" | while read -r f; do
  # dpkg may know the file under its path from before the usrmerge (/lib/... instead of /usr/lib/...)
  dpkg-query -S "$f" 2>/dev/null || dpkg-query -S "${f#/usr}" 2>/dev/null || true
done | sed -n 's/^\([^ ]*\): .*/\1/p' | sort -u | while read -r pkg; do
  name="${pkg%%:*}"
  dpkg-query -s "$pkg" > "$R/var/lib/dpkg/status.d/$name"
  # Its license must accompany the copied files (-L: the directory can be a link to another package's)
  mkdir -p "$R/usr/share/doc/$name"
  cp -L "/usr/share/doc/$name/copyright" "$R/usr/share/doc/$name/copyright"
done
