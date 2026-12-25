#!/bin/sh
# Copies the license texts of software that is not a Debian package into $1/usr/share/licenses/<name>/.
# (collect.sh and copy-packages.sh already do this for Debian packages.) Build stage only.
# Usage: collect-licenses.sh /rootfs <name> <license file | directory> ...
# In a directory, every LICENSE, NOTICE, COPYING, COPYRIGHT and PATENTS file is taken.
set -eu
R="$1"; name="$2"; shift 2
for p in "$@"; do
  [ -e "$p" ] || { echo "collect-licenses: $p does not exist" >&2; exit 1; }
  if [ -d "$p" ]; then files=$(find -L "$p" -type f \( -iname 'licen[sc]e*' -o -iname 'notice*' -o -iname 'copying*' \
    -o -iname 'copyright*' -o -iname 'patents*' \) ! -name '*.go' ! -name '*.h' ! -name '*.c')
  else files="$p"; fi
  [ -n "$files" ] || { echo "collect-licenses: no license file in $p" >&2; exit 1; }
  printf '%s\n' "$files" | while read -r f; do
    # Keep the source path: many of these files have the same name
    dest="$R/usr/share/licenses/$name$f"
    mkdir -p "$(dirname "$dest")"
    cp -L "$f" "$dest"
    chmod 644 "$dest"
  done
done
