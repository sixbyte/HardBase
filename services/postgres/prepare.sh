#!/bin/sh
# Collects the postgres server, its extension modules and libraries into $1 (rootfs). Build stage only.
set -eu
R="$1"; V="$2"
P=/usr/lib/postgresql/$V
mods=$(ls "$P"/lib/*.so | grep -v llvmjit)
# shellcheck disable=SC2086
collect.sh "$R" "$P/bin/postgres" "$P/bin/pg_isready" $mods "/usr/share/postgresql/$V"
record-component.sh "$R" postgresql "$("$P/bin/postgres" --version)"
rm -rf "$R/usr/share/postgresql/$V/man"
mkdir -p "$R/var/lib/postgresql/data" "$R/etc"
# Add the runtime user (UID 999) to passwd/group (base entries + postgres)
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
