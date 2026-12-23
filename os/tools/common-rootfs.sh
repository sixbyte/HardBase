#!/bin/sh
# Creates the minimal users, groups and directories in $1 (rootfs). Build stage only.
set -eu
R="$1"
mkdir -p "$R/etc" "$R/tmp" "$R/home/nonroot" "$R/var/run" "$R/etc/ssl/certs" "$R/usr/share/zoneinfo"
chmod 1777 "$R/tmp"
cat > "$R/etc/passwd" <<'P'
root:x:0:0:root:/root:/sbin/nologin
nobody:x:65534:65534:nobody:/nonexistent:/sbin/nologin
nonroot:x:65532:65532:nonroot:/home/nonroot:/sbin/nologin
P
cat > "$R/etc/group" <<'G'
root:x:0:
nobody:x:65534:
nonroot:x:65532:
G
echo 'hosts: files dns' > "$R/etc/nsswitch.conf"
cat > "$R/etc/os-release" <<'O'
NAME="HardBase"
ID=hardbase
PRETTY_NAME="HardBase minimal container base"
HOME_URL="https://example.invalid/hardbase"
O
chown 65532:65532 "$R/home/nonroot"
cp /etc/ssl/certs/ca-certificates.crt "$R/etc/ssl/certs/ca-certificates.crt"
cp -a /usr/share/zoneinfo/UTC /usr/share/zoneinfo/Etc "$R/usr/share/zoneinfo/" 2>/dev/null || true
cp -a /usr/share/zoneinfo/Asia "$R/usr/share/zoneinfo/" 2>/dev/null || true
