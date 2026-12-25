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
ID_LIKE=debian
PRETTY_NAME="HardBase minimal container base"
HOME_URL="https://example.invalid/hardbase"
O
# Vulnerability scanners need the Debian release and the package records to match advisories
cp /etc/debian_version "$R/etc/debian_version"
mkdir -p "$R/var/lib/dpkg/status.d"
for p in ca-certificates tzdata; do
  dpkg-query -s "$p" > "$R/var/lib/dpkg/status.d/$p"
  mkdir -p "$R/usr/share/doc/$p"
  cp -L "/usr/share/doc/$p/copyright" "$R/usr/share/doc/$p/copyright"
done
# License texts that the copyright files of the Debian packages refer to
mkdir -p "$R/usr/share/licenses"
cp -a /usr/share/common-licenses "$R/usr/share/common-licenses"
cat > "$R/usr/share/licenses/README" <<'L'
Licenses of the software in this image:
  /usr/share/doc/<package>/copyright   Debian packages (full texts: /usr/share/common-licenses)
  /usr/share/licenses/<name>/          other software
Source code of the Debian packages: https://snapshot.debian.org, by the names and versions in
/var/lib/dpkg/status.d. HardBase itself: https://github.com/sixbyte/HardBase
L
chown 65532:65532 "$R/home/nonroot"
cp /etc/ssl/certs/ca-certificates.crt "$R/etc/ssl/certs/ca-certificates.crt"
cp -a /usr/share/zoneinfo/UTC /usr/share/zoneinfo/Etc "$R/usr/share/zoneinfo/" 2>/dev/null || true
cp -a /usr/share/zoneinfo/Asia "$R/usr/share/zoneinfo/" 2>/dev/null || true
