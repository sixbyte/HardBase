#!/bin/sh
# Inspects the finished image rootfs ($1) and fails the build if it breaks the hardening rules.
# On success it prints the result (stored in the image as /etc/hardbase/hardened).
# Usage: harden-check.sh /target [allowed executable ...]
#        harden-check.sh --policy policy.yaml /target   (executables: list of the service policy)
# Allowed executables may use shell globs, e.g. /usr/lib/postgresql/*/bin/postgres
set -eu
POLICY=""
if [ "${1:-}" = "--policy" ]; then POLICY="$2"; shift 2; fi
T="$1"; shift
if [ -n "$POLICY" ]; then
  # Read the block list under `executables:` (one "- /path" per line)
  set -f  # keep globs as patterns
  set -- $(sed -n '/^executables:/,/^[^[:space:]-]/{/^[[:space:]]*-[[:space:]]/{s/#.*//;s/^[[:space:]]*-[[:space:]]*//;s/["'\'']//g;p}}' "$POLICY")
  [ "$#" -gt 0 ] || { echo "HARDEN-CHECK FAIL: no executables in $POLICY" >&2; exit 1; }
fi
fail=0
err() { echo "HARDEN-CHECK FAIL: $*" >&2; fail=1; }

# 1. No shell, package manager or download / intrusion helper tools
for b in sh bash dash ash zsh busybox toybox su sudo \
         apt apt-get dpkg apk yum dnf rpm pip pip3 npm gem \
         curl wget nc ncat netcat socat telnet ssh scp python python3 perl; do
  for d in bin sbin usr/bin usr/sbin usr/local/bin usr/local/sbin; do
    if [ -e "$T/$d/$b" ] || [ -L "$T/$d/$b" ]; then err "forbidden binary: /$d/$b"; fi
  done
done

# 2. No setuid / setgid files
found=$(find "$T" -xdev -type f \( -perm -4000 -o -perm -2000 \) 2>/dev/null | sed "s#^$T##")
[ -z "$found" ] || err "setuid/setgid files: $found"

# 3. No world-writable files, and no world-writable directories without the sticky bit
found=$(find "$T" -xdev \( -type d -perm -0002 ! -perm -1000 \) -o \( -type f -perm -0002 \) 2>/dev/null | sed "s#^$T##")
[ -z "$found" ] || err "world-writable paths: $found"

# 4. Only explicitly allowed executables (when given as arguments)
if [ "$#" -gt 0 ]; then
  find "$T" -xdev -type f -perm -0100 ! -name '*.so' ! -name '*.so.*' ! -name 'ld-linux*' 2>/dev/null \
    | sed "s#^$T##" | sort > /tmp/execs
  extra=""
  while IFS= read -r f; do
    ok=0
    for a in "$@"; do
      # shellcheck disable=SC2254
      case "$f" in $a) ok=1; break ;; esac
    done
    [ "$ok" -eq 1 ] || extra="$extra $f"
  done < /tmp/execs
  [ -z "$extra" ] || err "unexpected executables:$extra"
fi

# 5. No password hashes or /etc/shadow
if grep -qE '^[^:]+:[^x*!:]' "$T/etc/passwd" 2>/dev/null; then err "password hash in /etc/passwd"; fi
[ ! -e "$T/etc/shadow" ] || err "/etc/shadow exists"

# 6. Every recorded package and component comes with its license text
set +f  # --policy turned globbing off
for f in "$T"/var/lib/dpkg/status.d/*; do
  [ -e "$f" ] || continue
  [ -s "$T/usr/share/doc/${f##*/}/copyright" ] || err "no license text for package ${f##*/}"
done
for f in "$T"/usr/share/sbom/*.cdx.json; do
  [ -e "$f" ] || continue
  name=$(basename "$f" .cdx.json)
  # Upstream Debian packages (nginx, postgresql-17) have a copyright file, other software uses collect-licenses.sh
  find "$T/usr/share/licenses/$name" "$T/usr/share/doc/$name" "$T/usr/share/doc/$name"-[0-9]* -type f 2>/dev/null \
    | grep -q . || err "no license text for $name (see collect-licenses.sh)"
done

[ "$fail" -eq 0 ] || exit 1
echo "hardbase-harden-check: passed"
echo "checks: no-shell no-pkgmgr no-setuid no-world-writable executables-allowlisted licenses"
