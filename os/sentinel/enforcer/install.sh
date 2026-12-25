#!/usr/bin/env bash
# Installs, updates or removes the enforcer as a systemd service (ENFORCE=host in .env).
#
#   sudo os/sentinel/enforcer/install.sh [-C <compose directory>]     install, or update after new images
#   sudo os/sentinel/enforcer/install.sh uninstall
#
# The program comes out of the sentinel image that is running, so both always match.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
dir=$(cd "$here/../../.." && pwd)
unit=hardbase-enforcer
bin=/usr/local/sbin/$unit
die() { echo "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "run this as root (sudo)"
[ -d /run/systemd/system ] || die "this host does not run systemd; use ENFORCE=container"

if [ "${1:-}" = uninstall ]; then
  systemctl disable --now $unit 2>/dev/null || true
  if [ -x $bin ]; then $bin enforce off; fi   # checks left behind by a crash
  rm -f $bin /etc/systemd/system/$unit.service /etc/hardbase/enforcer.env /var/lib/hardbase/policies.json
  rmdir /etc/hardbase /var/lib/hardbase 2>/dev/null || true
  systemctl daemon-reload
  echo "removed. Set ENFORCE=off or ENFORCE=container in .env and run docker compose up -d: until then nothing monitors the containers"
  exit 0
fi
if [ "${1:-}" = -C ]; then dir=$(cd "$2" && pwd); shift 2; fi
[ $# -eq 0 ] || die "unknown argument: $1"

cd "$dir"
cid=$(docker compose ps -q sentinel)
[ -n "$cid" ] || die "sentinel is not running in $dir: set ENFORCE=host in .env and run docker compose up -d first"
if [ -n "$(docker compose ps -q enforcer)" ]; then
  die "the enforcer container still runs: set ENFORCE=host in .env and run docker compose up -d first"
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
docker cp -q "$cid:/app/sentinel" "$tmp/enforcer"
env_of() { docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$cid" | sed -n "s/^$1=//p"; }
{
  echo "# Written by install.sh. Restart after a change: systemctl restart $unit"
  echo "HARDBASE_PROJECT=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' "$cid")"
  echo "HARDBASE_IMAGE_PREFIXES=$(env_of HARDBASE_IMAGE_PREFIXES)"
  echo "ENFORCE_HOOKS=${ENFORCE_HOOKS:-auto}"
} > "$tmp/env"

install -d -m 0755 /etc/hardbase
install -m 0755 -o root -g root "$tmp/enforcer" "$bin.new" && mv "$bin.new" $bin
install -m 0644 "$tmp/env" /etc/hardbase/enforcer.env
install -m 0644 "$here/$unit.service" /etc/systemd/system/$unit.service
if command -v restorecon >/dev/null; then restorecon $bin /etc/systemd/system/$unit.service; fi
systemctl daemon-reload
systemctl enable -q $unit
systemctl restart $unit
sleep 3
systemctl is-active -q $unit || { journalctl -u $unit -n 20 --no-pager; die "the service did not start"; }
echo "$unit is running. Log: journalctl -u $unit    Status: make status"
