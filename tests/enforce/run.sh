#!/usr/bin/env bash
# Enforcement test: runs a program that leaves its policy under three settings (block, allow,
# block without notification) and checks what the kernel did and what the SIEM received.
#   make test-enforce        ENFORCE=container (default)
#   make test-enforce-host   ENFORCE=host: installs the systemd service, tests it, removes it
# Needs a kernel where the enforcer's self-test passes.
set -euo pipefail
cd "$(dirname "$0")/../.."

export COMPOSE_PROJECT_NAME=hardbase-enforce-test
export SYSLOG_ADDR=tcp://log-receiver:5514 WEBHOOK_URL=http://log-receiver:8088/ingest
C="docker compose --progress quiet -f compose.yaml -f tests/enforce/compose.yaml --profile test"
export ENFORCE=${ENFORCE:-container}
install=os/sentinel/enforcer/install.sh
cleanup() {
  [ "$ENFORCE" != host ] || sudo $install uninstall >/dev/null
  $C down -v --remove-orphans >/dev/null 2>&1
}
trap cleanup EXIT
enforcer_log() {
  if [ "$ENFORCE" = host ]; then sudo journalctl -u hardbase-enforcer -o cat --no-pager; else $C logs --no-log-prefix enforcer; fi
}

[ -n "${NO_BUILD:-}" ] || $C build
$C up -d --no-build policy log-receiver sentinel enforcer
if [ "$ENFORCE" = host ]; then
  [ -z "$($C ps -q enforcer)" ] || { echo "FAIL: ENFORCE=host still starts the container"; exit 1; }
  sudo --preserve-env=ENFORCE,ENFORCE_HOOKS,COMPOSE_PROJECT_NAME,REGISTRY,TAG $install
fi
for _ in $(seq 60); do
  state=$(enforcer_log | grep -E 'agent.enforcer_(start|degraded|failed)' || true)
  [ -z "$state" ] || break
  sleep 1
done
echo "enforcer ($ENFORCE): $(grep -oE '"(check_[a-z]+|hooks|missing|error)":"[^"]*"' <<<"$state" | tr '\n' ' ')"

fail=0
ok()  { printf '  OK    %s\n' "$1"; }
bad() { printf '  FAIL  %s\n' "$1"; fail=1; }

$C up -d --no-build probe-block probe-allow probe-quiet
for p in block allow quiet; do docker wait "$COMPOSE_PROJECT_NAME-probe-$p-1" >/dev/null; done
sleep 3

expect() { # $1=probe $2="name=result ..."
  local out; out=$($C logs --no-log-prefix "probe-$1")
  for e in $2; do
    if grep -qx "$e" <<<"$out"; then ok "$1: $e"; else bad "$1: want $e, got $(grep "^${e%%=*}=" <<<"$out" || echo nothing)"; fi
  done
}
inside="exec-listed=ok write-listed=ok write-dev=ok reopen-proc-fd=ok connect-loopback=ok connect-listed=ok exec-missing=ENOENT write-readonly=EROFS"
blocked="exec-unlisted=EPERM write-unlisted=EPERM mkdir-unlisted=EPERM symlink-unlisted=EPERM connect-unlisted=EPERM connect-internet=EPERM udp-unlisted=EPERM listen-unlisted=EPERM icmp-socket=EPERM"
echo "==> What the kernel did"
expect block "$inside $blocked"
expect quiet "$inside $blocked"
expect allow "$inside exec-unlisted=ok write-unlisted=ok mkdir-unlisted=ok symlink-unlisted=ok connect-unlisted=ok listen-unlisted=ok"

received=$($C logs --no-log-prefix log-receiver | grep policy_violation || true)
logged=$($C logs --no-log-prefix sentinel | grep policy_violation || true)
count() { grep -F "probe-$2-1" <<<"$1" | grep -F "\"action\":\"$3\"" | grep -cF "\"rule\":\"policy-$4\"" || true; }
echo "==> What was reported"
for kind in exec file network; do
  for via in syslog/tcp webhook; do
    r=$(grep -F "[$via]" <<<"$received" || true)
    [ "$(count "$r" block blocked $kind)" -gt 0 ] && ok "block: $kind reaches $via" || bad "block: $kind missing in $via"
    [ "$(count "$r" allow allowed $kind)" -gt 0 ] && ok "allow: $kind reaches $via" || bad "allow: $kind missing in $via"
    [ "$(count "$r" quiet blocked $kind)" -eq 0 ] && ok "quiet: $kind not sent to $via" || bad "quiet: $kind was sent to $via"
  done
  [ "$(count "$logged" quiet blocked $kind)" -gt 0 ] && ok "quiet: $kind is in the log" || bad "quiet: $kind not logged"
done
for x in ENOENT:'/bin/sh' EROFS:'/etc/file'; do
  grep -F 'probe-block-1' <<<"$received" | grep -F '"blocked_by":"image"' | grep -qF "\"path\":\"${x#*:}\"" \
    && ok "block: attempt stopped by the image is reported (${x#*:})" || bad "block: ${x#*:} not reported"
done
grep -qE 'exec-listed|/app/probe noop|"path":"/proc/' <<<"$received" && bad "a permitted action was reported" || ok "permitted actions are not reported"

echo "==> Sample event"
{ grep -F '[webhook]' <<<"$received" || true; } | head -1 | cut -c1-700 || true
[ "$fail" -eq 0 ] || { echo "==> Enforcer log"; enforcer_log | cut -c1-400 | tail -40; echo "Enforcement test: FAILED"; exit 1; }
echo "Enforcement test: all passed"
