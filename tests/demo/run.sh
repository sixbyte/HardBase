#!/usr/bin/env bash
# Runs examples/attack-demo as its users do and checks that every move succeeds in the ordinary
# container, is blocked in the HardBase container, and is reported.
#   make test-demo        needs a kernel that lets eBPF programs load
set -euo pipefail
cd "$(dirname "$0")/../../examples/attack-demo"
export ENFORCE=container
C="docker compose --progress quiet"
trap '$C down -v --remove-orphans >/dev/null 2>&1' EXIT
fail() { echo "Attack demo: FAILED ($1)"; $C logs --no-log-prefix enforcer | cut -c1-400 | tail -20; exit 1; }

$C up -d --build
out=$($C run --rm -T ordinary) || fail "ordinary container: exit code $?"
echo "$out"
grep -q '^0 of 6 moves blocked' <<<"$out" || fail "the attack does not work in the ordinary container"
out=$($C run --rm -T hardbase) || { echo "$out"; fail "not everything was blocked"; }
echo "$out"
sleep 3
alerts=$($C logs --no-log-prefix sentinel | grep -o 'Blocked in [^"]*' || true)
echo "$alerts"
[ "$(wc -l <<<"$alerts")" -eq 6 ] || fail "want 6 alerts"
[ "$($C logs --no-log-prefix attacker | grep -c '^stolen:')" -eq 1 ] || fail "the attacker should have got the password once, from the ordinary container"
echo "Attack demo: all passed"
