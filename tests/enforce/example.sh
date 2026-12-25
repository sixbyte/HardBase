#!/usr/bin/env bash
# Runs the full-stack example with the enforcer on and checks that normal work is not disturbed:
# every service healthy, pages served, health checks passing, and no policy violation reported.
#   make test-enforce
set -euo pipefail
cd "$(dirname "$0")/../../examples/full-stack"
export ENFORCE=container
C="docker compose --progress quiet"
report() { # what the enforcer saw, before everything is removed
  [ $? -eq 0 ] || $C logs --no-log-prefix sentinel | grep -E 'policy_violation|enforcer' | cut -c1-900 | head -40
}
trap 'report; $C down -v --remove-orphans >/dev/null 2>&1' EXIT

$C up -d ${NO_BUILD:+--no-build} --wait
# Restart with the enforcer already running, so that start-up is covered too
$C restart db redis web nginx
$C up -d --no-build --wait
for path in / /app/ /nginx-health; do
  curl -fsS --retry 10 --retry-all-errors --retry-delay 1 "http://127.0.0.1:8080$path" >/dev/null
  echo "  OK    $path"
done
# The debug container of the manual (#inspect): sees the files and the network of the service, also with blocking on
c=$($C ps -q nginx)
seen=$(docker run --rm --user "$(docker inspect -f '{{.Config.User}}' "$c")" --network "container:$c" --pid "container:$c" \
  --entrypoint bash postgres:17-trixie -c 'cat /proc/1/root/etc/nginx/nginx.conf; exec 3<>/dev/tcp/127.0.0.1/8080 && echo connected')
[ "$seen" = "$(cat ../../services/nginx/nginx.conf; echo connected)" ] || { echo "Example under enforcement: FAILED (debug container: $(tail -3 <<<"$seen"))"; exit 1; }
echo "  OK    debug container"
sleep "${SETTLE:-35}"   # at least one round of health checks

logs=$($C logs --no-log-prefix sentinel)
if ! grep -qE 'agent.enforcer_start' <<<"$logs"; then
  grep -E 'agent.enforcer' <<<"$logs" || true
  echo "Example under enforcement: FAILED (enforcer not fully working)"; exit 1
fi
if grep -E 'detection.policy_violation' <<<"$logs"; then
  echo "Example under enforcement: FAILED (normal work was reported as a violation)"; exit 1
fi
covered=$($C exec -T sentinel /app/sentinel status | grep -c '(in force)' || true)
[ "$covered" -ge 5 ] || { echo "Example under enforcement: FAILED (policies in force: $covered, want 5)"; exit 1; }
echo "Example under enforcement: all passed ($covered policies in force, no violation reported)"
