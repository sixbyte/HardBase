#!/usr/bin/env bash
# Log output test. Starts a test receiver, triggers start/stop events and detections,
# and checks that every event arrives over both syslog (TCP) and the webhook.
#   make test-logging
set -euo pipefail
cd "$(dirname "$0")"

export SYSLOG_ADDR=tcp://log-receiver:5514
export WEBHOOK_URL=http://log-receiver:8088/ingest
export WEBHOOK_AUTH="Bearer test-token"
C="docker compose --profile test"

echo "==> Start the example with the test receiver"
$C up -d --build --wait

echo "==> 1. Start/stop logs: restart web"
$C restart web

echo "==> 2. Detection: exec into a HardBase container (fails without a shell, but the attempt is detected)"
$C exec -T web /bin/sh -c id >/dev/null 2>&1 || true

echo "==> 3. Detection: start a container that breaks the hardening policy (writable root, no no-new-privileges)"
img="${REGISTRY:-hardbase}/sample-web:${TAG:-dev}"
docker run -d --rm --name hardbase-violation-test "$img" >/dev/null
sleep 2
docker stop hardbase-violation-test >/dev/null || true

echo "==> 4. Synthetic test detection"
$C run --rm --no-deps sentinel test-event >/dev/null

sleep 3
logs=$($C logs --no-color log-receiver)

fail=0
check() { # $1=description $2=transport $3=event type
  if grep -F "[$2]" <<<"$logs" | grep -qF "\"type\":\"$3\""; then
    printf '  OK    %-24s %-12s %s\n' "$1" "$2" "$3"
  else
    printf '  FAIL  %-24s %-12s %s\n' "$1" "$2" "$3"; fail=1
  fi
}
echo "==> Received"
for via in syslog/tcp webhook; do
  check "sentinel started"      "$via" agent.start
  check "container stopped"     "$via" container.stop
  check "container started"     "$via" container.start
  check "exec detected"         "$via" detection.container_exec
  check "hardening violation"   "$via" detection.hardening_violation
  check "test detection"        "$via" detection.test
done

echo "==> Sample syslog message (RFC 5424)"
grep -F '[syslog/tcp]' <<<"$logs" | grep -F 'detection.container_exec' | head -1 | cut -c1-400

if [ "$fail" -ne 0 ]; then
  echo "Log output test: FAILED"; exit 1
fi
echo "Log output test: all passed"
