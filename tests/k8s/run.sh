#!/usr/bin/env bash
# Kubernetes test: deploys k8s/overlays/local to a new kind cluster and checks that the services
# work, that traffic outside policy.yaml is refused, that weaker pods are refused, and that the
# monitoring (k8s/overlays/monitoring-local) reports what happens to syslog and the webhook.
# The kernel checks need cgroup v2 and a kernel that lets eBPF programs load. Without them that part
# is skipped, except in CI, where it fails.
#   make test-k8s      needs docker, kind, kubectl and the images (`make build example-build`)
#   KIND_IMAGE=kindest/node:v1.35.8   another Kubernetes version
#   KIND_CONFIG=file                  settings your machine needs
#   CNI_MANIFEST=calico.yaml          another network plugin; needs KIND_CONFIG with disableDefaultCNI
#   KEEP=1                            leaves the cluster running
set -euo pipefail
cd "$(dirname "$0")/../.."

cluster=hardbase-test
KUBECONFIG=$(mktemp); export KUBECONFIG   # never touches your own clusters
cleanup() {
  local rc=$?
  if [ "$rc" != 0 ]; then
    kubectl get pods -A -o wide || true
    kubectl -n hardbase get events --sort-by=.lastTimestamp | tail -30 || true
    kubectl -n hardbase-system logs daemonset/hardbase-monitor --all-containers --prefix --tail=30 | cut -c1-500 || true
    for a in nginx web db redis; do kubectl -n hardbase logs -l "app.kubernetes.io/name=$a" --all-containers --prefix --tail=20 || true; done
  fi
  if [ -n "${KEEP:-}" ]; then echo "cluster kept: export KUBECONFIG=$KUBECONFIG"; else
    kind delete cluster -q --name $cluster; rm -f "$KUBECONFIG"; fi
}
trap cleanup EXIT

if grep -qx "$cluster" <<<"$(kind get clusters 2>/dev/null)"; then echo "a cluster $cluster exists: kind delete cluster --name $cluster"; trap - EXIT; exit 1; fi
kind create cluster --name $cluster --wait "$([ -n "${CNI_MANIFEST:-}" ] && echo 0s || echo 120s)" ${KIND_IMAGE:+--image "$KIND_IMAGE"} ${KIND_CONFIG:+--config "$KIND_CONFIG"}

tools=postgres:17-trixie   # initdb, and the test pods: it has bash and psql
docker image inspect $tools >/dev/null 2>&1 || docker pull -q $tools
images=$tools; for i in sentinel nginx sample-web postgres redis probe-block probe-quiet; do images+=" hardbase/$i:dev"; done
for p in block quiet; do docker build -q -t hardbase/probe-$p:dev --build-arg POLICY=$p --build-context base=docker-image://hardbase/base-static:dev tests/enforce >/dev/null; done
if [ -n "${CNI_MANIFEST:-}" ]; then
  for i in $(sed -n 's/^ *image: *//p' "$CNI_MANIFEST" | tr -d \"\' | sort -u); do docker image inspect "$i" >/dev/null 2>&1 || docker pull -q "$i"; images+=" $i"; done
fi
# One platform only: kind cannot load a multi-platform image of which the others are missing
# shellcheck disable=SC2086
docker save --platform "linux/$(docker version -f '{{.Server.Arch}}')" $images | kind load image-archive -q --name $cluster /dev/stdin
if [ -n "${CNI_MANIFEST:-}" ]; then kubectl apply -f "$CNI_MANIFEST" >/dev/null; kubectl wait --for=condition=Ready node --all --timeout=120s; fi

fail=0
ok()  { printf '  OK    %s\n' "$1"; }
bad() { printf '  FAIL  %s\n' "$1"; fail=1; }

tmp=$(mktemp -d)
mkdir "$tmp/results"
# On a normal node systemd has mounted this. The checks are kept there while the enforcer is replaced
docker exec $cluster-control-plane sh -c 'mountpoint -q /sys/fs/bpf || mount -t bpf bpf /sys/fs/bpf' || echo "no bpf filesystem"
echo "==> Deploy the monitoring first, so that it sees the services start"
cp -R k8s tests/k8s/monitoring "$tmp"
docker run --rm --network none -v "$PWD":/src:ro hardbase/sentinel:dev policy bundle -root /src \
  /src/services /src/os/sentinel /src/tests/enforce/policies > "$tmp/monitoring/policies.json"
kubectl create namespace outside
kubectl apply -f "$tmp/monitoring/receiver.yaml"
kubectl -n outside wait --for=condition=Ready pod/log-receiver --timeout=60s
kubectl apply -k "$tmp/monitoring"
kubectl -n hardbase-system rollout status daemonset/hardbase-monitor --timeout=90s
probe() { # $1=pod $2=image $3=when it starts to misbehave
  sed "s/NAME/$1/; s/IMAGE/$2/; s/DELAY_/$3/" "$tmp/monitoring/probes.yaml" | kubectl apply -f -
}
# Looked at below. `probe-now` does not wait: its policy has to be known before it starts
probe probe-block probe-block 5s; probe probe-quiet probe-quiet 5s; probe probe-now probe-block 0s
kubectl apply -f "$tmp/monitoring/weak.yaml"

echo "==> Deploy the services"
kubectl apply -k k8s/overlays/local
k8s/create-secrets.sh
kubectl -n hardbase rollout status statefulset/db statefulset/redis deployment/nginx deployment/web --timeout=120s

echo "==> Kubernetes refuses weaker pods"
pod() { # $1=name $2=label $3=container securityContext additions $4=token $5=namespace
  cat <<Y
apiVersion: v1
kind: Pod
metadata: { name: $1, namespace: $5, labels: { app.kubernetes.io/name: $2 } }
spec:
  automountServiceAccountToken: $4
  enableServiceLinks: false
  terminationGracePeriodSeconds: 0
  securityContext: { runAsNonRoot: true, runAsUser: 65532, seccompProfile: { type: RuntimeDefault } }
  readinessGates: [{ conditionType: hardbase.test/never }]   # never an endpoint of the Service whose label it has
  containers:
    - name: t
      image: $tools
      command: [sleep, infinity]
      securityContext: { allowPrivilegeEscalation: false, capabilities: { drop: [ALL] }, $3 }
Y
}
refused() { # $1=what $2=expected message; pod on stdin
  local out
  if out=$(kubectl apply --dry-run=server -f - 2>&1); then bad "$1 was accepted"
  elif grep -q "$2" <<<"$out"; then ok "$1"; else bad "$1: refused for another reason: $out"; fi
}
pod t x "readOnlyRootFilesystem: true, privileged: true, allowPrivilegeEscalation: true" false hardbase | sed 's/allowPrivilegeEscalation: false, //' | refused "privileged" 'violates PodSecurity "restricted'
pod t x "readOnlyRootFilesystem: true, runAsUser: 0" false hardbase | refused "root" 'violates PodSecurity "restricted'
pod t x "readOnlyRootFilesystem: false" false hardbase | refused "writable root filesystem" "needs securityContext.readOnlyRootFilesystem"
pod t x "readOnlyRootFilesystem: true" true hardbase | refused "service account token" "needs automountServiceAccountToken"

echo "==> Network: what policy.yaml allows, and nothing else"
for n in nginx web db redis; do pod "as-$n" $n "readOnlyRootFilesystem: true" false hardbase; echo ---; done | kubectl apply -f - >/dev/null
pod other other "readOnlyRootFilesystem: true" false outside | kubectl apply -f - >/dev/null
kubectl -n hardbase wait --for=jsonpath='{.status.phase}'=Running pod/as-nginx pod/as-web pod/as-db pod/as-redis --timeout=60s >/dev/null
kubectl -n outside wait --for=jsonpath='{.status.phase}'=Running pod/other --timeout=60s >/dev/null
sleep 3   # the network plugin learns about new pods

ip() { kubectl -n hardbase get service "$1" -o jsonpath='{.spec.clusterIP}'; }
WEB=$(ip web) DB=$(ip db) REDIS=$(ip redis) NGINX=$(ip nginx)
# Addresses, not names: a refused DNS lookup must not look like a refused connection
connect() { # $1=namespace $2=pod $3=host $4=port -> open | closed
  kubectl -n "$1" exec "$2" -- bash -c "timeout 3 bash -c 'exec 3<>/dev/tcp/$3/$4' 2>/dev/null && echo open || echo closed"
}
expect() { # $1=namespace $2=pod $3=name $4=address $5=port $6=open|closed
  local got; got=$(connect "$1" "$2" "$4" "$5")
  if [ "$got" = "$6" ]; then ok "$2 -> $3:$5 $got"; else bad "$2 -> $3:$5 is $got, want $6"; fi
}
i=0; check() { i=$((i + 1)); expect "$@" > "$tmp/results/$(printf %02d $i)" & }
check hardbase as-nginx web "$WEB" 8080 open
check hardbase as-nginx db "$DB" 5432 closed
check hardbase as-nginx redis "$REDIS" 6379 closed
check hardbase as-web db "$DB" 5432 open
check hardbase as-web redis "$REDIS" 6379 open
check hardbase as-web nginx "$NGINX" 8080 closed
check hardbase as-db web "$WEB" 8080 closed
check hardbase as-db redis "$REDIS" 6379 closed
check hardbase as-redis db "$DB" 5432 closed
check outside other nginx "$NGINX" 8080 open
check outside other web "$WEB" 8080 closed
check outside other db "$DB" 5432 closed
check outside other redis "$REDIS" 6379 closed
wait
if [ "$(connect outside other 1.1.1.1 443)" = open ]; then
  for p in nginx web db redis; do check hardbase as-$p internet 1.1.1.1 443 closed; done; wait
else echo "  SKIP  internet: not reachable from this cluster at all"; fi
cat "$tmp"/results/*; ! grep -q FAIL "$tmp"/results/* || fail=1

echo "==> The services work"
answer() { # $1=what $2=expected $3=got
  if [ "$3" = "$2" ]; then ok "$1"; else bad "$1: got '$3', want '$2'"; fi
}
get() { kubectl -n outside exec other -- bash -c "exec 3<>/dev/tcp/$NGINX/8080; printf 'GET $1 HTTP/1.0\r\nHost: x\r\n\r\n' >&3; timeout 5 cat <&3" | tr -d '\r' | sed '1,/^$/d'; }
answer "nginx serves its static page" "$(cat services/nginx/static/index.html)" "$(get /)"
answer "nginx passes /app/ on to web" "hello from HardBase" "$(get /app/)"
secret() { kubectl -n hardbase get secret "$1" -o jsonpath="{.data.${2/./\\.}}" | base64 -d; }
sql() { secret db-secrets pg_password | kubectl -n hardbase exec -i as-web -- bash -c "read -r PGPASSWORD; export PGPASSWORD; psql -h db -U postgres -Atqc \"$1\"" 2>&1; }
answer "PostgreSQL accepts the password, by name" "1" "$(sql 'create table t(n int); insert into t values (1); select n from t')"
answer "PostgreSQL refuses no password" "refused" "$(kubectl -n hardbase exec as-web -- psql -w -h db -U postgres -c 'select 1' >/dev/null 2>&1 || echo refused)"
redis() { kubectl -n hardbase exec -i as-web -- bash -c "read -r _ P; exec 3<>/dev/tcp/redis/6379; printf 'AUTH %s\r\n$1\r\nQUIT\r\n' \"\$P\" >&3; timeout 5 cat <&3" | tr -d '\r' | sed -n 2p; }
answer "Redis accepts the password, by name" "+OK" "$(secret redis-secrets redis-auth.conf | redis 'SET k v')"
answer "Redis refuses no password" "-NOAUTH Authentication required." "$(echo 'x wrong' | redis 'GET k')"

echo "==> Data survives a restart"
kubectl -n hardbase delete pod db-0 redis-0 >/dev/null
# Not "rollout status": right after the delete it may still report the old pods as ready
kubectl -n hardbase wait --for=create pod/db-0 pod/redis-0 --timeout=30s >/dev/null
kubectl -n hardbase wait --for=condition=Ready pod/db-0 pod/redis-0 --timeout=120s >/dev/null
answer "PostgreSQL" "1" "$(sql 'select n from t')"
got=$(secret redis-secrets redis-auth.conf | kubectl -n hardbase exec -i as-web -- bash -c "read -r _ P; exec 3<>/dev/tcp/redis/6379; printf 'AUTH %s\r\nGET k\r\nQUIT\r\n' \"\$P\" >&3; timeout 5 cat <&3" | tr -d '\r' | sed -n 3p)
answer "Redis" "v" "$got"

echo "==> Monitoring"
monitor() { kubectl -n hardbase-system "$1" daemonset/hardbase-monitor "${@:2}"; }
kubectl -n outside debug other --image=$tools --container=dbg --profile=restricted -- sleep 1 >/dev/null 2>&1 || true
kubectl -n outside wait --for=jsonpath='{.status.phase}'=Succeeded pod/probe-block pod/probe-quiet pod/probe-now --timeout=60s >/dev/null
sleep 4   # the kubelet reports to the API server, the enforcer to sentinel, sentinel to the receiver
received=$(kubectl -n outside logs log-receiver)
logged=$(monitor logs -c sentinel)
has() { # $1=what $2=text to search $3...=strings that one line must contain
  local what=$1 lines=$2 x; shift 2
  for x in "$@"; do lines=$(grep -F -- "$x" <<<"$lines" || true); done
  if [ -n "$lines" ]; then ok "$what"; else bad "$what: not found"; fi
}
hasnot() { local what=$1 lines=$2 x; shift 2
  for x in "$@"; do lines=$(grep -F -- "$x" <<<"$lines" || true); done
  if [ -z "$lines" ]; then ok "$what"; else bad "$what: $(head -3 <<<"$lines" | cut -c1-600)"; fi
}
for via in '[syslog/tcp]' '[webhook]'; do
  for a in nginx web db redis; do
    has "start of $a reaches $via" "$received" "$via" '"type":"container.start"' '"namespace":"hardbase"' "\"service\":\"$a\""
  done
  has "stop of the database reaches $via" "$received" "$via" '"type":"container.stop"' '"name":"db-0/postgres"'
  has "weak settings reach $via" "$received" "$via" '"type":"detection.hardening_violation"' '"pod":"weak"' 'rootfs_writable'
  has "a debug container reaches $via" "$received" "$via" '"type":"detection.debug_container"' '"pod":"other"'
done
hasnot "no hardening alert for the services and the monitoring itself" "$logged" '"type":"detection.hardening_violation"' '"namespace":"hardbase'
hasnot "nothing is wrong with the monitoring" "$(grep -v agent.enforcer_failed <<<"$logged")" '"class":"agent"' '"severity":"high"'
# shellcheck disable=SC2046
status=$(monitor exec -c sentinel -- /app/sentinel status $(kubectl -n hardbase get pods -o name | grep -v /as- | cut -d/ -f2))
if grep -q '^Summary: 6 containers, 0 hardening warnings$' <<<"$status"; then ok "status shows the services without a warning"; else
  bad "status: $(grep -E 'WARN|^Summary|^===' <<<"$status")"; fi
printf 'securityContext: { runAsUser: 65532, runAsGroup: 65532, readOnlyRootFilesystem: true }\n' > "$tmp/debug.yaml"
debug() { # $1=name of the debug container; as in the manual (#inspect): it sees the files and the network of nginx
  local p; p=$(kubectl -n hardbase get pods -l app.kubernetes.io/name=nginx --sort-by=.metadata.creationTimestamp -o name | grep -v /as- | tail -1)
  kubectl -n hardbase debug "$p" -c "$1" --image=$tools --target=nginx --profile=restricted --custom="$tmp/debug.yaml" -- \
    bash -c 'cat /proc/1/root/etc/nginx/nginx.conf; exec 3<>/dev/tcp/127.0.0.1/8080 && echo connected' >/dev/null 2>&1 || true
  kubectl -n hardbase wait --for=jsonpath='{.status.ephemeralContainerStatuses[0].state.terminated.exitCode}'=0 "$p" --timeout=30s >/dev/null || true
  kubectl -n hardbase logs "$p" -c "$1" 2>&1
}
debugged=$(cat k8s/base/nginx.conf; echo connected)
answer "a debug container can examine nginx" "$debugged" "$(debug dbg)"
as=system:serviceaccount:hardbase-system:hardbase-monitor
answer "the enforcer may not read secrets" no "$(kubectl auth can-i get secrets -A --as=$as 2>/dev/null || true)"
answer "the enforcer may not change pods" no "$(kubectl auth can-i delete pods -A --as=$as 2>/dev/null || true)"

echo "==> Violations of policy.yaml are reported, and nothing is blocked"
state=$(monitor logs -c enforcer | grep -E 'agent.enforcer_(start|degraded|failed)' || true)
echo "enforcer: $(grep -oE '"(check_[a-z]+|hooks|missing|error)":"[^"]*"' <<<"$state" | tr '\n' ' ')"
if [ -z "${CI:-}" ] && ! grep -q '"type":"agent.enforcer_start"' <<<"$state"; then
  echo "  SKIP  the kernel checks do not work on this machine"
else
  has "all kernel checks work" "$state" '"type":"agent.enforcer_start"' '"check_exec":"working"' '"check_file":"working"' '"check_network":"working"'
  out=$(kubectl -n outside logs probe-block)
  for x in exec-unlisted write-unlisted mkdir-unlisted symlink-unlisted connect-unlisted udp-unlisted listen-unlisted; do
    if grep -qx "$x=ok" <<<"$out"; then ok "not blocked: $x"; else bad "$x: $(grep "^$x=" <<<"$out")"; fi
  done
  for via in '[syslog/tcp]' '[webhook]'; do
    has "program outside the policy reaches $via" "$received" "$via" '"rule":"policy-exec"' '"action":"allowed"' '"path":"/app/extra"' '"pod":"probe-block"'
    has "file outside the policy reaches $via" "$received" "$via" '"rule":"policy-file"' '"action":"allowed"' '"path":"/data/file"' '"pod":"probe-block"'
    has "connection outside the policy reaches $via" "$received" "$via" '"rule":"policy-network"' '"action":"allowed"' '"destination":"192.0.2.1:443"' '"pod":"probe-block"'
    has "port outside the policy reaches $via" "$received" "$via" '"rule":"policy-network"' '"action":"allowed"' '"port":"9999"' '"pod":"probe-block"'
    has "a program that tries to start a shell reaches $via" "$received" "$via" '"rule":"policy-exec"' '"blocked_by":"image"' '"path":"/bin/sh"' '"pod":"probe-block"'
    hasnot "notify: false is not sent to $via" "$received" "$via" policy_violation '"pod":"probe-quiet"'
  done
  has "notify: false is in the log" "$logged" policy_violation '"pod":"probe-quiet"'
  hasnot "no alert for what the policies allow, cluster DNS included" "$logged" policy_violation '"namespace":"hardbase'
  for x in exec network; do has "a program that misbehaves at once is reported ($x)" "$logged" "\"rule\":\"policy-$x\"" '"pod":"probe-now"'; done
  hasnot "no alert for what the probe may do" "$logged" policy_violation ':53"' '"protocol":"udp"' '"direction":"internal"'

  echo "==> Blocking"
  inside="exec-listed=ok write-listed=ok write-dev=ok reopen-proc-fd=ok connect-loopback=ok connect-listed=ok exec-missing=ENOENT write-readonly=EROFS"
  blocked="exec-unlisted=EPERM write-unlisted=EPERM mkdir-unlisted=EPERM symlink-unlisted=EPERM connect-unlisted=EPERM connect-internet=EPERM udp-unlisted=EPERM listen-unlisted=EPERM"
  probed() { # $1=pod $2="name=result ..."
    local out x wrong=""
    kubectl -n outside wait --for=jsonpath='{.status.phase}'=Succeeded "pod/$1" --timeout=60s >/dev/null || true
    out=$(kubectl -n outside logs "$1")
    for x in $2; do grep -qx "$x" <<<"$out" || wrong+=" $(grep "^${x%%=*}=" <<<"$out" || echo "no ${x%%=*}") (want $x)"; done
    [ -z "$wrong" ]  || { printf '%s' "$wrong"; return 1; }
  }
  works() { # $1=what $2=pod $3=results
    local wrong; if wrong=$(probed "$2" "$3"); then ok "$1"; else bad "$1:$wrong"; fi
  }
  cp "$tmp/monitoring/kustomization.yaml" "$tmp/report.yaml"
  echo 'components: [../k8s/components/blocking]' >> "$tmp/monitoring/kustomization.yaml"
  kubectl apply -k "$tmp/monitoring" >/dev/null
  kubectl -n hardbase-system rollout status daemonset/hardbase-monitor --timeout=90s >/dev/null
  state=$(monitor logs -c enforcer | grep -E 'agent.enforcer_(start|degraded|failed)' || true)
  has "the enforcer blocks, and its checks are kept" "$(grep -v '"missing"' <<<"$state")" '"type":"agent.enforcer_start"' '"mode":"container"'
  probe block-now probe-block 0s >/dev/null; probe block-late probe-block 45s >/dev/null
  kubectl -n hardbase rollout restart statefulset/db statefulset/redis deployment/nginx deployment/web >/dev/null
  for w in statefulset/db statefulset/redis deployment/nginx deployment/web; do kubectl -n hardbase rollout status $w --timeout=60s >/dev/null || bad "$w does not start under blocking"; done
  works "a program that misbehaves at once is blocked" block-now "$inside $blocked"
  answer "nginx and web still work" "hello from HardBase" "$(get /app/)"
  answer "a debug container can still examine nginx" "$debugged" "$(debug dbg-blocking)"
  answer "PostgreSQL still works" "1" "$(sql 'select n from t')"
  answer "Redis still works" "+OK" "$(secret redis-secrets redis-auth.conf | redis 'SET k v')"
  sleep 3
  received=$(kubectl -n outside logs log-receiver)
  for k in exec file network; do has "blocked and reported: $k" "$received" '[syslog/tcp]' "\"rule\":\"policy-$k\"" '"blocked_by":"policy"' '"pod":"block-now"'; done
  hasnot "nothing was blocked in the services" "$received" policy_violation '"namespace":"hardbase'
  kubectl -n hardbase-system delete daemonset hardbase-monitor --cascade=foreground --timeout=60s >/dev/null
  if [ "$(kubectl -n outside get pod block-late -o jsonpath='{.status.phase}')" = Running ]; then
    works "running containers stay blocked while the enforcer is away" block-late "$inside $blocked"
  else bad "block-late ended too early to test this"; fi

  echo "==> Back to reporting"
  cp "$tmp/report.yaml" "$tmp/monitoring/kustomization.yaml"
  kubectl apply -k "$tmp/monitoring" >/dev/null
  kubectl -n hardbase-system rollout status daemonset/hardbase-monitor --timeout=90s >/dev/null
  probe report-again probe-block 0s >/dev/null
  works "nothing is blocked any more" report-again "$inside exec-unlisted=ok write-unlisted=ok connect-unlisted=ok listen-unlisted=ok"
  answer "no check is left behind" "" "$(docker exec $cluster-control-plane sh -c 'ls /sys/fs/bpf | grep hardbase' || true)"
fi

rm -r "$tmp"
[ $fail = 0 ] && echo "Kubernetes test: all passed"
exit $fail
