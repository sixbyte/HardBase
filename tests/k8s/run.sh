#!/usr/bin/env bash
# Kubernetes test: deploys k8s/overlays/local to a new kind cluster and checks that the services
# work, that traffic outside policy.yaml is refused, and that weaker pods are refused.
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
images=$tools; for i in nginx sample-web postgres redis; do images+=" hardbase/$i:dev"; done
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

echo "==> Deploy"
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
kubectl create namespace outside >/dev/null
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
tmp=$(mktemp -d)
i=0; check() { i=$((i + 1)); expect "$@" > "$tmp/$(printf %02d $i)" & }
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
cat "$tmp"/*; ! grep -q FAIL "$tmp"/* || fail=1
rm -r "$tmp"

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

[ $fail = 0 ] && echo "Kubernetes test: all passed"
exit $fail
