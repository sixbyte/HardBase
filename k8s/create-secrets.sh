#!/usr/bin/env bash
# Generates the PostgreSQL and Redis passwords as Kubernetes Secrets. Existing ones are kept.
#   k8s/create-secrets.sh [namespace]
# The passwords are never printed and never written to a file.
set -euo pipefail
ns=${1:-hardbase}
gen() { head -c 32 /dev/urandom | base64 | tr -d '/+=\n'; }
create() { # $1=secret $2=key $3=prefix
  if kubectl -n "$ns" get secret "$1" >/dev/null 2>&1; then echo "secret/$1 exists, kept"; return; fi
  printf '%s%s\n' "$3" "$(gen)" | kubectl -n "$ns" create secret generic "$1" --from-file="$2=/dev/stdin"
}
kubectl get namespace "$ns" >/dev/null
create db-secrets pg_password ""
create redis-secrets redis-auth.conf "requirepass "
