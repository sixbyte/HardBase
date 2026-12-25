# k8s/

Runs the HardBase service images on Kubernetes: nginx, the sample web app, PostgreSQL and Redis.
The images are the same as with Docker. Each pod gets the hardening of `compose.yaml` in Kubernetes terms,
and the NetworkPolicies are generated from the `policy.yaml` of each service.

[Monitoring](#monitoring) is separate and optional: it reports container starts and stops and everything that leaves a `policy.yaml` to
syslog or your SIEM. **Blocking is not available on Kubernetes yet**: `action: block` in `policy.yaml` only reports here. What protects
a pod is the image, its settings, and the network plugin.

## Requirements

- Kubernetes 1.35 or newer.
- A network plugin that enforces NetworkPolicy. **Without one, the policies are accepted and do nothing.**
- A default StorageClass, for the PostgreSQL and Redis data.
- Permission to create a namespace and a ValidatingAdmissionPolicy (cluster-wide objects).

## Deploy

```sh
kubectl apply -k k8s/overlays/ghcr     # published images, pinned to a commit
k8s/create-secrets.sh                  # generates the passwords; the db and redis pods wait for them
kubectl -n hardbase rollout status statefulset/db
kubectl -n hardbase port-forward service/nginx 8080:8080   # then open http://127.0.0.1:8080/
```

Use your own fork's images by changing `newName` and `newTag` in the overlay. `overlays/local` uses images built on this
machine (`make build example-build`), for a local cluster such as kind.

The nginx Service is a `ClusterIP`. Put your Ingress, Gateway or load balancer in front of it, and end TLS there.

Read a password: `kubectl -n hardbase get secret db-secrets -o jsonpath='{.data.pg_password}' | base64 -d`

## What protects the pods

| Docker (`compose.yaml`) | Kubernetes |
| --- | --- |
| `read_only`, non-root `user`, `cap_drop: ALL`, `no-new-privileges` | the same in `securityContext` |
| (compose has no such check) | The API server refuses weaker pods in the namespace: Pod Security Standard `restricted`, plus `base/admission.yaml` for a read-only root filesystem and no service account token |
| `internal: true` networks | `base/network-policies.yaml`: everything is refused except what `policy.yaml` lists |
| `tmpfs` with `noexec` | `emptyDir` in memory with a size limit. **Kubernetes cannot set `noexec` on it** |
| `pids_limit` | Only per node: `podPidsLimit` in the kubelet configuration |
| generated passwords in volumes | Secrets (`create-secrets.sh`). Turn on encryption at rest in your cluster |

## NetworkPolicies from `policy.yaml`

`make k8s-policy` writes `base/network-policies.yaml` (and `monitoring/policies.json`, the same policies for the monitoring); `make k8s-check` fails if they are out of date (CI runs it). Do not edit the files.

- `connect: [{ service: db, ports: [5432/tcp] }]` becomes an egress rule for the caller and an ingress rule for `db`.
  `db` is the pod label `app.kubernetes.io/name`, which must equal the Service name.
- `listen` limits the ports. The annotation `io.hardbase/public: "true"` on a workload lets everyone reach them, other namespaces included; without it, only
  services that list it in `connect` can.
- DNS is allowed only for pods that need to look up a name, and only to `kube-dns` in `kube-system`.
- `egress` with a `host`: NetworkPolicy knows no host names. The rule allows **every public address** on those ports, and a `NOTE` in the
  generated file says so. Use an egress proxy or your network plugin's own policies for less.

It also stops with an error if a workload mounts a writable path or opens a port that its `policy.yaml` does not list.

## Monitoring

`k8s/monitoring` runs one pod on every node, with two containers of the sentinel image:

- **enforcer** follows the containers of its node and loads the kernel checks. In its mode `report` they let everything happen.
- **sentinel** receives the enforcer's events over localhost and sends them to its log, syslog and a webhook.

The settings go into an overlay of your own:

```yaml
# kustomization.yaml
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources: [../monitoring]          # k8s/monitoring
images:
  - { name: hardbase/sentinel, newName: ghcr.io/<owner>/hardbase/sentinel, newTag: <version or commit> }
configMapGenerator:
  - name: sentinel-config
    namespace: hardbase-system
    behavior: merge
    literals:
      - SYSLOG_ADDR=tls://siem.example.com:6514
      - WEBHOOK_URL=https://siem.example.com/ingest
```

Use the image of the same version or commit as your checkout, and at least the first version after 25 December 2026: older images cannot run on
Kubernetes. `overlays/monitoring-local` uses the image built on this machine. The other settings are those of `.env` ([README](../README.md#security-monitoring-and-log-output)); put `WEBHOOK_AUTH`
into a Secret named `sentinel-secrets` in the namespace `hardbase-system`.

```sh
kubectl apply -k <your overlay>
kubectl -n hardbase-system rollout status daemonset/hardbase-monitor
kubectl -n hardbase-system exec daemonset/hardbase-monitor -c sentinel -- /app/sentinel test-event   # does it reach the SIEM?
kubectl -n hardbase-system exec daemonset/hardbase-monitor -c sentinel -- /app/sentinel status       # one node; add a pod name to filter
```

What it reports:

| Event | For |
| --- | --- |
| Start, stop, exit code, out of memory, no longer ready | every container |
| Debug container added to a running pod (`kubectl debug`) | every container |
| Settings that break the hardening | HardBase images |
| Program, file write, connection or port outside `policy.yaml`, and attempts that the image itself stops (a program in the container tries to start a shell) | HardBase images |
| The enforcer cannot read the API, or a kernel check does not work | each node |

What to know before you use it:

- **The kernel checks need** cgroup v2 and a kernel 5.15+ with BTF. Without them the log says `agent.enforcer_failed` or `agent.enforcer_degraded`, and
  the rest of the table still works.
- **The first seconds of a container are not checked.** Kubernetes reports a start about a second late.
- **`kubectl exec` is not reported**, also when it fails because the image has no shell. Record it with the API server's audit log. A program outside
  the policy that it does start is reported.
- **The enforcer is powerful.** It runs as root with `BPF`, `PERFMON`, `NET_ADMIN` and `SYS_PTRACE` and sees all processes of the node, but it is not privileged,
  cannot reach the container runtime, and may only list and watch pods. RBAC cannot limit that to one node, and pod objects include plain environment
  variables: the enforcer ignores them, but keep secrets in Secrets.
- Falco is not part of this setup.

After editing a `policy.yaml`, run `make k8s-policy` and apply the overlay again: the monitoring pods restart with the new policies.

## Add a service

1. Build it as described in [AGENTS.md](../AGENTS.md), including `policy.yaml`.
2. Copy `base/web.yaml` (stateless) or `base/redis.yaml` (with data). Set the label `app.kubernetes.io/name` and the Service name to the
   same name, the UID of the image, and one `emptyDir` or volume for each `writable` path. Keep the Service port equal to the container port.
3. Add the file to `base/kustomization.yaml` and the image to both overlays.
4. `make build && make k8s-policy`, look at the result, then `make test-k8s`.

## Update

Set `newTag` to the new version (or commit) for all images and apply the overlay again. PostgreSQL and Redis run one replica each and restart
once. This set has no replication, backup or failover: use an operator or a managed database if you need them.

## Test

`make build example-build test-k8s` creates a [kind](https://kind.sigs.k8s.io/) cluster, deploys `overlays/local`, tests it and deletes the
cluster. It checks that the services answer, that traffic outside `policy.yaml` and to the internet is refused, that
weaker pods are refused, that data survives a restart, and that the monitoring reports violations to syslog and a webhook without blocking them.

CI runs it on the versions listed in `.github/workflows/images.yml`, on amd64. Not tested yet, as of 25 December 2026: arm64, Amazon EKS and
other managed clusters, network volumes (kind uses a directory on the node), pulling through `overlays/ghcr`, monitoring on several nodes, and monitoring with a container runtime other than containerd.

### Amazon EKS

From the documentation, not tested: turn on NetworkPolicy in the VPC CNI add-on (it is off by default), use EC2 nodes (the VPC CNI does not enforce
NetworkPolicy on Fargate), and install the EBS CSI driver with a default StorageClass.
