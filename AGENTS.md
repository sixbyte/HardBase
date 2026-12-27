# AGENTS.md

Instructions for AI coding agents (Claude Code, Codex, Cursor, ...) working in this repository.
Humans: see [README.md](README.md). This file is the short, ordered version with the rules and checks.

## What this repository is

A template for building minimal, hardened container images and running them with security monitoring.

- `os/` is the OS layer: `base-static`, `base-glibc` (distroless bases), `sentinel` (Go: monitor and enforcer), `tools/` (build scripts).
- `services/<name>/` holds one hardened service each: `Dockerfile` + `policy.yaml` (+ config files).
- `compose.yaml` (top) runs only the OS layer. Applications are commented-out blocks there.
- `examples/full-stack/` runs everything (nginx, web, PostgreSQL, Redis) and holds the tests.
- `examples/attack-demo/` is the attack demo of the README: the same moves in an ordinary and a HardBase container.
- `k8s/` runs the services on Kubernetes (Kustomize), and `k8s/monitoring` the enforcer and sentinel; it only reports until an overlay adds `k8s/components/blocking`.
- `policies/` holds the policy format, samples and Falco rules.

Users only run `docker compose up -d`. Keep it that way: every setup step must work from compose.

## Task 1: set up a server

Requirements: Linux, Docker Engine 24+ with Compose v2.24.7+, `make`, `curl`.
Falco (optional, needed for policy detections) also needs a kernel with eBPF/BTF (5.8+) and permission to run a privileged container.

```sh
git clone <repo> hardbase && cd hardbase
touch .env                            # settings go here, see below
docker compose up -d                  # builds the OS images + sentinel, compiles policies, starts monitoring
docker compose --profile falco up -d  # optional: kernel-level detection
make status                           # every check of sentinel should be [ OK ]
```

`.env` settings (all optional):

| Variable | Use |
| --- | --- |
| `SYSLOG_ADDR` | `udp://host:514`, `tcp://host:514`, `tls://host:6514` |
| `WEBHOOK_URL`, `WEBHOOK_AUTH`, `WEBHOOK_FORMAT` | SIEM HTTP ingestion (`raw` or `splunk-hec`) |
| `ENFORCE` | `off` (default): monitor only. `container`: also block what policy.yaml does not allow (cgroup v2, kernel 5.15+ with BTF). `host`: the same as a systemd service; after `docker compose up -d` run `sudo make enforcer-install`, and again after every image update |
| `MIN_SEVERITY` | `info` (default) ... `critical` |
| `REGISTRY`, `TAG` | Production: pull published images instead of building (`ghcr.io/<owner>/hardbase`, a version such as `1.0.1` or a git SHA) |
| `APT_UPGRADE=0`, `BUILDER_IMAGE=golang:1.27-trixie` | Only when the build cannot reach deb.debian.org (or apt.postgresql.org for PostgreSQL) |

Production hosts do not build: set `REGISTRY` and `TAG`, then `docker compose pull && docker compose up -d --no-build`.

## Task 2: add a service

Do these steps in order. Do not skip the checks.

1. **Pick a base.** Run `ldd <binary>` in the build image. "not a dynamic executable" → `base-static` and `templates/static-app/`. Otherwise → `base-glibc` and `templates/dynamic-app/` (or copy the closest of `services/nginx`, `services/postgres`, `services/redis`).
2. **Copy** the template's `Dockerfile` and `policy.yaml` to `services/<name>/`. Replace every `TODO`.
3. **Dockerfile** (4 stages, keep their order and names):
   - `build`: install / compile anything. Put runtime files under `/rootfs` at their final paths. For existing software use `collect.sh /rootfs <executables> <config files>`; it copies shared libraries automatically and records their Debian packages for the vulnerability scan. If the software itself is not a Debian package, also call `record-component.sh /rootfs <name> "$(<binary> --version)"` (name as in the Bitnami vulnerability database) and add the image to the list in `os/tools/scan-image.sh`.
   - `build`, licenses: `collect.sh` copies those of Debian packages. For everything else (upstream software, language runtimes and dependencies) call `collect-licenses.sh /rootfs <name> <license file or directory>`; examples: `services/redis`, `os/sentinel`.
   - `runtime`: `FROM base` + `COPY --from=build /rootfs/ /`. Nothing else.
   - `check`: `harden-check.sh --policy /policy.yaml /target`. Do not remove it or pass extra arguments to make it pass.
   - final: `FROM runtime`, copy `/hardened.txt` and `policy.yaml`, `LABEL io.hardbase.hardened="passed"`, non-root `USER`, exec-form `ENTRYPOINT`.
4. **policy.yaml** (format: [policies/README.md](policies/README.md), samples: `policies/examples/`):
   - `image`: the last part of the image name (`hardbase/<image>`).
   - `executables`: every executable file in the image. Must match what the Dockerfile puts in `/rootfs`.
   - `writable`: every tmpfs and volume path the service writes to.
   - `network.listen`: ports it accepts traffic on. `connect`: containers / private addresses it calls (with ports). `egress`: internet destinations; `[]` if none.
   - `on_violation`: optional. Default for `exec`, `file` and `network` is `{action: block, notify: true}`; blocking needs `ENFORCE=container` or `host`. Use `action: allow` (log only) while you learn what a service does, and `notify: false` only when asked to.
   - Docker DNS (127.0.0.11) and replies on `listen` ports are always allowed; do not add them.
5. **compose.yaml**: copy the `nginx` block, change names, set `base: service:base-static|base-glibc`, declare every writable path as `tmpfs` or a volume, put data stores on the `internal: true` network. Add a commented-out block to the top `compose.yaml` and a live one to `examples/full-stack/compose.yaml`.
6. **CI**: add `{ image, base, dir }` to the `publish-services` matrix in `.github/workflows/images.yml` and the image to the matrix in `.github/workflows/scan.yml`.
7. **Kubernetes** (if the service should run there): follow "Add a service" in [k8s/README.md](k8s/README.md).
8. **Verify** (next section).

## Done means all of these pass

```sh
make lint                      # hadolint, no findings
make build                     # OS layer builds
cd examples/full-stack && docker compose up -d --build --wait && cd -   # every service healthy; build includes harden-check
make policy-check              # every policy.yaml + samples valid
make example-status            # your service: Hardening all [ OK ], no [WARN] under Policy
make smoke                     # example answers on 127.0.0.1:8080
make test-logging              # 12 OK lines, "Log output test: all passed"
make test-unit                 # sentinel unit tests
make test-enforce              # "Enforcement test: all passed" and "Example under enforcement: all passed" (needs a kernel that lets eBPF programs load)
make test-enforce-host         # the same with the enforcer as a systemd service (needs sudo; installs and removes it)
make test-demo                 # "Attack demo: all passed" (needs a kernel that lets eBPF programs load)
make k8s-check                 # the generated files in k8s/ match every policy.yaml; if not: make k8s-policy
make example-build test-k8s    # "Kubernetes test: all passed" (needs kind and kubectl; creates and deletes its own cluster)
make scan                      # no fixable HIGH/CRITICAL (needs network)
```

Report which of these you ran and their result. If Falco cannot run in your environment, say so: policy rules are then only load-validated, not tested.

## Rules

- Never add a shell, package manager, `curl`/`wget`, or setuid file to a runtime image. If software "needs" a shell entrypoint, replace it with config files and flags; do shell-based init in a one-shot container from the official image (see `db-init`).
- Never weaken a check to make a build pass: no editing `harden-check.sh` lists, no `privileged`, no `cap_add` without `hardbase.allow-caps`, no `read_only: false`, no `user: root`.
- Keep `policy.yaml` and the Dockerfile in sync. A new executable needs both.
- Do not `docker exec` into HardBase containers to inspect them: it raises a high-severity detection. Use `make status` (logged as info) or `docker compose logs`.
- After editing any `policy.yaml` on a running system: `make policy`. Always run `make k8s-policy` too and commit the result (NetworkPolicies, policies for the Kubernetes monitoring).
- Code, comments and docs in English; update `README.ja.md` when you change `README.md`.
- After editing `os/sentinel/bpf/enforce.bpf.c`: `make bpf` and commit `src/enforce.o`; CI compares the two (`make bpf-check`).
- Images: use the tag that keeps getting fixes without breaking data: a release channel for stateless software (`nginx:stable-trixie`), the major version for data stores (`postgres:17-trixie`, `redis:8-trixie`). Never `latest`. Pin Actions by version. Renovate proposes major updates.
- Release: only when asked. Set `newTag` in both `k8s/overlays/*ghcr` to the new version and merge it, then push a tag `X.Y.Z` (no `v`) on main; `images.yml` publishes the images and the GitHub Release. Never move a version tag.
- Never commit `.env` or anything under `compose/secrets/`.

## Common failures

| Symptom | Cause and fix |
| --- | --- |
| `HARDEN-CHECK FAIL: unexpected executables: /x` | `/x` is in the image but not in `policy.yaml` `executables`. Remove it from `/rootfs` or, if needed, add it to the policy. |
| `HARDEN-CHECK FAIL: forbidden binary: /usr/bin/sh` | A shell got copied (often via `collect.sh` of a directory). Copy only the files you need. |
| `HARDEN-CHECK FAIL: no license text for x` | Copy the license of `x` with `collect-licenses.sh`. Do not remove the check. |
| `SCAN FAIL: ... not scanned` | Trivy found no package records or SBOM in the image. Copy libraries with `collect.sh` and record the software with `record-component.sh`. Do not remove the check. |
| `exec /app/x: no such file or directory` | Dynamic binary on `base-static`, or a Go binary built with `-buildmode=pie` and `CGO_ENABLED=0`. Use `base-glibc`, or build static-pie as in `services/sample-web`. |
| `Read-only file system` at start | A path the service writes to is missing from compose `tmpfs`/volumes (and from `writable`). |
| `policy` service exits 1, sentinel does not start | Invalid `policy.yaml`. The log (`docker compose logs policy`) names the file and field. |
| `apt-get update` fails during build | No access to deb.debian.org: `APT_UPGRADE=0 BUILDER_IMAGE=golang:1.27-trixie`. |
| Falco: `unable to configure the libpman state` | The environment does not allow eBPF (some VMs, containers, CI). Run Falco on a regular Linux host. |
| A service fails with `Operation not permitted` with `ENFORCE=container` or `host` | Its policy is missing a real behaviour. The `detection.policy_violation` event names the path or destination; confirm it is legitimate, add it to `policy.yaml`, `make policy`. |
| `agent.enforcer_degraded` | The kernel refused some checks (lockdown, no BTF, old kernel). The event and `make status` name them; the others stay in force. |
| `agent.enforcer_silent`, or `status` says "no current report" | The enforcer does not run or cannot reach sentinel: `docker compose logs enforcer`; with `ENFORCE=host`, `systemctl status hardbase-enforcer` (was `make enforcer-install` run?). |
| `open .../os/sentinel/enforcer/<x>.yaml: no such file` | `ENFORCE` must be `off`, `container` or `host`. |
| Falco alert storm from one service | The policy is missing a real behaviour. Check the alert's `dest`/`file`/`exe`, confirm it is legitimate, add it to `policy.yaml`, `make policy`. |

## Where things are

| Need | File |
| --- | --- |
| Policy format, UDP/DNS handling | `policies/README.md` |
| Base image choice, build stages, production flow, diagrams | `README.md` |
| Website (home page, manual) | `site/`; Japanese pages in `site/ja/`. Change both languages together, and when commands, defaults or measured numbers change |
| Attack demo with blocking on (README recording `docs/assets/attack-demo.gif`; record it again when the output changes) | `examples/attack-demo/`; test in `tests/demo/` |
| Detection demonstration (RCE), captured logs, eBPF note | `docs/detection-demo.md` (ja: `docs/detection-demo.ja.md`) |
| Detection rules shared by all images | `policies/falco/hardbase_rules.yaml` |
| Rule generator and `status` | `os/sentinel/src/policy.go`, `status.go` |
| Blocking: kernel checks, loader, `on_violation` | `os/sentinel/bpf/enforce.bpf.c`, `os/sentinel/src/enforce.go`, `violation.go`; test in `tests/enforce/` |
| Kubernetes manifests, limits, NetworkPolicy generator | `k8s/README.md`, `os/sentinel/src/k8s.go`; test in `tests/k8s/` |
| Kubernetes monitoring: pods from the API, `-platform kubernetes -mode report`; blocking: `-mode container` | `k8s/monitoring/`, `k8s/components/blocking/`, `os/sentinel/src/kube.go`, `kube_early.go` (policy in force before the start) |
| How the enforcer runs (`ENFORCE`), host installer, reports to sentinel | `os/sentinel/enforcer/`, `os/sentinel/src/report.go` |
| Build-time check | `os/tools/harden-check.sh` |
| Vulnerability scan and its coverage check | `os/tools/scan-image.sh` |
