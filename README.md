<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/hero-dark.png">
  <img alt="HardBase — containers with nothing for an attacker to use" src="docs/assets/hero-light.png" width="860">
</picture>

<br>

**Minimal, hardened container images with built-in security monitoring.**
Build nginx, PostgreSQL, Redis or your own app into images that have no shell, no package
manager and nothing an attacker can pivot through — then watch every container from one agent
that reports to your SIEM.

[![images](https://github.com/sixbyte/HardBase/actions/workflows/images.yml/badge.svg)](https://github.com/sixbyte/HardBase/actions/workflows/images.yml)
![hardening: build-enforced](https://img.shields.io/badge/hardening-build--enforced-16a34a)
![runtime: read--only · non--root · cap--drop ALL](https://img.shields.io/badge/runtime-read--only%20%C2%B7%20non--root%20%C2%B7%20cap--drop%20ALL-0ea5e9)
![monitoring: syslog · SIEM](https://img.shields.io/badge/monitoring-syslog%20%C2%B7%20SIEM-f97316)
[![license: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-64748b)](LICENSE)

[Website and manual](https://sixbyte.github.io/HardBase/) · [日本語](README.ja.md) · For AI coding agents: [AGENTS.md](AGENTS.md)

</div>

---

## See it stop an attack

The same break-in, first in an ordinary container, then in a HardBase container with blocking
turned on:

<div align="center">
<img alt="Six moves of an attacker succeed in an ordinary container. In a HardBase container all six are blocked and reported." src="docs/assets/attack-demo.gif" width="860">
</div>

<sub>A real run, recorded on Linux with `ENFORCE=container`. The typing is simulated and waiting times are shortened.</sub>

**Try it yourself.** You need Linux and Docker with Compose v2.24.7+. The first build took about 80 seconds on a GitHub Actions runner.

```sh
git clone https://github.com/sixbyte/HardBase && cd HardBase/examples/attack-demo
export ENFORCE=container                 # turn blocking on (it is off by default)
docker compose up -d --build

docker compose run --rm ordinary         # the attack in an ordinary container
docker compose run --rm hardbase         # the same attack in a HardBase container
docker compose logs sentinel | grep -o 'Blocked in [^"]*'   # what your SIEM would receive

docker compose down -v                   # remove the demo
```

- **What the "attack" is:** a [small program](examples/attack-demo/src/main.go) that makes the moves of
  an intruder from inside the app's own process. It holds no exploit, and its network has no way out
  of your machine.
- **What stops it:** two moves fail because of the image and its read-only root, also with blocking off. The
  other four are refused by the kernel because they are not in the app's
  [`policy.yaml`](examples/attack-demo/policy.yaml). That part needs `ENFORCE` and a kernel 5.15+
  with BTF and cgroup v2, the default on current Ubuntu, Debian and RHEL. We have not tested Docker
  Desktop on macOS or Windows.

More: [turning blocking on for your services](#blocking-what-the-policy-does-not-allow) ·
[an earlier test without blocking, step by step](docs/detection-demo.md)

## Why HardBase

Most container breaches don't end at the first bug. The attacker lands in a container and
then reaches for the tools already sitting in the image — a shell, `curl`, a package manager,
a writable filesystem — to pull a second stage, move sideways and dig in. **HardBase removes
those tools and watches for the attempt.**

- **Nothing to pivot through.** Images are built from Debian packages copied into `scratch`:
  no shell, no package manager, no `curl`/`wget`, no coreutils, non-root by default. The
  hardened `nginx` image ships **1** executable; the official `nginx` image ships **450**.
- **Hardening enforced at build time.** Every image passes `harden-check.sh` or the build
  fails. It rejects a shell, a package manager, setuid files, world-writable paths or any
  executable you did not list in `policy.yaml`.
- **Hardening enforced at run time.** Read-only root, all capabilities dropped,
  `no-new-privileges`, `noexec` tmpfs, resource limits, data tier on an internet-less network.
- **A policy per service.** One `policy.yaml` declares what a service may execute, write,
  listen on and connect to. The same file fails the build on surprises and becomes Falco
  rules that report anything outside it — an nginx that suddenly dials out, a write where
  there should be none.
- **Docker Compose or Kubernetes.** The same images and the same `policy.yaml` files run on
  [both](#running-on-kubernetes). On Kubernetes the policies also become NetworkPolicies.
- **One monitoring agent → your SIEM.** `sentinel` reports container start/stop, `exec` into
  containers, hardening violations and (optionally) Falco kernel-level detections to stdout,
  syslog (RFC 5424) and SIEM webhooks.
- **One command to see your posture.** `make status` prints, for every container, how it is
  hardened, what it may do and what gets reported.

| | Official `nginx:1.29` | `hardbase/nginx` |
| --- | --- | --- |
| Image size | ~240 MB | **~29 MB** |
| Executable files | 450 | **1** (`/usr/sbin/nginx`) |
| setuid / setgid files | 11 | **0** |
| Shell / package manager | yes | **none** |
| Root filesystem at runtime | writable | **read-only** |

<sub>Measured in this repository on 2026-12-25 on amd64: size from `docker images`, file counts from the exported filesystem of `nginx:1.29-trixie` and `hardbase/nginx:dev`.</sub>

## Quick start

```sh
docker compose up -d
```

This builds the minimal OS images and starts the monitoring (`enforcer` and `sentinel`). No application runs yet: the
repository top is the OS layer only.

To try a complete stack (nginx → web app → PostgreSQL / Redis):

```sh
cd examples/full-stack
docker compose up -d
curl http://127.0.0.1:8080/        # static page served by nginx
curl http://127.0.0.1:8080/app/    # proxied to the sample web app
```

Requirements: Linux, Docker Engine 24+ with Compose v2.24.7+, `make`, `curl`. Falco (optional,
for kernel-level detections) also needs a kernel with eBPF/BTF (5.8+) and permission to run a
privileged container.

## How it works

```mermaid
flowchart LR
    subgraph host["Docker host"]
        sock[("/var/run/docker.sock")]
        enforcer["enforcer<br/>container or host service"]
        sentinel["sentinel<br/>(base-static)"]
        falco["Falco (optional)<br/>eBPF, privileged"]
        subgraph frontend["network: frontend"]
            nginx["nginx<br/>(base-glibc)"]
        end
        subgraph backend["network: backend (internal, no internet)"]
            web["web app<br/>(base-static)"]
            db[("PostgreSQL<br/>(base-glibc)")]
            redis[("Redis<br/>(base-glibc)")]
        end
    end
    user(("client")) -->|"127.0.0.1:8080"| nginx
    nginx -->|"/app/"| web
    web --> db
    web --> redis
    sock -. "events, inspect" .-> enforcer
    enforcer -->|"events, state"| sentinel
    enforcer -. "blocks what the policy<br/>does not allow (optional)" .-> frontend
    enforcer -.-> backend
    falco -->|"alerts over HTTP :2801/falco"| sentinel
    sentinel -->|"JSON Lines"| stdout["stdout<br/>docker compose logs"]
    sentinel -->|"RFC 5424"| syslog["syslog / SIEM"]
    sentinel -->|"JSON / Splunk HEC"| webhook["SIEM webhook"]
```

- Every application container runs from a minimal HardBase image with no shell, read-only root, no capabilities and a non-root user.
- sentinel, which talks to the outside, never touches the Docker socket. The enforcer reads Docker, reports to sentinel and accepts no connection from anywhere.
- The `backend` network is `internal`, so databases cannot reach the internet even if compromised.
- Detections and container start/stop events go to every configured output at once.

How a detection travels:

```mermaid
sequenceDiagram
    participant A as Attacker / operator
    participant D as Docker engine
    participant E as enforcer
    participant S as sentinel
    participant F as Falco (optional)
    participant L as syslog / SIEM
    A->>D: docker exec nginx sh
    D-->>A: fails: no shell in the image
    D->>E: event exec_create "sh"
    E->>E: health check? sentinel status? otherwise detection
    E->>S: detection.container_exec
    S->>L: detection.container_exec (high)
    Note over F: kernel level, if enabled
    F->>S: unexpected process / write / connection
    S->>L: detection.runtime (critical)
```

## Repository layout

| Path | Contents |
| --- | --- |
| `compose.yaml` | The OS layer (minimal images + sentinel + enforcer), with commented-out blocks for nginx, PostgreSQL, Redis and a sample web app |
| `os/base-static/`, `os/base-glibc/` | The minimal OS images |
| `os/sentinel/` | sentinel and the enforcer (one Go program); `enforcer/` holds its settings per `ENFORCE` value and the host installer |
| `os/tools/` | Build helpers: `collect.sh` copies executables plus their shared libraries, `harden-check.sh` is the build-time check |
| `services/` | Hardened service definitions: `nginx`, `postgres`, `redis`, `sample-web` |
| `templates/` | Dockerfile templates for your own services |
| `examples/attack-demo/` | The attack demo at the top of this page |
| `examples/full-stack/` | A complete stack with every service enabled, plus the log output test |
| `policies/` | Policy format and samples, Falco rules for HardBase; seccomp and workload profiles (planned) |
| `k8s/` | The services on Kubernetes (Kustomize), with NetworkPolicies generated from `policy.yaml`, and their monitoring |
| `site/` | The website: home page and manual in English and Japanese (static files, no build step) |
| `docs/` | The detection demonstration and its captured logs |
| `.github/workflows/` | CI, weekly rebuild, daily vulnerability scan |

## Adding nginx, PostgreSQL and Redis

Open `compose.yaml` and uncomment the block of each service you want. Each block lists the other lines it needs:

| Service | Uncomment | Image size |
| --- | --- | --- |
| nginx | `nginx`, network `frontend` | ~29 MB |
| Sample web app | `web`, networks `frontend` and `backend` | ~24 MB |
| PostgreSQL 17 | `db`, `db-init`, `secrets-init`, network `backend`, volumes `db-data`, `db-secrets`, `redis-secrets` | ~115 MB (official image: ~670 MB) |
| Redis 8 | `redis`, `secrets-init`, network `backend`, volumes `redis-data`, `redis-secrets`, `db-secrets` | ~65 MB |

Then run `docker compose up -d` again. Passwords for PostgreSQL and Redis are generated on first start and stored in per-service volumes. The distroless database image has no shell, so `initdb` runs once in a short-lived `db-init` container based on the official image. Only the hardened image keeps running.

Put your static files in `services/nginx/static/`. nginx serves them on `/` and proxies `/app/` to the `web` service.

## Choosing a base image: base-static or base-glibc

Both images are built from Debian trixie packages copied into `scratch`. They contain no shell, no package manager and no coreutils, and run as `nonroot` (65532) by default.

| | `base-static` | `base-glibc` |
| --- | --- | --- |
| Size | ~1.5 MB | ~24 MB |
| Contents | CA certificates, time zones (UTC, Asia), `/etc/passwd`, `/etc/group`, `/tmp` | everything in `base-static`, plus glibc, libgcc, libstdc++, OpenSSL 3, zlib and the C.UTF-8 locale |
| For | Statically linked binaries: Go (`CGO_ENABLED=0`, or static-pie as in `sample-web`), Rust (musl), static C | Dynamically linked software: nginx, PostgreSQL, Redis, most apt packages, C/C++, Rust (glibc), Python/Node runtimes you copy in |
| Attack surface | Only your binary | Your binary plus the shared libraries above |
| Vulnerability fixes | Rebuild your binary | Weekly rebuild picks up Debian security fixes for the libraries |
| Used here by | `sentinel`, `sample-web` | `nginx`, `postgres`, `redis` |

Rule of thumb: if `ldd your-binary` says "not a dynamic executable", use `base-static`. Otherwise use `base-glibc` and let `collect.sh` copy the extra libraries the binary needs (for example libpcre2 for nginx); they are found with `ldd` at build time.

To switch, change one line in `compose.yaml`:

```yaml
additional_contexts:
  base: service:base-static   # or service:base-glibc
```

## Building your own hardened image

Every service uses the same 4-stage Dockerfile:

1. **build**: a regular image with a shell and apt. Install, compile and configure as you like. Nothing from this stage is shipped.
2. **runtime**: `FROM base` (the minimal OS) plus only the files you copy in.
3. **check**: runs `harden-check.sh` on the runtime filesystem with the executables listed in the service's `policy.yaml`. Any violation fails the build.
4. **final**: the runtime image plus the check result in `/etc/hardbase/hardened`, running as non-root.

Steps:

1. Pick a starting point.
   - Your own Go, Rust or C app: `templates/static-app/`
   - Existing software (apt packages or an official image): `templates/dynamic-app/`, or copy the closest of `services/nginx`, `services/postgres` and `services/redis`
2. Copy it (Dockerfile and `policy.yaml`) to `services/<name>/` and fill in the `TODO`s. Start `policy.yaml` from the closest sample in `policies/examples/`. For existing software, list its executables and config files in the `collect.sh` call; their shared libraries are found and copied automatically.
3. Add the service to `compose.yaml` (copy the `nginx` block and change the names):
   ```yaml
   myservice:
     <<: [*hardening, *tmp]
     image: ${REGISTRY:-hardbase}/myservice:${TAG:-dev}
     build:
       context: ./services/myservice
       additional_contexts:
         <<: *contexts
         base: service:base-glibc      # or service:base-static
     networks: [backend]
   ```
4. Declare everything that must be writable as a `tmpfs` or a volume. If the software really needs a capability, add only that one with `cap_add`, and allow it for sentinel with the label `hardbase.allow-caps: "NAME"`.
5. Run `docker compose up -d --build`. If the hardening check fails, the error names the file that must not be in the runtime image.
6. Run `make policy-check` and `make status` to confirm the policy matches the running container, and add the service to the CI matrix in `.github/workflows/images.yml`.

When porting existing software:

- `docker-entrypoint.sh` scripts need a shell and cannot be used. Do the same work with config files and command-line flags.
- Initialization that needs a shell (database init and similar) goes into a one-shot container based on the official image, like `db-init`.
- If the data directory must keep the software's usual UID, ship a matching `/etc/passwd` (see `services/postgres/prepare.sh`).

## From `docker compose up` to a hardened production environment

### What happens when you run `docker compose up -d --build`

```mermaid
flowchart TD
    up["docker compose up -d --build"] --> base["1. Build the OS images<br/>base-static, base-glibc"]
    base --> b1["2. build stage<br/>regular image with shell + apt<br/>install, compile, configure"]
    b1 --> b2["3. runtime stage<br/>FROM base + only the files you copy"]
    b2 --> b3{"4. check stage<br/>harden-check.sh"}
    b3 -->|"shell, package manager, setuid,<br/>world-writable, unlisted executable"| fail["build fails<br/>the error names the file"]
    b3 -->|"passed"| b4["5. final image<br/>non-root, labels io.hardbase.*"]
    b4 --> run["6. container starts with x-hardening<br/>read_only, cap_drop ALL, no-new-privileges,<br/>limits, noexec tmpfs, internal networks"]
    run --> verify["7. sentinel inspects it on start<br/>policy violation → detection.hardening_violation"]
    verify --> watch["8. continuous monitoring<br/>exec, lifecycle, Falco → syslog / SIEM"]
```

The build stage never ships: only what you copy into the runtime stage reaches the final image, and the check stage proves that nothing dangerous slipped in. Hardening is therefore enforced twice: by the build (what is in the image) and by compose (how the container may run), and sentinel watches that both stay true.

### Development to production

```mermaid
flowchart LR
    dev["Developer<br/>docker compose up -d --build<br/>make status, make test-logging"] -->|"pull request"| ci["CI: images.yml<br/>lint, build + hardening check,<br/>Trivy scan, smoke test, log test"]
    ci -->|"merge to main / version tag / weekly"| pub["Publish to GHCR<br/>amd64 + arm64, Cosign signature,<br/>SBOM, provenance"]
    pub --> prod["Production hosts<br/>docker compose pull<br/>docker compose up -d --no-build"]
    scan["scan.yml daily<br/>Trivy on published images"] -->|"fixable HIGH/CRITICAL"| pub
    reno["Renovate<br/>Go, base images, Actions"] -->|"update PR"| ci
```

Steps for a production host:

1. **Build and verify in development.** `docker compose up -d --build`, then `make status` (every check `OK`) and `make test-logging`.
2. **Merge to main.** CI rebuilds without cache, runs the hardening check again, scans, and publishes signed multi-arch images to `ghcr.io/<owner>/hardbase/<image>:<git sha>` and `:latest`. A version tag publishes `:<version>` as well (see [Releasing a version](#releasing-a-version)).
3. **Point the host at the registry and pin a version.** In `.env` next to `compose.yaml`:
   ```sh
   REGISTRY=ghcr.io/<owner>/hardbase
   TAG=<version>                 # from the Releases page, or a git sha; do not use latest in production
   SYSLOG_ADDR=tls://siem.example.com:6514
   MIN_SEVERITY=low
   ```
4. **Optionally verify the signatures** before rolling out:
   ```sh
   cosign verify ghcr.io/<owner>/hardbase/nginx:<version> \
     --certificate-identity-regexp 'https://github.com/<owner>/<repo>/.github/workflows/images.yml@.*' \
     --certificate-oidc-issuer https://token.actions.githubusercontent.com
   ```
   `<repo>` is the name the GitHub repository had when the image was built.
5. **Deploy without building.** Production hosts need no source build, compilers or apt access:
   ```sh
   docker compose pull
   docker compose up -d --no-build
   ```
6. **Confirm.** `make status` shows the hardening, network and file rules of every running container, and `docker compose run --rm --no-deps sentinel test-event` proves that your SIEM receives events.
7. **Stay updated.** When a new version is released, update `TAG` and repeat step 5. A version is not rebuilt after its release: security fixes arrive with the next version. Between versions, the weekly rebuild and the daily scan refresh only `:latest` and the `:<git sha>` of the current main.

### Releasing a version

First set `newTag` in `k8s/overlays/ghcr` and `k8s/overlays/monitoring-ghcr` to the new version and merge that. Then push a tag of the form `X.Y.Z` (no `v`) on main:

```sh
git switch main && git pull
git tag 1.0.1 && git push origin 1.0.1
```

CI builds, signs and scans every image as `:1.0.1`, then creates the GitHub Release with the merged pull requests as its notes. If an image fails, no release is created. You can also create the tag on the GitHub Releases page; CI then keeps the text you wrote, but the release is visible before its images are ready. Never move or reuse a version tag, and release a new version when the daily scan reports a fixed vulnerability. `1.0.0` predates this: it has no images of that number.

**Moving from `ghcr.io/<owner>/secureos`.** Images were published there until December 2026; newer versions exist only under `ghcr.io/<owner>/hardbase`. On each host, update the checkout (`git pull`), change `REGISTRY` and `TAG` in `.env` together, then repeat step 5. With only `TAG` changed, `docker compose pull` fails and the running containers stay as they are. With `ENFORCE=host`, also run `sudo make enforcer-install`: an older enforcer does not recognise the new image names and would not block them. Containers still running the old images stay monitored and blocked.

## Running on Kubernetes

The same images run on Kubernetes 1.35 or newer:

```sh
kubectl apply -k k8s/overlays/ghcr   # nginx, sample web app, PostgreSQL, Redis
k8s/create-secrets.sh                # generates their passwords
```

The pods run as non-root with a read-only root filesystem and no capabilities, and the API server refuses weaker pods in the namespace. NetworkPolicies generated from each `policy.yaml` refuse all other traffic, if your network plugin enforces them.

Monitoring is a second set, `k8s/monitoring`: one pod per node reports container starts and stops, weak settings and everything outside a `policy.yaml` to syslog or your SIEM. It does not need Falco.

**Violations are reported by default; blocking them is one line in the overlay.** Setup, limits and what has been tested: [k8s/README.md](k8s/README.md).

## Service policies: what each service may do

Each service has a `policy.yaml` next to its Dockerfile, written before the build. It lists the executables, writable paths, listening ports and allowed connections of the service. The same file is used to fail the build on unexpected executables, to generate Falco detection rules, and to show the rules in `make status`.

```yaml
# services/nginx/policy.yaml
image: nginx
executables: [/usr/sbin/nginx]
writable: [/tmp]
network:
  listen: [8080/tcp]          # inbound only
  connect:                    # reverse proxy upstream
    - service: web
      ports: [8080/tcp]
  egress: []                  # no internet: any outbound connection is reported
```

```mermaid
flowchart LR
    pol["policy.yaml"] -->|"executables"| build["build<br/>harden-check.sh"]
    pol -->|"docker compose up<br/>(policy service)"| rules["Falco rules"]
    rules --> falco["Falco"] -->|"anything outside the policy"| sentinel["sentinel"] --> siem["syslog / SIEM"]
    pol --> status["make status"]
```

| Reported | Rule | Severity |
| --- | --- | --- |
| A program outside `executables`, or a failed attempt to run one (e.g. `/bin/sh`) | Unexpected Process / Failed Exec | critical / error |
| A write outside `writable` | Unexpected File Write | error |
| A port opened that is not in `listen` (bind shell) | Unexpected Listen | critical |
| A connection to a container or private address not in `connect` | Unexpected Internal Connection | error |
| A connection to the internet not in `egress` | Unexpected Egress | critical |

Always allowed: Docker's embedded DNS (127.0.0.11), so containers can resolve each other by name, and replies to inbound traffic, including UDP answers sent from a `listen` port. Data hidden inside DNS queries cannot be detected from the destination alone.

HardBase watches containers only. What happens on the server outside them, such as administration and package updates, is not monitored.

These detections need Falco (`docker compose --profile falco up -d`). After editing a policy, run `make policy`; check all policies with `make policy-check`. The full format, how UDP and DNS are handled, and samples for a web server, a reverse proxy, a DNS client and a DNS server are in [policies/README.md](policies/README.md).

## Blocking what the policy does not allow

```sh
echo ENFORCE=container >> .env
docker compose up -d
```

The kernel then refuses what a service's `policy.yaml` does not allow, before it happens, and sentinel reports it. A server process that has been taken over can then still do only what its policy permits: it cannot start another program, create a file elsewhere or open a connection the service never makes.

`on_violation` sets the response for each kind of violation. Without it, everything is blocked and notified:

```yaml
# policy.yaml
on_violation:
  exec:    { action: block }                  # log and block (default)
  file:    { action: allow }                  # log and allow
  network: { action: block, notify: false }   # log and block, no notification
```

| | `action: block` (default) | `action: allow` |
| --- | --- | --- |
| `notify: true` (default) | refused, logged, sent to syslog / SIEM | happens, logged, sent to syslog / SIEM |
| `notify: false` | refused, logged | happens, logged |

| Kind | Covers |
| --- | --- |
| `exec` | Starting a program that is not in `executables`, including from memory |
| `file` | Creating, writing, linking or renaming a file outside `writable` |
| `network` | Connecting or sending outside `connect` / `egress`, listening outside `listen`, ICMP and raw sockets |

Attempts that the image already stops, such as `/bin/sh` or a write to the read-only root, are reported as well.

### Container or host service

`ENFORCE` in `.env` selects how the enforcer runs. sentinel, the policies and the events are the same in every case:

| `ENFORCE` | Runs as | Blocks | Set up |
| --- | --- | --- | --- |
| `off` (default) | container without kernel privileges | no, only monitors | `docker compose up -d` |
| `container` | container | yes | `docker compose up -d` |
| `host` | systemd service | yes | `docker compose up -d`, then `sudo make enforcer-install` |

The host service keeps blocking while Docker restarts or after `docker compose down`, and no `docker` command stops it. In exchange it is installed on every server as root, and updated there: run `sudo make enforcer-install` again after new images. It opens no port. To go back, run `sudo make enforcer-uninstall`, change `ENFORCE` and run `docker compose up -d`.

Coming from a version with `docker-proxy` or `--profile enforce`: set `ENFORCE` (the profile no longer exists) and run `docker compose up -d --remove-orphans` once.

It needs cgroup v2 and a kernel 5.15+ with BTF (the default on current Ubuntu, Debian and RHEL). Falco is not required. `make status` shows whether each check works on the host and which policies are in force; `make test-enforce` tests blocking, allowing and notification end to end. Limits and details: [policies/README.md](policies/README.md#blocking-and-notification-on_violation).

## Security monitoring and log output

sentinel runs with the OS layer and sends these events:

| Event | Severity | Source |
| --- | --- | --- |
| `container.start` / `stop` / `die` / `restart` / `oom` / `unhealthy` | info to medium | Docker events |
| `detection.container_exec`: `docker exec` into a container (health checks are ignored) | high for HardBase images | Docker events |
| `detection.hardening_violation`: a HardBase image running privileged, as root, with a writable root, extra capabilities, host namespaces or the Docker socket | high | Docker events |
| `detection.runtime`: anything outside the service policy (process, write, listening port, internal connection, internet connection), failed command execution, fileless execution, credential read, privileged syscall | warning to critical | Falco (optional) |
| `detection.policy_violation`: something outside the service policy, with `action` (`blocked` / `allowed`) and `blocked_by` (`policy` / `image`) | medium to critical | Enforcer (optional) |
| `agent.enforcer_start` / `degraded` / `failed` / `stop` / `error` / `recovered` | info to high | Enforcer |
| `agent.enforcer_silent`: no report from the enforcer for 90 seconds, so containers are not monitored | high | sentinel |
| `agent.docker_disconnected` | medium | Enforcer |
| `agent.start` / `stop` / `heartbeat` | info to low | sentinel |
| `audit.status_viewed`: someone ran `sentinel status` | info | Docker events |

sentinel has no access to Docker. The enforcer holds the Docker socket, which amounts to root on the host, so it accepts no connection: it only sends to sentinel. Its code only reads events, containers and networks, and leaves out environment variables, which may hold secrets.

Configure destinations with environment variables, for example in a `.env` file next to `compose.yaml`:

| Variable | Example | Notes |
| --- | --- | --- |
| `SYSLOG_ADDR` | `udp://10.0.0.5:514`, `tcp://siem:514`, `tls://siem:6514` | RFC 5424; TCP and TLS use RFC 6587 octet counting |
| `SYSLOG_FACILITY` | `local0` | |
| `WEBHOOK_URL` | `https://siem.example.com/ingest` | Each event is POSTed as JSON |
| `WEBHOOK_AUTH` | `Bearer xxx`, `Splunk xxx` | Sent as the `Authorization` header |
| `WEBHOOK_FORMAT` | `raw`, `splunk-hec` | |
| `MIN_SEVERITY` | `info`, `low`, `medium`, `high`, `critical` | Events below this level are dropped |
| `HEARTBEAT_INTERVAL` | `1h` | Lets the SIEM alert when sentinel goes silent |

Events are always written to stdout as JSON Lines too (`docker compose logs sentinel`). The JSON format is modelled on OCSF.

Kernel-level detection with Falco needs a privileged container for eBPF:

```sh
docker compose --profile falco up -d
```

### Testing log output

```sh
make test-logging
```

This starts the full-stack example with a test receiver, restarts a container, attempts an `exec`, starts a container that breaks the hardening policy, sends a synthetic detection, and checks that every event arrived over both syslog (TCP) and the webhook. To send one test event to your real destinations:

```sh
docker compose run --rm --no-deps sentinel test-event
```

## Checking the security status

One command shows, for every running container, how it is hardened, what it may do and what is reported:

```sh
make status                                         # = docker compose exec sentinel /app/sentinel status
docker compose exec sentinel /app/sentinel status nginx db     # only some services
docker compose exec sentinel /app/sentinel status --json       # for scripts and dashboards
make example-status                                 # the full-stack example
```

Example (abridged):

```text
=== nginx   hardbase/nginx:dev   [running]
  HardBase image, build check passed (harden-check.sh)
  Hardening
    [ OK ] non-root user              65532:65532
    [ OK ] read-only root filesystem
    [ OK ] capabilities               drop ALL; add none
    [ OK ] no-new-privileges
    [ OK ] Docker socket              not mounted
    [ OK ] resource limits            memory 128MiB, cpu 1.0, pids 256
  Processes
    allowed executables : /usr/sbin/nginx
    anything else       : not present in the image (no shell); an attempt is detected
  Files
    denied  : writes anywhere else (read-only root filesystem)
    allowed : /tmp (tmpfs rw,noexec,nosuid,nodev,size=64m)
  Network
    networks   : hardbase-example_frontend (external egress allowed)
    published  : 127.0.0.1:8080 -> 8080/tcp
    can reach  : web via hardbase-example_frontend
  Policy (services/nginx/policy.yaml)
    listen      : 8080/tcp
    connect to  : web 8080/tcp
    internet    : none (any outbound connection is detected)
    always      : Docker DNS 127.0.0.11 (container names), replies on listen ports
  Detection (what gets reported)
    - docker exec into this container -> high
    - process outside allowed executables -> critical  (Falco not running: rule inactive)
    - file write outside writable paths -> error  (Falco not running: rule inactive)
```

| Section | Where the information comes from |
| --- | --- |
| Hardening | The container's runtime settings (`docker inspect`, reported by the enforcer at every change and every 30 seconds): user, read-only root, capabilities, `no-new-privileges`, privileged, host namespaces, Docker socket, seccomp, AppArmor, limits |
| Build check | Label `io.hardbase.hardened=passed`, set only in the final stage after `harden-check.sh` succeeded |
| Processes | `executables` of the service's `policy.yaml`, the same list `harden-check.sh` checked at build time |
| Policy | The service's `policy.yaml` (listen, connect, egress), plus notes where the running container differs: an exposed port or writable mount the policy does not list, or a container the network can reach but the policy does not allow |
| Files | Read-only root plus every tmpfs and volume, with its mode |
| Network | Networks (internal or with egress), published ports, listening ports and which containers share a network |
| Detection | The sentinel rules and, when the `falco` profile is running, the Falco rules that apply to the container |

`status` only reads. Running it with `docker compose exec` is recorded as an `audit.status_viewed` event (info) instead of an exec detection, so viewing the status is still visible in your SIEM. The enforcer's `root` user and Docker socket are expected and marked as such. Third-party images are listed with basic checks.

## Staying up to date

The repository holds no nginx, Redis or PostgreSQL binaries. Every build takes them from the official image and then applies the latest Debian fixes, so rebuilding is all it takes to update:

| | Follows | On a new major version |
| --- | --- | --- |
| nginx | the current stable release (`nginx:stable-trixie`) | switches automatically |
| Redis | the latest 8.x (`redis:8-trixie`) | stays; update PR from Renovate |
| PostgreSQL | the latest 17.x (`postgres:17-trixie`) | stays; the data must be migrated |

CI rebuilds and publishes every week. To update a local build, bypass the cache:

```sh
docker compose build --pull --no-cache && docker compose up -d
```

Running containers keep the old version until they are replaced. The daily scan stays necessary: it reports vulnerabilities found after a build, and those that a rebuild does not fix. Because the same source can produce different versions over time, pin the published image by git SHA in production.

## Builds without access to deb.debian.org

The OS and service images run `apt-get upgrade` on every build to pick up security fixes. Where apt is unreachable, skip it and use a builder image that already contains the needed packages:

```sh
APT_UPGRADE=0 BUILDER_IMAGE=golang:1.27-trixie docker compose up -d
```

## CI and automated maintenance

| Workflow | When | What |
| --- | --- | --- |
| `site.yml` | Push to main that changes `site/` | Publishes the website to GitHub Pages |
| `images.yml` (PR) | Pull requests | Lint, build (incl. hardening check), vulnerability scan, smoke test, log output test, blocking test, deployment to a Kubernetes test cluster |
| `images.yml` (main, weekly) | Push to main; Mondays 03:00 JST | Multi-arch (amd64, arm64) build without cache, push to GHCR, Cosign keyless signing, SBOM and provenance |
| `scan.yml` | Daily 06:00 JST | Scans the published images; fixable HIGH/CRITICAL findings trigger a rebuild and an issue |
| `renovate.json` | Mondays | Update PRs for Go, base images and Actions (Actions pinned to SHAs; database major versions as separate PRs) |

> **What the scan covers.** Debian packages (including the libraries `collect.sh` copies), Go binaries, and nginx, Redis and PostgreSQL themselves, through an SBOM that is matched against the Bitnami vulnerability database. The scan fails if any of these could not be read, so "not scanned" never shows as a pass. Not covered: libraries linked statically into other software (for example jemalloc in Redis), and files you copy in that belong to no Debian package and have no SBOM (add one with `os/tools/record-component.sh`). Vulnerabilities without a fix are not reported.

Install the [Renovate GitHub App](https://github.com/apps/renovate) on the repository to get update PRs.

## Make targets

| Target | What |
| --- | --- |
| `make up` / `make down` | Start or stop the OS layer |
| `make example-up` / `make example-down` / `make example-clean` | Start, stop or delete the full-stack example |
| `make lint` | hadolint on every Dockerfile |
| `make scan` | Trivy on every image |
| `make smoke` | Start the example and check that it answers |
| `make test-logging` | Log output test |
| `make policy` / `make policy-check` | Recompile service policies (and reload Falco) / validate every policy |
| `make test-demo` | Run the attack demo and check that everything is blocked and reported |
| `make test-enforce` | Test that violations are blocked, allowed and notified as configured |
| `make test-enforce-host` | The same with the enforcer as a host service (installs and removes it; needs sudo) |
| `make example-build` | Build the service images |
| `make k8s-policy` / `make k8s-check` | Regenerate the Kubernetes NetworkPolicies and monitoring policies from `policy.yaml` / check that they are up to date |
| `make test-k8s` | Deploy `k8s/` to a new kind cluster and test it (needs kind and kubectl) |
| `sudo make enforcer-install` / `sudo make enforcer-uninstall` | Install or update / remove the host service (`ENFORCE=host`) |
| `make status` / `make example-status` | Security status of every running container (`ARGS="--json"` or service names) |

## Roadmap

- Per-service seccomp profiles and workload allow-lists generated by learning
- Immutable node OS

## License

The code in this repository is licensed under the [Apache License 2.0](LICENSE), except:

| Path | License |
| --- | --- |
| `os/sentinel/bpf/enforce.bpf.c` and `os/sentinel/src/enforce.o` compiled from it | GPL-2.0 or MIT, at your choice. The kernel only lets GPL-compatible programs use some of the functions the enforcer needs |
| `os/sentinel/src/vendor/` | Third-party Go libraries, each under the license in its own directory |

**The built images contain other software that this license does not cover.** nginx, Redis, PostgreSQL and the Debian packages keep their own licenses. Every image carries their texts in `/usr/share/doc/<package>/copyright` and `/usr/share/licenses/`; the build fails if one is missing for a recorded package or component. Check them before you redistribute an image or offer it as a service; Redis 8, for example, is available under RSALv2, SSPLv1 or AGPLv3 ([Redis licenses](https://redis.io/legal/licenses/)).
