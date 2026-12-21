# SecureOS

[日本語](README.ja.md)

A template repository for building **minimal, hardened container images** for Docker and Kubernetes, with built-in **security monitoring** that sends detections and container start/stop logs to syslog or your SIEM.

- **Minimal OS images**: `base-static` (~1 MB) and `base-glibc` (~23 MB). No shell, no package manager, no coreutils, non-root by default.
- **Hardening enforced at build time**: every service image goes through `harden-check.sh`. The build fails if the image contains a shell, a package manager, setuid files, world-writable paths or executables you did not allow.
- **Hardening enforced at run time**: read-only root, all capabilities dropped, `no-new-privileges`, resource limits.
- **sentinel**: a monitoring agent that reports container start/stop, `exec` into containers, hardening violations and (optionally) Falco kernel-level detections to stdout, syslog (RFC 5424) and SIEM webhooks.
- **Ready-made services**: nginx, PostgreSQL, Redis and a sample web app, enabled by uncommenting a block in `compose.yaml`.

## Quick start

```sh
docker compose up -d
```

This builds the minimal OS images and starts sentinel. No application runs yet: the repository top is the OS layer only.

To try a complete stack (nginx → web app → PostgreSQL / Redis):

```sh
cd examples/full-stack
docker compose up -d
curl http://127.0.0.1:8080/        # static page served by nginx
curl http://127.0.0.1:8080/app/    # proxied to the sample web app
```

## Repository layout

| Path | Contents |
| --- | --- |
| `compose.yaml` | The OS layer (minimal images + sentinel), with commented-out blocks for nginx, PostgreSQL, Redis and a sample web app |
| `os/base-static/`, `os/base-glibc/` | The minimal OS images |
| `os/sentinel/` | The monitoring agent (Go) |
| `os/tools/` | Build helpers: `collect.sh` copies executables plus their shared libraries, `harden-check.sh` is the build-time check |
| `services/` | Hardened service definitions: `nginx`, `postgres`, `redis`, `sample-web` |
| `templates/` | Dockerfile templates for your own services |
| `examples/full-stack/` | A complete stack with every service enabled, plus the log output test |
| `policies/` | Falco rules for SecureOS; seccomp and workload profiles (planned) |
| `.github/workflows/` | CI, weekly rebuild, daily vulnerability scan |

## Adding nginx, PostgreSQL and Redis

Open `compose.yaml` and uncomment the block of each service you want. Each block lists the other lines it needs:

| Service | Uncomment | Image size |
| --- | --- | --- |
| nginx | `nginx`, network `frontend` | ~42 MB |
| Sample web app | `web`, networks `frontend` and `backend` | ~22 MB |
| PostgreSQL 17 | `db`, `db-init`, `secrets-init`, network `backend`, the `volumes:` section | ~130 MB (official image: ~670 MB) |
| Redis 8 | `redis`, `secrets-init`, network `backend`, the `volumes:` section | ~79 MB |

Then run `docker compose up -d` again. Passwords for PostgreSQL and Redis are generated on first start and stored in per-service volumes. The distroless database image has no shell, so `initdb` runs once in a short-lived `db-init` container based on the official image. Only the hardened image keeps running.

Put your static files in `services/nginx/static/`. nginx serves them on `/` and proxies `/app/` to the `web` service.

## Building your own hardened image

Every service uses the same 4-stage Dockerfile:

1. **build**: a regular image with a shell and apt. Install, compile and configure as you like. Nothing from this stage is shipped.
2. **runtime**: `FROM base` (the minimal OS) plus only the files you copy in.
3. **check**: runs `harden-check.sh` on the runtime filesystem with the list of executables you allow. Any violation fails the build.
4. **final**: the runtime image plus the check result in `/etc/secureos/hardened`, running as non-root.

Steps:

1. Pick a starting point.
   - Your own Go, Rust or C app: `templates/static-app/`
   - Existing software (apt packages or an official image): `templates/dynamic-app/`, or copy the closest of `services/nginx`, `services/postgres` and `services/redis`
2. Copy it to `services/<name>/` and fill in the `TODO`s. For existing software, list its executables and config files in the `collect.sh` call; their shared libraries are found and copied automatically.
3. Add the service to `compose.yaml` (copy the `nginx` block and change the names):
   ```yaml
   myservice:
     <<: [*hardening, *tmp]
     image: ${REGISTRY:-secureos}/myservice:${TAG:-dev}
     build:
       context: ./services/myservice
       additional_contexts:
         <<: *contexts
         base: service:base-glibc      # or service:base-static
     networks: [backend]
   ```
4. Declare everything that must be writable as a `tmpfs` or a volume. If the software really needs a capability, add only that one with `cap_add`, and allow it for sentinel with the label `secureos.allow-caps: "NAME"`.
5. Run `docker compose up -d --build`. If the hardening check fails, the error names the file that must not be in the runtime image.
6. Add the service's executables to `secureos_allowed_binaries` in `policies/falco/secureos_rules.yaml`, and the service to the CI matrix in `.github/workflows/images.yml`.

When porting existing software:

- `docker-entrypoint.sh` scripts need a shell and cannot be used. Do the same work with config files and command-line flags.
- Initialization that needs a shell (database init and similar) goes into a one-shot container based on the official image, like `db-init`.
- If the data directory must keep the software's usual UID, ship a matching `/etc/passwd` (see `services/postgres/prepare.sh`).

## Security monitoring and log output

sentinel runs with the OS layer and reports these events:

| Event | Severity | Source |
| --- | --- | --- |
| `container.start` / `stop` / `die` / `restart` / `oom` / `unhealthy` | info to medium | Docker events |
| `detection.container_exec`: `docker exec` into a container (health checks are ignored) | high for SecureOS images | Docker events |
| `detection.hardening_violation`: a SecureOS image running privileged, as root, with a writable root, extra capabilities, host namespaces or the Docker socket | high | Docker events |
| `detection.runtime`: unexpected process, fileless execution, unexpected write, credential read, privileged syscall, outbound traffic from a datastore | medium to critical | Falco (optional) |
| `agent.start` / `stop` / `heartbeat` / `docker_disconnected` | info to medium | sentinel |

sentinel reads Docker only through `docker-socket-proxy`, which allows `GET` requests for events and containers and nothing else.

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

## Builds without access to deb.debian.org

The OS images run `apt-get upgrade` on every build to pick up security fixes. Where apt is unreachable, skip it and use a builder image that already contains the needed packages:

```sh
APT_UPGRADE=0 BUILDER_IMAGE=golang:1.27-trixie docker compose up -d
```

## CI and automated maintenance

| Workflow | When | What |
| --- | --- | --- |
| `images.yml` (PR) | Pull requests | Lint, build (incl. hardening check), vulnerability scan, smoke test, log output test |
| `images.yml` (main, weekly) | Push to main; Mondays 03:00 JST | Multi-arch (amd64, arm64) build without cache, push to GHCR, Cosign keyless signing, SBOM and provenance |
| `scan.yml` | Daily 06:00 JST | Scans the published images; fixable HIGH/CRITICAL findings trigger a rebuild and an issue |
| `renovate.json` | Mondays | Update PRs for Go, base images and Actions (Actions pinned to SHAs; database major versions as separate PRs) |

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

## Roadmap

- Per-service seccomp profiles and workload allow-lists generated by learning
- Kubernetes manifests (Kustomize) and Argo CD
- Immutable node OS
