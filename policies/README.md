# policies/

Detection and restriction policies (see "Detection layer" in the design doc).

- `falco/` — Falco rules for SecureOS (`secureos_rules.yaml`) and the output config that sends alerts to sentinel. Enabled with `docker compose --profile falco up -d`. Add the executables of every new service to `secureos_allowed_binaries`.
- `seccomp/` — per-service seccomp profiles generated from learning (planned). Reference them with `security_opt` in compose.
- `profiles/` — per-workload allow-list `WorkloadProfile` (planned).

Until per-service seccomp profiles exist, Docker's default seccomp profile is used.
