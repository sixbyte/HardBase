# templates/

Starting points for your own hardened services. See "Building your own hardened image" in the top-level [README](../README.md) for the full walkthrough.

| Template | Use it for |
| --- | --- |
| `static-app/` | Apps you build yourself that link statically (Go, Rust, C) → `base-static` |
| `dynamic-app/` | Dynamically linked apps or existing software from apt / official images → `base-glibc` |

Ready-made, working services built from these patterns are in [`services/`](../services): `nginx`, `postgres`, `redis`, `sample-web`.
