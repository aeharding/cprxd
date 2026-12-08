# cprxd — Engineering & Clean-Room Invariants (`AGENTS.md`)

All contributors and automated tools working in `aeharding/cprxd` **must** obey every rule in this file without exception.

---

## 1. Clean-Room, Licensing & Head-Unit Independence

1. **Strict Clean-Room GPL-3.0-or-later:** All code in `cprxd` is original clean-room Rust licensed under **`GPL-3.0-or-later`** (with `SPDX-License-Identifier: GPL-3.0-or-later` headers). Never read, reference, or copy proprietary or non-GPL CarPlay implementations or OEM blobs.
2. **Head-Unit Agnostic (Zero Mazda Dependencies):** `cprxd` is a standalone Wireless CarPlay receiver for any Linux board — never couple to Mazda VIP SPI, `mzdd`, `greenlight`, or `/run/mzd/*` sockets (all `cprxd`-owned sockets live strictly under `$CPRX_RUN_DIR`, default `/run/cprxd/{control,hid}.sock`, with external H.264 sink configured via `--vpu-sock`).
3. **Zero Private Environment Leaks:** Never commit private RFC1918 LAN/VPN IPs, local lab hostnames, personal home paths, device MACs/UDIDs/PSKs, or internal agent IDs.

## 2. Greenfield Dependencies & Protocols Only — Delete Legacy With Prejudice

- `cprxd` is a greenfield project — choose modern, minimal, actively maintained dependencies and protocols, and **delete legacy compatibility shims with prejudice** unless strictly mandated by Apple CarPlay / iAP2 / HAP / AirPlay protocol interoperability with iOS devices.
- Keep strictly single-purpose, lean crates: stripped ARMv7 `cprxd` stays `< 2.0 MiB`, `GLIBC <= 2.34`, `0 libatomic`, zero panicking `Instant::now() - Duration` cold-boot subtractions, and zero X11 or desktop framework dependencies.

## 3. Mandatory Verification Gate

Before committing or opening a PR, all of the following **must** exit `0`:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
