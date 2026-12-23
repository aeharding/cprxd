# cprxd — Engineering & Clean-Room Invariants (`AGENTS.md`)

All contributors and automated tools working in `aeharding/cprxd` **must** obey every rule in this file without exception.

---

## 1. Clean-Room, Licensing & Head-Unit Independence

1. **Strict Clean-Room GPL-3.0-or-later:** All code in `cprxd` is original clean-room Rust licensed under **`GPL-3.0-or-later`** (with `SPDX-License-Identifier: GPL-3.0-or-later` headers). Never read, reference, or copy proprietary or non-GPL CarPlay implementations or OEM blobs.
2. **Head-Unit Agnostic (Zero Mazda Dependencies):** `cprxd` is a standalone Wireless CarPlay receiver for any Linux board — never couple to Mazda VIP SPI, `mzdd`, `greenlight`, or `/run/mzd/*` sockets (all `cprxd`-owned sockets live strictly under `$CPRX_RUN_DIR`, default `/run/cprxd/{control,hid}.sock`, with external H.264 sink configured via `--vpu-sock`).
3. **Zero Private Environment Leaks:** Never commit private RFC1918 LAN/VPN IPs, local lab hostnames, personal home paths, device MACs/UDIDs/PSKs, or internal agent IDs.

## 2. Sidecar Design Principles

`cprxd` mirrors the `mzd-kit` / `greenlight` boundary principles for Wireless CarPlay:

1. **Absorb Apple/iOS quirks below `/run/cprxd/*`:** Handle HAP/iAP2/RTSP/AirPlay framing, iOS version differences, and reconnect noise once inside `cprxd` so host compositors see clean, predictable NDJSON events and Annex-B H.264 frames.
2. **Report observations; leave policy to the host:** Emit normalized facts from the phone (session/mode/call/route/alt-audio state, `RadioPriority`, and phone-provided metadata/time with validity and freshness) instead of encoding head-unit UX or hardware arbitration policy. With `--bt-coex-path=none`, never touch `/sys` directly — emit `RadioPriority` and let the platform supervisor act.
3. **Bridge CarPlay; leave Linux and the host OS alone:** Own only the CarPlay protocol and `/run/cprxd/*`; display compositing, DRM/KMS, input capture, host audio routing, and system-clock policy stay owned by the host. Keep all internal timeouts and PLLs on `CLOCK_MONOTONIC` so host wall-clock changes cannot disrupt sessions.
4. **Be explicit about what's proven & document footguns:** Back protocol claims with golden wire fixtures (`fixtures/`) and silicon verification, and document sharp edges, iOS quirks, and unfixable phone behaviors in `docs/WIRE_SPEC.md` and `docs/IPC_V1.md`.

## 3. Fail-Loud Hierarchy (Non-Negotiable Invariant)

**`fail loud compile time >>>> fail loud runtime >>>> swallowing`**

1. **Fail loud at compile time first:** Use `compile_error!`, `#[must_use]`, strong types, exhaustive `match`, and build/ABI gate assertions whenever an invalid build configuration or contract violation can be caught statically (for example, refusing to compile or build ARMv7 Linux `cprxd` without **both** `--features bluez-dbus,arm-neon` and verifying ELF/BlueZ/NEON invariants in `scripts/build-armhf-repro.sh` and `scripts/verify-armhf-abi.sh`).
2. **Fail loud at runtime second:** When a failure can only be detected at runtime (I/O, D-Bus, audio decrypt/decode/uplink TX, thread spawn, malformed IPC/HID packets, missing OEM icons, unexpected RTSP/audio `SETUP` or Wi-Fi iAP2 rejection), emit explicit, structured, rate-limited/bounded diagnostics (`LIFE` / `ERR` + flight-recorder counters) with actionable fields or propagate `Result`.
3. **Never silently swallow errors (P1 Blocking Review Items):** The following are automatic **P1 blocking defects** in code review:
   - Silent command, IPC, HID, audio, Bluetooth, or hardware error swallows (`let _ = ...`, `.ok()`, or bare `return`/`continue` dropping meaningful errors without logging or propagation).
   - Unlogged error/drop discards on outbound command/HID/IPC/event dispatch paths (high-leverage send/dispatch APIs MUST carry `#[must_use]` so ignoring `false` or `Err` fails compilation).
   - Silent-degrade ARMv7 feature matrices where `bluez-dbus` or `arm-neon` can be compiled out without an immediate compile-time or build-script failure.
   - Only genuinely benign ignores (expected non-blocking `WouldBlock`/`Interrupted`, peer disconnect `BrokenPipe`, best-effort shutdown unlink/close, or infallible `fmt::Write` into `String`) are permitted, and should stay narrowly scoped.

## 4. Greenfield Dependencies & Protocols Only — Delete Legacy With Prejudice

- `cprxd` is a greenfield project — choose modern, minimal, actively maintained dependencies and protocols, and **delete legacy compatibility shims with prejudice** unless strictly mandated by Apple CarPlay / iAP2 / HAP / AirPlay protocol interoperability with iOS devices.
- Keep strictly single-purpose, lean crates: stripped ARMv7 `cprxd` carries a `< 3.0 MiB` soft bloat-regression guardrail alongside hard ABI invariants (`GLIBC <= 2.34`, `0 libatomic`, zero panicking `Instant::now() - Duration` cold-boot subtractions, and zero X11 or desktop framework dependencies).
- **Never code-golf around a soft limit:** Do not distort idiomatic, maintainable code (for example, hand-rolling boilerplate deserializers, stripping diagnostics, or obfuscating logic) just to squeeze under a soft CI size cap or heuristic threshold. When legitimate functionality approaches or exceeds a soft limit, inspect what grew, verify there is no unintended bloat or performance/boot-time regression, justify the delta clearly, and raise the soft guardrail cleanly. Only hard physical, flash-partition, protocol, or ABI boundaries are rigid ceilings.

## 5. Mandatory Verification Gate

Before committing or opening a PR, all of the following **must** exit `0`:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```
