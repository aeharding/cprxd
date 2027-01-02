# cprxd

Clean-room, `GPL-3.0-or-later` Wireless CarPlay Receiver sidecar daemon written in pure Rust for Linux (desktop, Raspberry Pi, and embedded ARMv7-A Cortex-A9 `+neon` head units).

## 5-Line Linux Quickstart

```bash
cargo build --release -p cprxd --features bluez-dbus
CPRX_PASS="MyCarPlayPsk1234" ./target/release/cprxd \
  --run-dir /run/cprxd --vpu-sock /run/cprxd/vpu-stream.sock \
  --iface wlan0 --ssid "CarPlay-AP" --width 800 --height 480 --alsa-dev hw:0,0
# Connect any JSON client to /run/cprxd/control.sock, send ASCII touch/knob to /run/cprxd/hid.sock,
# and read [u32_le len][H.264 Annex-B] frames on --vpu-sock (or send SIGUSR1 to dump the 64 KiB flight recorder).
```

## How the 3 Repos Snap Together

```text
OpenMZD/mzd-kit                    Reusable Mazda Gen-1 platform: boot/, bsp/, mzdd/, sdk/ (mzd-vm, mzd-pack)
        │  pinned mzd-kit-base + binary /run/mzd/* API (0750, L1-binds-all)
        ▼
OpenMZD/greenlight                 Flagship daily-driver infotainment OS (pure Guest UI; zero board/kernel dup)
        ▲  optional pinned mzd-pack sidecar layer (/run/cprxd/{control,hid}.sock)
OpenMZD/cprxd (this repo)          Standalone head-unit-agnostic GPL-3.0 Wireless CarPlay receiver (zero Mazda deps)
```

- `mzd-kit` owns `/run/mzd/*` (`0750`, L1-binds-all, pure zero-JSON binary C-ABI + `camera.shm` + `mzdd`-owned `/run/mzd/healthy` + sole sysfs `bt_coex_state`).
- `cprxd` stays strictly head-unit-agnostic & quarantined at `/run/cprxd/{control,hid,gps}.sock` (`cprxd` binds all three `0660`; connects to `--vpu-sock /run/mzd/vpu-stream.sock` as a client when layered onto `mzd-kit`).
- `greenlight` is the pure Guest UI/OS consuming pinned `mzd-kit-base` + optional `cprxd` `mzd-pack` sidecar layer (`--vpu-sock /run/mzd/vpu-stream.sock --nav-split`).

## Architecture

- **`cprx-os`**: Shared POSIX/Linux OS primitives (`CLOCK_MONOTONIC` helpers, dual-stack TCP/UDP/QoS/keepalive/quickack helpers, symlink-safe Unix socket binding + RAII path guard, and `eventfd`/self-pipe `WakeNotifier`).
- **`cprx-mfi`**: Hardware Apple MFi 2.0C I2C driver (`/dev/i2c-* @ 0x10`, optional configurable GPIO wake pulse, 500 µs turnaround, boot-once DER X.509 certificate cache, mutex-serialized RSA signing).
- **`cprx-hap`**: HAP TLV8, zero-alloc 2-block-interleaved ARMv7 NEON ChaCha20-Poly1305 AEAD (`AT_HWCAP` guarded), HKDF-SHA-512 session/stream key derivation, Pair-Setup (SRP-6a 3072-bit), Pair-Verify (X25519 + Ed25519), optional MFi-SAP v1 `/auth-setup`, encrypted `<= 1024 B` TCP framing, and atomic `0600` UTF-8 JSON v1 pairing & Bluetooth peer store.
- **`cprx-iap2`**: 802.11 Wireless CarPlay Vendor IE (`00:A0:40`), iAP2 Link Layer (`0xFF 0x5A`), Control Session (`0x40 0x40`) auth / identification / Wi-Fi credential handoff (`0x5703`) / Location (`0xFFFA..0xFFFC`) / RouteGuidance (`0x5200..0x5203`) / CallState (`0x4154..0x4156`), and dual server+client BlueZ D-Bus profile & non-blocking `ConnectProfile` manager.
- **`cprx-rtsp`**: Clean-room RFC 6762/6763 mDNS responder (`_airplay._tcp` + `_carplay-ctrl._tcp` browser), active IPv4-first `_carplay-ctrl._tcp` HTTP/1.1 `GET /ctrl-int/1/connect` inviter with `fe80::` Happy-Eyeballs fallback, zero-bloat `bplist00` codec, dual-stack RTSP/1.0 server (`AC_VO` `0xC0`, iOS 15/18/26 `txtAirPlay`, `PAUSE`, `FLUSHBUFFERED`, `GET_PARAMETER volume`), Apple RTCP TimeSync (`0xD2`/`0xD3`), and `AC_BE` (`0x00`, opt-in `AC_VO`) Reverse Event TCP channel (stop-and-wait mid-drag touch default with bounded rotary/edge pipelining).
- **`cprx-media`**: Zero-alloc NEON Screen H.264 AVCC→Annex-B pipeline (`--vpu-sock`, `AC_VI` `0x80`, unlocked TCP DRS), encrypted RTP Audio RX/TX (`100`/`101`/`102` + duplex uplink mic `AC_BE` `0x00`), 100% GPL-3.0-compatible codecs (ARMv7 NEON `vrev16.8` L16 BE PCM + MPL-2.0 `symphonia-codec-aac` AAC-LC + BSD-3-Clause pure-Rust `opus-pure`), real-time 48 kHz stereo mixer with dB→linear ducking, spoken-navigation `AltAudioState` classifier, opt-in `--nav-split` 20 ms L/R split, and direct Linux kernel ALSA PCM ioctl driver (`/dev/snd/pcmC<card>D<dev>{p,c}`).
- **`cprx-hid`**: Configurable-geometry USB HID 1.11 descriptors (5 devices, default `800×480`), zero-latency direct 4-slot multi-touch passthrough with pre-Up velocity flush, pipelined rotary knob coalescer, ordered deadline-driven synthetic HID pulse queue, and symlink-safe Unix `SOCK_DGRAM` (`/run/cprxd/hid.sock`, `0660`) HID bridge.
- **`cprxd`**: Main sidecar daemon binding `/run/cprxd/{control,hid,gps}.sock` (`0660`, symlink-safe), emitting `RadioPriority` / `SessionState` / `ModesChanged` / `AltAudioState` / `DiagDump`, handling `SetPairingMode` / `ForgetDevice` / `ClearPairings` / `DumpDiag`, and maintaining a bounded 64 KiB in-memory flight recorder (`SIGUSR1`).

## Building & Testing

```bash
# Run full workspace format, clippy, and unit/E2E/fixture test gates
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked

# Cross-compile stripped ARMv7 Cortex-A9 + NEON release binary (< 3.0 MiB soft guardrail, GLIBC <= 2.34, zero libatomic)
cargo xtask build-armhf --out-dir ./target-armhf

# Run standalone simulated CarPlay daemon locally on macOS or Linux (no phone/BT/Wi-Fi/MFi needed)
cargo run -p cprxd -- --sim --run-dir /tmp/cprxd-sim --sim-auto-attach
# Or drive deterministic headless CI scenarios with --sim-script scenario.sim (docs/IPC_V1.md §10)
```

### Installing Prebuilt Host Simulator Binaries (macOS ARM64 & Linux x86_64)

Each GitHub Release publishes standalone, stripped host simulator binaries alongside the reproducible ARMv7 target assets, all verified in a single `SHA256SUMS` manifest:

```bash
# Apple Silicon macOS:
curl -fsSLO https://github.com/OpenMZD/cprxd/releases/latest/download/cprxd-sim-macos-arm64
curl -fsSLO https://github.com/OpenMZD/cprxd/releases/latest/download/SHA256SUMS
grep ' cprxd-sim-macos-arm64$' SHA256SUMS | shasum -a 256 -c -
chmod +x cprxd-sim-macos-arm64
./cprxd-sim-macos-arm64 --sim --run-dir /tmp/cprxd-sim --sim-auto-attach

# Linux x86_64:
curl -fsSLO https://github.com/OpenMZD/cprxd/releases/latest/download/cprxd-sim-linux-x86_64
curl -fsSLO https://github.com/OpenMZD/cprxd/releases/latest/download/SHA256SUMS
grep ' cprxd-sim-linux-x86_64$' SHA256SUMS | sha256sum -c -
chmod +x cprxd-sim-linux-x86_64
./cprxd-sim-linux-x86_64 --sim --run-dir /tmp/cprxd-sim --sim-auto-attach

# Or build from a GitHub release tarball on any host architecture:
curl -fsSL https://github.com/OpenMZD/cprxd/archive/refs/tags/v0.4.9.tar.gz | tar -xz
cargo install --locked --path cprxd-0.4.9/crates/cprxd
```

> **Note on `cargo install --git`:** Because `OpenMZD/cprxd` uses Git's SHA-256 object format, `cargo install --git https://github.com/OpenMZD/cprxd.git cprxd` is not yet supported by Cargo's `libgit2` backend. Use the prebuilt `cprxd-sim-*` release binary or the GitHub `.tar.gz` archive above instead.

## CLI Options

```text
cprxd [OPTIONS]
  -h, --help                     Print usage and exit
  -V, --version                  Print version, NEON, and BlueZ D-Bus status
  --self-test                    Run NEON ChaCha20-Poly1305 + MFi 2.0C self-tests
  --self-test-neon               Run ChaCha20-Poly1305 vector & throughput self-test
  --self-test-mfi                Run MFi 2.0C I2C certificate & signing self-test
  --run-dir <dir>                Runtime socket directory (default /run/cprxd, mode 0750)
  --control-sock <path>          Unix SOCK_STREAM control socket (default <run-dir>/control.sock)
  --hid-sock <path>              Unix SOCK_DGRAM HID socket (default <run-dir>/hid.sock)
  --gps-sock <path>              Unix SOCK_DGRAM NMEA GPS socket (default <run-dir>/gps.sock)
  --vpu-sock <path>              H.264 Annex-B video sink socket (default <run-dir>/vpu-stream.sock)
  --width <px> / --height <px>   Display geometry (default 800x480)
  --width-mm <mm> / --height-mm  Optional display physical size in mm (50..=600)
  --nav-split / --no-nav-split   Enable/disable 20 ms L-nav / R-media split (default off)
  --start-audio-output-unready   Start with audio_output_ready=false until IPC set_audio_output_ready(true)
  --telephony-aec <on|off>       Enable/disable pure-Rust telephony echo canceller (default on)
  --no-telephony-aec             Disable telephony echo canceller
  --mfi-reset-gpio <num|none>    Optional Linux sysfs GPIO number for active-low MFi wake (default none)
  --homekit <path>               Persistent JSON HAP identity & Bluetooth peer store
  --sim                          Run standalone simulated CarPlay daemon (no phone/BT/Wi-Fi/MFi)
  --sim-script <path>            Run line-oriented scenario script in --sim mode
  --sim-auto-attach              Auto-attach simulated phone 100 ms after first control client
```

Full CLI flags, `CPRX_*` environment variables, NDJSON `v1` schemas, and golden conformance fixtures are specified in [docs/IPC_V1.md](docs/IPC_V1.md).

## Specifications & Fixtures

- [docs/IPC_V1.md](docs/IPC_V1.md): Sidecar IPC v1 & Runtime ABI Specification
- [docs/WIRE_SPEC.md](docs/WIRE_SPEC.md): Clean-Room Wireless CarPlay Wire Protocol Specification
- [fixtures/](fixtures/): Golden `v1` IPC NDJSON and sanitized iOS 15/18/26 wire test vectors

## License

Licensed under the GNU General Public License v3.0 or later ([LICENSE](LICENSE)). All direct and transitive dependencies are `GPL-3.0-or-later`-compatible (`MIT`, `Apache-2.0`, `BSD-3-Clause`, `MPL-2.0`, `Unicode-3.0`).
