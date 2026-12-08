# cprxd

Clean-room, `GPL-3.0-or-later` Wireless CarPlay Receiver daemon written in pure Rust for embedded ARMv7-A Linux automotive head units (dual-core i.MX6 Cortex-A9 `+neon`, CODA960 H.264 VPU, direct kernel ALSA PCM, BlueZ D-Bus, and hardware Apple MFi 2.0C `/dev/i2c-2 @ 0x10`).

## Architecture

- **`cprx-mfi`**: Hardware Apple MFi 2.0C I2C driver (`/dev/i2c-2 @ 0x10`, `GPIO1_IO16` wake pulse, 500 µs turnaround, boot-once DER X.509 certificate cache, mutex-serialized RSA signing).
- **`cprx-hap`**: HAP TLV8, zero-alloc 2-block-interleaved ARMv7 NEON ChaCha20-Poly1305 AEAD (`AT_HWCAP` guarded), HKDF-SHA-512 session/stream key derivation, Pair-Setup (SRP-6a 3072-bit), Pair-Verify (X25519 + Ed25519), optional MFi-SAP v1 `/auth-setup`, encrypted `<= 1024 B` TCP framing, and atomic `0600` pairing store auto-detecting both drop-in 151-byte binary `homekit.bin` (`0x53`) and UTF-8 JSON.
- **`cprx-iap2`**: 802.11 Wireless CarPlay Vendor IE (`00:A0:40`), iAP2 Link Layer (`0xFF 0x5A`), Control Session (`0x40 0x40`) auth / identification (`0x0018` WirelessCarPlay, `0x0014` VehicleInfo) / Wi-Fi credential handoff (`0x5703`) / Location (`0xFFFA..0xFFFC`) / RouteGuidance (`0x5200..0x5203`) / CallState (`0x4154..0x4156`), and dual server+client BlueZ D-Bus profile & non-blocking `ConnectProfile` manager.
- **`cprx-rtsp`**: Clean-room RFC 6762/6763 mDNS responder (`_airplay._tcp` + periodic `_carplay-ctrl._tcp` browser with immediate `fe80::`), active `_carplay-ctrl._tcp` HTTP/1.1 `GET /ctrl-int/1/connect` inviter, zero-bloat `bplist00` codec, dual-stack RTSP/1.0 control server, Apple RTCP TimeSync (`0xD2`/`0xD3`), and stop-and-wait `AC_VO` (`0xC0`) Reverse Event TCP channel with tip-mask-preserving touch coalescing.
- **`cprx-media`**: Zero-alloc NEON Screen H.264 AVCC→Annex-B pipeline (`/run/greenlight/vpu-stream.sock`, `AC_VI` `0x80`, unlocked TCP DRS), encrypted RTP Audio RX/TX (`100`/`101`/`102` + duplex uplink mic `AC_BE` `0x00`, `32 KiB` `SO_SNDBUF`, `> 160 ms` stale drop), 100% GPL-3.0-compatible codecs (ARMv7 NEON `vrev16.8` L16 BE PCM + MPL-2.0 `symphonia-codec-aac` AAC-LC + BSD-3-Clause pure-Rust `opus-pure` encoder/decoder/PLC — zero `fdk-aac`), real-time 48 kHz stereo mixer, spoken-navigation `AltAudioState` classifier (2.5 s stall / 25 s duck watchdogs + Siri/Call preemption), 20 ms smooth Bose L/R channel split, and zero-dependency direct Linux kernel ALSA PCM ioctl driver (`/dev/snd/pcmC<card>D<dev>{p,c}`).
- **`cprx-hid`**: Verbatim byte-aligned USB HID 1.11 descriptors (5 devices), fixed-point 50→60 Hz PWL-EMA 4-slot multi-touch resampler + wait-free 32-bit seqlock Video-Frame PLL (zero 64-bit `libatomic`), spin-before-select Commander Knob coalescer, and `127.0.0.1:49876` UDP HID bridge.
- **`cprxd`**: Main daemon integrating Greenlight OS `v=1` Continuity NDJSON IPC (`/run/greenlight/carplay-continuity.sock` + UDP fallback), validated CRC-32 PNG OEM icons, fail-closed `GREENLIGHT_BENCH_GPS=1`, always-on monotonic `[LIFE]` stderr telemetry, and `BOOT_STAGE` markers.

## Building & Testing

```bash
# Run full host unit + end-to-end loopback integration test suite & clippy
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Cross-compile stripped ARMv7 Cortex-A9 + NEON release binary (< 2 MiB, GLIBC <= 2.34, zero libatomic)
./scripts/build-armhf.sh ./target-armhf/cprxd
```

## CLI Options

```text
cprxd [OPTIONS]
  -h, --help            Print usage and exit
  -V, --version         Print version and runtime NEON status
  --self-test           Run NEON ChaCha20-Poly1305 + MFi 2.0C self-tests
  --self-test-neon      Run ChaCha20-Poly1305 vector & throughput self-test
  --self-test-mfi       Run MFi 2.0C I2C certificate & signing self-test
```

Runtime configuration follows the `GL_*` / `GREENLIGHT_*` contract in [docs/GREENLIGHT_IPC_ABI.md](docs/GREENLIGHT_IPC_ABI.md).

## Specifications

- [docs/WIRE_SPEC.md](docs/WIRE_SPEC.md)
- [docs/GREENLIGHT_IPC_ABI.md](docs/GREENLIGHT_IPC_ABI.md)

## License

Licensed under the GNU General Public License v3.0 or later ([LICENSE](LICENSE)). All direct and transitive dependencies are `GPL-3.0-or-later`-compatible (`MIT`, `Apache-2.0`, `BSD-3-Clause`, `MPL-2.0`, `Unicode-3.0`).
