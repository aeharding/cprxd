# cprxd

Clean-room, `GPL-3.0-or-later` Wireless CarPlay Receiver daemon written in pure Rust for embedded ARMv7-A Linux automotive head units (i.MX6D Cortex-A9 `+neon`, CODA960 H.264 VPU, ALSA audio, BlueZ, and hardware Apple MFi 2.0C `/dev/i2c-2 @ 0x10`).

## Architecture

- **`cprx-mfi`**: Hardware Apple MFi 2.0C I2C driver (`/dev/i2c-2 @ 0x10`, GPIO1_IO16 wake pulse, boot-once certificate cache, serialized challenge signing).
- **`cprx-hap`**: HAP TLV8, zero-alloc ARMv7 NEON ChaCha20-Poly1305 AEAD, HKDF-SHA-512 session/stream key derivation, Pair-Setup (SRP-6a 3072-bit), Pair-Verify (X25519 + Ed25519), optional MFi-SAP v1 `/auth-setup`, encrypted TCP framing, and atomic JSON pairing store.
- **`cprx-iap2`**: iAP2 Link Layer (`0xFF 0x5A`), Control Session (`0x40 0x40`) authentication/identification/Wi-Fi handoff/Location/RouteGuidance/CallState, and BlueZ D-Bus profile & fast-reconnect manager.
- **`cprx-rtsp`**: Clean-room RFC 6762/6763 mDNS responder (`_airplay._tcp` / `_carplay-ctrl._tcp` with immediate `fe80::`), zero-bloat `bplist00` codec, RTSP/1.0 control server, and stop-and-wait `AC_VO` reverse event channel.
- **`cprx-media`**: Zero-alloc NEON Screen H.264 AVCC→Annex-B pipeline (`/run/greenlight/vpu-stream.sock`), RTP audio (LPCM + MPL-2.0 AAC-LC), RTCP TimeSync, spoken-navigation classifier (`AltAudioState` + 2.5 s stall / 25 s duck watchdogs), Bose L/R channel split, and direct Linux kernel ALSA PCM driver.
- **`cprx-hid`**: Byte-aligned USB HID 1.11 descriptors, 50→60 Hz PWL-EMA touch resampler + wait-free 32-bit seqlock Video-Frame PLL, and rotary Commander knob coalescer.
- **`cprxd`**: Main daemon integrating Greenlight OS Continuity NDJSON IPC, validated OEM icons, always-on monotonic `LIFE` logging, and `BOOT_STAGE` telemetry.

## Specifications

- [docs/WIRE_SPEC.md](docs/WIRE_SPEC.md)
- [docs/GREENLIGHT_IPC_ABI.md](docs/GREENLIGHT_IPC_ABI.md)

## License

Licensed under the GNU General Public License v3.0 or later ([LICENSE](LICENSE)).
