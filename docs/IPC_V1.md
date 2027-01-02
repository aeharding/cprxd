# `cprxd` Sidecar IPC & Runtime ABI Specification (`v1`)

**License:** GPL-3.0-or-later  
**Protocol Version:** `CONTINUITY_API_VERSION = 1`  
**Golden Fixtures:** [`fixtures/ipc_v1_commands.ndjson`](../fixtures/ipc_v1_commands.ndjson), [`fixtures/ipc_v1_events.ndjson`](../fixtures/ipc_v1_events.ndjson), [`fixtures/ipc_v1_invalid.ndjson`](../fixtures/ipc_v1_invalid.ndjson), [`fixtures/ios_wire_15_18_26.json`](../fixtures/ios_wire_15_18_26.json)

`cprxd` is a standalone, head-unit-agnostic Wireless CarPlay receiver sidecar daemon for Linux. It exposes four clean local IPC channels so any host compositor, automotive shell, or desktop player can integrate Wireless CarPlay without coupling to vendor- or head-unit-specific protocols:

1. **Video Stream Client (`--vpu-sock`):** Binary `[u32_le len][H.264 Annex-B]` frames written to a host-owned Unix `SOCK_STREAM` video decoder socket (e.g., `/run/cprxd/vpu-stream.sock` or a host-configured decoder socket).
2. **Control & Metadata Server (`/run/cprxd/control.sock`):** `cprxd`-bound Unix `SOCK_STREAM` (`0660`) speaking versioned `v=1` UTF-8 NDJSON (`<= 16 KiB/line`).
3. **Low-Latency HID Bridge (`/run/cprxd/hid.sock`):** `cprxd`-bound Unix `SOCK_DGRAM` (`0660`) receiving compact ASCII touch/knob datagrams (`<= 128 B/datagram`; `T`, `MT`, `K` only).
4. **Raw Vehicle GNSS NMEA Ingress (`/run/cprxd/gps.sock`):** `cprxd`-bound Unix `SOCK_DGRAM` (`0660`) receiving raw ASCII NMEA-0183 datagrams (`<= 1,024 B/datagram`) for CarPlay `LocationInformation` (`0xFFFB`).

---

## Table of Contents

1. [Process Lifecycle, Socket Ownership & Failure Semantics](#1-process-lifecycle-socket-ownership--failure-semantics)
2. [Channel 1: H.264 Video Stream Socket (`--vpu-sock`)](#2-channel-1-h264-video-stream-socket---vpu-sock)
3. [Channel 2: Control & Metadata NDJSON IPC (`/run/cprxd/control.sock`)](#3-channel-2-control--metadata-ndjson-ipc-runcprxdcontrolsock)
4. [Channel 3: Low-Latency Unix `SOCK_DGRAM` HID Bridge (`/run/cprxd/hid.sock`)](#4-channel-3-low-latency-unix-sock_dgram-hid-bridge-runcprxdhidsock)
5. [Zero-Latency Touch Passthrough & Ordered Synthetic HID Pulse Queue](#5-zero-latency-touch-passthrough--ordered-synthetic-hid-pulse-queue)
6. [Rotary Knob Coalescer & Socket QoS Rules](#6-rotary-knob-coalescer--socket-qos-rules)
7. [CLI Options, Environment Variables & Persistent Key Files](#7-cli-options-environment-variables--persistent-key-files)
8. [Lifecycle Logging (`LIFE`), `BOOT_STAGE` Markers & 64 KiB Flight Recorder](#8-lifecycle-logging-life-boot_stage-markers--64-kib-flight-recorder)
9. [Embedded ARMv7 Build, Dynamic ABI & Conformance Gate](#9-embedded-armv7-build-dynamic-abi--conformance-gate)
10. [Standalone Simulator Mode (`--sim`)](#10-standalone-simulator-mode---sim)

---

## 1. Process Lifecycle, Socket Ownership & Failure Semantics

1. **Runtime directory & symlink-safe socket binding:**
   - Default runtime directory: **`/run/cprxd`** (configurable via `--run-dir` or `CPRX_RUN_DIR`, mode **`0750`**). `cprxd` fails closed if `run_dir` is a symlink or non-directory.
   - `cprxd` **binds and owns** `/run/cprxd/control.sock` (`AF_UNIX`, `SOCK_STREAM`, mode **`0660`**), `/run/cprxd/hid.sock` (`AF_UNIX`, `SOCK_DGRAM`, mode **`0660`**), and `/run/cprxd/gps.sock` (`AF_UNIX`, `SOCK_DGRAM`, mode **`0660`**).
   - **Symlink-safe unlink:** Before removing an existing path prior to `bind()`, `cprxd` calls `lstat()` (`symlink_metadata`) and verifies `S_ISSOCK`. Regular files, directories, FIFOs, and symlinks are **never** unlinked.
   - **Unix sockets only:** `cprxd` speaks strictly over local `AF_UNIX` sockets (`/run/cprxd/{control,hid,gps}.sock`), with zero loopback UDP IPC sockets.
   - **Early incoming-CarPlay wake hint (`<run-dir>/carplay-incoming`):** `cprxd` atomically touches a zero-byte regular file at `<run-dir>/carplay-incoming` on Bluetooth `WifiCredentialsSent` and RTSP TCP accept (and unlinks it on session teardown, `DisconnectSession`, `SetPairingMode(true)`, `SetSuspended(true)`, `ForgetDevice` when tearing down transport for a matching/unqualified/last-controller/idle forget while leaving unrelated active sessions uninterrupted, `ClearPairings`, and daemon shutdown) so host supervisors can pre-warm lazy video decoders ahead of `SCREEN_SETUP` without polling `control.sock`.
2. **Hardware boundary & radio coexistence delegation:**
   - `cprxd` owns AirPlay TCP/UDP listeners on `--iface`, MFi 2.0C I2C (`--mfi-bus`), BlueZ iAP2 RFCOMM profile on `--hci`, and CarPlay ALSA playback/capture (`--alsa-dev`) only while a CarPlay audio stream is live (lazy open/close).
   - Display presentation, touch/knob hardware capture, and platform power/camera switching remain owned by the host compositor/supervisor.
   - `cprxd` **never** writes radio sysfs directly; instead it emits `RadioPriority { wifi_priority: true | false }` over `/run/cprxd/control.sock` so a single platform supervisor owns hardware Wi-Fi/BT TDM coexistence.
3. **Walk-away / graceful disconnect hygiene:** Whenever a phone disconnects (`TEARDOWN`, TCP EOF, timing timeout, `DisconnectSession`, `SetSuspended(true)`, `ForgetDevice` targeting the active peer / unqualified / last remaining controller, or `ClearPairings`; forgetting an unrelated peer leaves an active session uninterrupted), `cprxd`:
   - Emits `SessionState { connected: false, wireless: true, session_id }`, `AltAudioState { active: false }` (if active), and `RadioPriority { wifi_priority: false }` (if prioritized).
   - Immediately closes its `--vpu-sock` connection (sending EOF to the video decoder).
   - Silences and releases ALSA rings, resets the touch tracker, synthetic pulse queue, and knob coalescer, and stays ready for the next phone without exiting.
4. **Crash-restart idempotency:** Host clients detect EOF on `control.sock` and `vpu-stream.sock`, clear CarPlay overlays/audio/radio priority/phone time, and reconnect to `/run/cprxd/control.sock` once `cprxd` restarts. On accept, `cprxd` immediately sends `Hello` followed by current `RadioPriority`, plus `SessionState` and active `LocationControl` if a session is live.
5. **Clean shutdown (`SIGTERM` / `SIGINT`):** Tears down any active session, restores balanced radio coex (`RadioPriority { wifi_priority: false }`), removes its bound Unix sockets cleanly, and exits with status `0`.

---

## 2. Channel 1: H.264 Video Stream Socket (`--vpu-sock`)

### 2.1 Transport & Connection Model

- **Path:** `--vpu-sock <path>` / `CPRX_VPU_SOCK` (default `<run-dir>/vpu-stream.sock`, or any host-owned Unix stream decoder socket path).
- **Owner / Direction:** Host video decoder binds and listens (`AF_UNIX`, `SOCK_STREAM`). **`cprxd` connects as a client** when the CarPlay Screen TCP stream opens and closes the socket when the stream closes.
- **Socket tuning:** `SO_SNDBUF = 1,048,576` (`1 MiB`) absorbs IDR bursts without stalling Screen TCP decryption.

### 2.2 Binary Wire Framing

```text
+-----------------------+------------------------------------------+
| body_len (u32 LE, 4B) | H.264 Annex-B NAL unit(s) (body_len B)   |
+-----------------------+------------------------------------------+
```

| Rule | Exact Requirement |
|---|---|
| Length prefix | Unsigned 32-bit little-endian integer (`u32::to_le_bytes`) |
| Keepalive (`body_len == 0`) | Valid no-op keepalive (safely skipped by decoder) |
| Hard maximum (`MAX_VPU_FRAME_BYTES`) | **`4,194,304` B (`4 MiB`)**; frames exceeding this bound are rejected fail-closed |
| Bitstream format | `<width>×<height> @ max_fps` H.264 Annex-B (`00 00 00 01` start codes; YUV420) |
| Parameter sets (`SPS` + `PPS`) | Prepended before EVERY `IDR` (`NAL & 0x1F == 5`), on first frame after connect/reconnect, and upon `request_keyframe` |
| Broken pipe / decoder restart | Closes fd, reconnects to `--vpu-sock`, triggers AirPlay `forceKeyFrame`, and resumes with `SPS+PPS+IDR` |

---

## 3. Channel 2: Control & Metadata NDJSON IPC (`/run/cprxd/control.sock`)

### 3.1 Transport, Polarity & Framing Limits

| Transport | Endpoint | Owner / Role | Framing & Hard Size Cap |
|---|---|---|---|
| **Unix stream** | `--control-sock` / `CPRX_CONTROL_SOCK` (default `/run/cprxd/control.sock`, mode `0660`) | **`cprxd` binds & listens** (up to `4` concurrent clients, event-driven `poll(2)` + `eventfd`); host UI & CLI tools connect as clients | UTF-8 `\n`-delimited JSON (`NDJSON`), **max `16,384` B (`16 KiB`) per line** |

### 3.2 Versioned Wire Envelope (`CONTINUITY_API_VERSION = 1`)

Every message is a single UTF-8 JSON object terminated by `\n`:

```json
{"v":1,"ts_ms":12345,"cmd":{"type":"..."}}
{"v":1,"ts_ms":12346,"event":{"type":"..."}}
```

- `v`: Required integer `1`. Any message with `v != 1` is rejected fail-closed.
- `ts_ms`: Monotonic millisecond timestamp (`CLOCK_MONOTONIC`).
- Body key: `"cmd"` (`client → cprxd`) or `"event"` (`cprxd → client`), internally tagged by `"type"` (`snake_case`).
- Lines exceeding `16,384` B or containing invalid UTF-8 disconnect the offending client without unbounded allocation; malformed/rejected valid-framed JSON lines are dropped fail-closed without disturbing the stream.

#### Wire Casing Conventions (Read Carefully Before Writing a Client)

`cprxd` `v1` uses distinct serde casing conventions across structs and enums. Clients **must** match these exact wire strings:

| Category | Exact JSON Casing | Applies To |
|---|---|---|
| Envelope & all struct field names | **`snake_case`** | `v`, `ts_ms`, `cmd`, `event`, `type`, `screen_owner`, `take_constraint`, `distance_to_maneuver_m`, `call_uuid`, etc. |
| Command & Event `"type"` tags | **`snake_case`** | All 18 `cmd.type` variants (`set_night_mode`, `change_modes`, …) and all 13 `event.type` variants (`hello`, `modes_changed`, …) |
| Mode, Transfer, Borrow, Speech, & HID enums | **`camelCase`** | `Entity`, `ModeTransferType`, `ResourceConstraint` (`"userInitiated"`), `BorrowReason` (`"reverseCamera"`, `"phoneCall"`, `"navPrompt"`, `"transientUi"`), `SpeechMode`, `CarPlayHidAction.kind` (`"acHomePulse"`, `"acBack"`, …), `HidInputMode` (`"scrollingWithCharacters"`, `"dialPad"`) |
| Route Guidance, Call State, & Phone-Time enums | **`snake_case`** | `CarPlayRouteState` (`"not_set"`), `DistanceUnits`, `CarPlayManeuverType.kind` (`"roundabout_exit"`, `"u_turn_left"`, …), `CallStatus`, `CallDirection`, `TimeObservationSource` |

### 3.3 Commands (`client → cprxd`): Complete 18-Variant Schema

1. **`set_night_mode`:** Required field: `enabled` (`bool`).  
   `{"v":1,"ts_ms":1001,"cmd":{"type":"set_night_mode","enabled":true}}`  
   Caches `nightMode` for `/info`, forwards AirPlay `/command setNightMode` if live, and replies with `night_mode_ack` (suppressing `night_mode_ack` and logging `SET_NIGHT_MODE_DROP` if sending over an active Reverse Event channel fails).
2. **`change_modes`:** Required field: `request` (`ModeChangeRequest`, schema in [§3.3.1](#331-modechangerequest--resourcetransfer-schema)).  
   Forwards AirPlay `/command changeModes` for MainScreen, MainAudio, Turn-by-Turn, PhoneCall, and Speech ownership transfers.  
   - Borrow screen (reverse camera) + take main audio (matches `fixtures/ipc_v1_commands.ndjson`):  
     `{"v":1,"ts_ms":1002,"cmd":{"type":"change_modes","request":{"screen":{"transfer":"borrow","entity":"accessory","reason":"reverseCamera","take_constraint":"never","borrow_constraint":"never"},"main_audio":{"transfer":"take","entity":"accessory","take_constraint":"anytime","borrow_constraint":"anytime"},"turn_by_turn":null,"phone_call":null,"speech":null}}}`
   - Unborrow screen (exit reverse camera, return to permanent owner):  
     `{"v":1,"ts_ms":1028,"cmd":{"type":"change_modes","request":{"screen":{"transfer":"unborrow","entity":"accessory"}}}}`
   - Take screen permanently (host leaves CarPlay to native UI):  
     `{"v":1,"ts_ms":1029,"cmd":{"type":"change_modes","request":{"screen":{"transfer":"take","entity":"accessory","take_constraint":"userInitiated","borrow_constraint":"anytime"}}}}`
   - Untake screen (release permanent ownership back to iPhone CarPlay):  
     `{"v":1,"ts_ms":1030,"cmd":{"type":"change_modes","request":{"screen":{"transfer":"take","entity":"controller","take_constraint":"anytime","borrow_constraint":"anytime"}}}}`
3. **`request_ui`:** Required field: `url` (`string`, `<= 256` B, no control chars; `""` requests default CarPlay home UI).  
   `{"v":1,"ts_ms":1003,"cmd":{"type":"request_ui","url":"maps:"}}`  
   Sends AirPlay `/command requestUI`.
4. **`request_keyframe`:** No payload fields.  
   `{"v":1,"ts_ms":1004,"cmd":{"type":"request_keyframe"}}`  
   Triggers AirPlay `forceKeyFrame` and arms `SPS+PPS` prepend on the Screen pipeline.
5. **`send_hid`:** Required field: `action` (`CarPlayHidAction`, internally tagged by `"kind"` in **`camelCase`**, schema in [§3.3.2](#332-carplayhidaction-schema)).  
   - Home pulse: `{"v":1,"ts_ms":1005,"cmd":{"type":"send_hid","action":{"kind":"acHomePulse"}}}`
   - Back press/release: `{"v":1,"ts_ms":1006,"cmd":{"type":"send_hid","action":{"kind":"acBack","pressed":true}}}`
   - Siri pulse: `{"v":1,"ts_ms":1007,"cmd":{"type":"send_hid","action":{"kind":"siriVoicePulse"}}}`
   - Media / call pulses: `"playPausePulse"`, `"nextTrackPulse"`, `"prevTrackPulse"`, `"callAnswerPulse"`, `"callHangupPulse"`.
6. **`set_oem_icons`:** Required fields: `label` (`string`, `<= 64` B, no control chars), `icons` (`OemIconDescriptor[]`, `<= 8` entries; schema in [§3.3.3](#333-oemicondescriptor-schema)).  
   `{"v":1,"ts_ms":1013,"cmd":{"type":"set_oem_icons","label":"Car","icons":[{"width_px":120,"height_px":120,"prerendered":true,"byte_len":9412,"path":"/usr/share/cprxd/assets/oem-120.png"}]}}`  
   Fail-closed validation: each `path` `<= 256` B, no `..`, regular file (`O_NOFOLLOW`), `<= 512 KiB`, valid PNG signature/IHDR/CRC-32 (`bit_depth = 8`, `interlace = 0`, `color_type` in `2 | 3 | 6`; `color_type = 3` requires a single valid `PLTE` chunk of `3..=768` bytes divisible by `3` strictly before the first `IDAT`), square `120`/`180`/`256` px. Immediately re-warms the pre-serialized `GET /info` binary plist cache.
7. **`send_location`:** Required field: `nmea_sentences` (`string[]`, `<= 16` sentences/batch).  
   `{"v":1,"ts_ms":1014,"cmd":{"type":"send_location","nmea_sentences":["$GPGGA,120000.00,3720.0940,N,12200.5400,W,1,09,0.9,20.0,M,-32.0,M,,*64\r\n"]}}`  
   Validates NMEA-0183 `*HH` XOR checksums, normalizes multi-GNSS `$GN` talkers to `$GP` (recomputing checksums), enforces `\r\n` framing, filters against iOS's active `LocationMask` (`$GPGGA`, `$GPRMC`, `$GPHDT`; cleanly ignores `$GPVTG`), rate-limits per sentence kind to `<= 2 Hz`, and forwards over Wi-Fi iAP2 `LocationInformation` (`0xFFFB`) only while iOS location is active. Never synthesizes mock GNSS.
8. **`set_nav_gain`:** Required field: `gain_db` (`f32`, finite, strictly within `-24.0..=+12.0` dB).  
   `{"v":1,"ts_ms":1015,"cmd":{"type":"set_nav_gain","gain_db":-3.0}}`  
   Applied smoothly to spoken navigation (`AltPrompt`) PCM.
9. **`disconnect_session`:** Required field: `clear_bt_last` (`bool`); optional field: `bt_mac` (`string | null`, `1..=32` chars, no control chars).  
   `{"v":1,"ts_ms":1016,"cmd":{"type":"disconnect_session","clear_bt_last":true,"bt_mac":"02:00:00:00:00:01"}}`  
   Tears down active CarPlay session, clears cached `_carplay-ctrl` invite peers, broadcasts an RFC 6762 `TTL=0` mDNS goodbye, restores balanced radio coex, and clears cached `last_bt_mac` from the unified `PairingStore` if `clear_bt_last == true`.
   - **Standalone explicit user disconnect** (when `set_pairing_mode` is not active): suppresses unsolicited Bluetooth paging, inbound per-peer Bluetooth re-triggers, `_airplay._tcp` / `_carplay-ctrl` invites, and incoming Wi-Fi RTSP auto-reconnects **indefinitely** (never auto-reconnecting after 25 s) until explicit `connect_session`, a *different* peer connecting/pairing via Bluetooth (`WifiCredentialsSent`), or daemon restart.
   - **Paired with active `set_pairing_mode { active: true }` (*Pair New Phone*):** records the disconnected peer MAC inside the bounded pairing window so canceling `set_pairing_mode { active: false }` or letting the 180 s timeout expire resumes discovery cleanly.
10. **`set_pairing_mode`:** Required field: `active` (`bool`).  
    `{"v":1,"ts_ms":1017,"cmd":{"type":"set_pairing_mode","active":true}}`  
    Explicitly opens/closes a bounded (`180 s` safety timeout) Bluetooth pairing window: when `active: true`, immediately disconnects any live CarPlay session, clears cached `_carplay-ctrl` peers, sends an mDNS goodbye, restores balanced Wi-Fi/BT coex (`RadioPriority { wifi_priority: false }`), suppresses `_airplay._tcp` mDNS ads / `_carplay-ctrl` invites, refuses incoming Wi-Fi TCP/RTSP auto-reconnects, and holds off the previous BT peer (while immediately allowing any newly paired peer); when `active: false` (or on `WifiCredentialsSent` / timeout expiry), clears the bounded pairing hold and resumes discovery unless a pre-existing standalone `disconnect_session` hold is active.
11. **`forget_device`:** Optional fields: `bt_mac` (`string | null`, `1..=32` chars, no control chars), `controller_id` (`string | null`, `1..=128` chars, no control chars).  
    `{"v":1,"ts_ms":1019,"cmd":{"type":"forget_device","bt_mac":"02:00:00:00:00:01","controller_id":"11111111-2222-4333-8444-555555555555"}}`  
    Minimal form: `{"v":1,"ts_ms":1020,"cmd":{"type":"forget_device"}}`  
    Atomically removes the target controller + Bluetooth peer mapping + cached RFCOMM channel + matching `last_bt_mac` from the unified `PairingStore` (resolving via stored peer mapping or single-controller fallback; malformed standalone `bt_mac` without `controller_id` is rejected as a no-op) and invalidates `/info` cache when a controller is removed. Teardown is strictly scoped to the active session relation:
    - **Unrelated active session (`ForgetSessionRelation::UnrelatedActive`):** When a different paired controller currently holds the live session, only the forgotten peer's pairing/BT metadata is removed, only the forgotten peer's BT ACL is disconnected (when `bt_mac` is resolved), and the forgotten peer is suppressed; the unrelated active session, its mDNS/inviter state, and radio priority stay completely uninterrupted.
    - **Matching active session (`ForgetSessionRelation::MatchesActive`) or idle (`ForgetSessionRelation::Idle`):** When the forget matches the active peer, is unqualified (`bt_mac` and `controller_id` both omitted), removes the last remaining controller, fails closed on unknown active peer identity, or runs while idle, `cprxd` tears down any active session, clears cached `_carplay-ctrl` peers, disconnects BT ACL, sends an mDNS goodbye, restores balanced radio coex, and arms indefinite user-disconnect suppression when other paired controllers remain (or clears global suppression when 0 controllers remain while keeping the forgotten peer blocked).
12. **`clear_pairings`:** No payload fields.  
    `{"v":1,"ts_ms":1021,"cmd":{"type":"clear_pairings"}}`  
    Tears down active session without leaving a blank suppression trap (while wiping all paired controllers + BT handoff authorization so lingering phones cannot reconnect), clears cached `_carplay-ctrl` peers, atomically clears **all** paired controllers, Bluetooth peer mappings, RFCOMM channels, and `last_bt_mac` from the unified `PairingStore`, invalidates `/info` cache, sends mDNS goodbye, and restores balanced radio coex.
13. **`dump_diag`:** No payload fields.  
    `{"v":1,"ts_ms":1022,"cmd":{"type":"dump_diag"}}`  
    Dumps the full bounded ~64 KiB flight recorder ring + counters to `stderr` AND emits a bounded `diag_dump` event (`<= 16 KiB` serialized) on `control.sock`.
14. **`connect_session`:** Optional field: `bt_mac` (`string | null`, `1..=32` chars, no control chars).  
    `{"v":1,"ts_ms":1024,"cmd":{"type":"connect_session","bt_mac":"02:00:00:00:00:01"}}`  
    Untargeted form: `{"v":1,"ts_ms":1023,"cmd":{"type":"connect_session"}}`  
    Explicitly clears user-disconnect and pairing-mode suppression, pins outbound Bluetooth paging strictly to `bt_mac` when supplied (never round-robining onto displaced bonded peers, with a `120 s` inbound/Wi-Fi target affinity window refreshed on `AclConnected` / `WifiCredentialsSent`), and boosts mDNS discovery if idle so CarPlay reconnects on demand.
15. **`set_nav_split`:** Required fields: `enabled` (`bool`), `hold` (`bool`).  
    `{"v":1,"ts_ms":1025,"cmd":{"type":"set_nav_split","enabled":true,"hold":false}}`  
    Dynamically enables/disables external-amplifier L/R navigation channel splitting (`enabled`, seeded at startup from `--nav-split` / `CPRX_NAV_SPLIT` default `false`) and post-prompt channel hold (`hold`). When `enabled && !siri_or_call`, `cprxd` pre-splits active unmuted Media off Ch 0 Left over `20 ms` (`split_alpha: 0.0 -> 1.0`, or immediately when Media is idle or silenced via `set_media_muted`) and waits for any pre-split Media periods already queued inside ALSA's kernel DMA ring (~`60 ms` nominal `hw:0,0` buffer, bounded `<= 100 ms`) to finish draining out the analog DAC pin **before** emitting `alt_audio_state { active: true }` so Ch 0 Left carries `0.000` Media before the external amplifier raises Ch 0 gain (while `AltPrompt` streams behind those frames in the exact same DMA FIFO with `0 ms` voice clipping); while hardware split is active, polite AirPlay ducks (`> -40 dB`, e.g. `-14 dB`) keep Media at unity `1.0` on Ch 1 Right so the external amplifier applies its single hardware duck without double-ducking (while deep/full-mute ducks `<= -40 dB` and `set_media_muted { muted: true }` remain software-honored); when `enabled && hold && !siri_or_call`, `split_alpha` remains locked at `1.0` after `AltPrompt` finishes (keeping Music off Ch 0 Left during a host Volume HUD hold) until `hold: false` smoothly crossfades back to stereo over `20 ms`.
16. **`set_media_muted`:** Required field: `muted` (`bool`, no default / fail-closed if omitted).  
    `{"v":1,"ts_ms":1029,"cmd":{"type":"set_media_muted","muted":true}}`  
    `{"v":1,"ts_ms":1030,"cmd":{"type":"set_media_muted","muted":false}}`  
    Synchronizes head-unit entertainment mute state into `cprxd`'s `Media` mixer lane so muted music never enters `hw:0,0` during CarPlay navigation interrupts on either external-amp split or shared-DAC vehicles. When `muted: true`, smoothly ramps `Media` gain to `0.0` over `20 ms` (`960` frames @ 48 kHz, or settles immediately to `0.0` when `Media` is idle) while leaving `AltPrompt` and `Voice` completely untouched and keeping the `Media` ring draining silently in real time. When `muted: false`, smoothly ramps `Media` back to unity over `20 ms` (or settles immediately when idle). Head-unit mute state persists across CarPlay session disconnects/reconnects until updated by the host.
17. **`set_audio_output_ready`:** Required field: `ready` (`bool`).  
    `{"v":1,"ts_ms":1027,"cmd":{"type":"set_audio_output_ready","ready":false}}`  
    `{"v":1,"ts_ms":1028,"cmd":{"type":"set_audio_output_ready","ready":true}}`  
    Informs `cprxd` whether vehicle speakers / audio output are currently powered and ready (defaults to `true` at startup for 100% backward compatibility; pass `--start-audio-output-unready` / `CPRX_START_AUDIO_OUTPUT_UNREADY=1` for hosts booting into silent standby/pre-wake). When `ready == true`, Bluetooth iAP2 sends `0x5703 WiFiConfigurationInformation` immediately with `0 ms` added delay, `GET /info` advertises `MainAudio` with `Anytime` (`100`) constraints and `initialPermanentEntity = 1` (Controller), and transitioning `false -> true` on a live session drains the tracked `MainAudio` borrow refcount via bare reverse `POST /command changeModes` `Unborrow` (`transferType = 4`), immediately restoring `permanentEntity` (`Controller` when CarPlay permanently owned `MainAudio`, or preserving `Accessory` without hijacking native audio such as FM Radio when `permanentEntity = 2`). When `ready == false`:
    - Bluetooth iAP2 advertises `0x4154`/`0x4156`/`0x4155`, queries live phone call state (`0x4154 StartCallStateUpdates`), and defers `0x5703` plus mDNS/`ctrl_invite`/RTSP connect while an active call (`Dialing`/`Ringing`/`Connecting`/`Active`/`Held`) is reported (with a bounded `250 ms` initial probe cap so non-call pre-wake never hangs).
    - `GET /info` advertises `MainAudio` (`resourceID = 2`) with Accessory `Borrow` (`transferType = 3`, `transferPriority = 500`, `unborrowConstraint = 1000` `Never`) and `initialPermanentEntity = 1` (Controller), invalidating cached `/info` bytes on every transition while keeping `MainScreen` unchanged.
    - At `RECORD` (`SESSION_CONNECTED`), if `GET /info` already advertised `Borrow(Never)` `cprxd` arms local tracking at borrow depth `1` (`hold_main_audio_from_info`) without sending a duplicate wire `Borrow` (because iOS reference-counts AirPlay `Borrow` holds); otherwise `cprxd` sends one reverse `POST /command changeModes` `Borrow(unborrowConstraint = Never)` (`borrow_depth = 1`). On mid-session `true -> false`, `cprxd` sends one `Borrow(unborrowConstraint = Never)` and clamps local `MainAudio` entity to Accessory (`2`) while preserving `permanentEntity`. Inbound `changeModes` requesting `MainAudio` stays held at Accessory (`status = 0`), inbound `modesChanged` asserting Controller `MainAudio` triggers bounded reactive `Borrow(Never)` re-borrows (max `3` per unready episode, `>= 250 ms` cooldown, drained on `ready = true` and reset on new sessions), and host `change_modes` requests touching `main_audio` clamp explicit Accessory `Take` to `Take(Never/Never)` while suppressing duplicate `Borrow` wire frames whenever a hold is already active — without rejecting `SETUP` audio streams.
    As soon as either `set_audio_output_ready { ready: true }` arrives or `0x4155` transitions to `Disconnected`/`Disconnecting`, `cprxd` immediately flushes `0x5703` + `0x4156` and releases Wi-Fi discovery.
18. **`set_suspended`:** Required field: `suspended` (`bool`, fail-closed if omitted).  
    `{"v":1,"ts_ms":1031,"cmd":{"type":"set_suspended","suspended":true}}`  
    `{"v":1,"ts_ms":1032,"cmd":{"type":"set_suspended","suspended":false}}`  
    Suspends or resumes CarPlay transport lifecycle (e.g. host ACC-OFF quiesce / cancelled-shutdown wake) orthogonally to explicit `UserDisconnected` holds and paired-peer storage:
    - **`suspended: true`:** Tears down any active CarPlay session, cancels any in-flight BT outbound page / unpaired RFCOMM hold / active peer ACL (without clearing `last_bt_mac`, learned RFCOMM channels, or HAP pairings), clears cached `_carplay-ctrl` peers, emits an RFC 6762 `TTL=0` mDNS goodbye, unlinks `<run-dir>/carplay-incoming`, restores balanced radio coex (`RadioPriority { wifi_priority: false }`), cancels any active `set_pairing_mode` window (restoring any pre-existing `UserDisconnected` hold if one underlay the pairing window), and suppresses all inbound/outbound reconnects (`Profile1.NewConnection`, `Device1.Connected`, outbound BT paging, `_airplay._tcp` mDNS ads, `_carplay-ctrl` invites, incoming RTSP, `POST /pair-setup`, and `Pair-Verify`) **without** latching `UserDisconnected`. While suspended, `connect_session` and `set_pairing_mode { active: true }` are explicitly suppressed (`CONNECT_SESSION_IGNORED` / `SET_PAIRING_MODE_IGNORED`), whereas `disconnect_session`, `forget_device`, and `clear_pairings` still update underlying hold / `PairingStore` state without starting discovery or paging.
    - **`suspended: false`:** Exits suspend idempotently and immediately resumes mDNS discovery and outbound BT paging (`0 ms` delay) for eligible paired peers **if and only if** no underlying `UserDisconnected` hold, adapter pairing window, or call-hijack deferral is active (so a cancelled ACC-OFF never auto-reconnects a phone the driver had explicitly disconnected before ACC-OFF).

#### 3.3.1 `ModeChangeRequest` & `ResourceTransfer` Schema

**`ModeChangeRequest` fields** (all fields optional; omitting a field or passing `null` leaves that resource/app state untouched):

| JSON Field | Type | Optionality | Notes |
|---|---|---|---|
| `screen` | `ResourceTransfer \| null` | Optional | MainScreen (`resourceID = 1`) ownership transfer |
| `main_audio` | `ResourceTransfer \| null` | Optional | MainAudio (`resourceID = 2`) ownership transfer |
| `turn_by_turn` | `Entity \| null` | Optional | Turn-by-Turn (`appStateID = 3`): `"controller"` \| `"accessory"` |
| `phone_call` | `Entity \| null` | Optional | PhoneCall (`appStateID = 2`): `"controller"` \| `"accessory"` |
| `speech` | `SpeechState \| null` | Optional | Speech (`appStateID = 1`): `{"entity": Entity, "mode": SpeechMode}` |

**`ResourceTransfer` fields:**

| JSON Field | Type | Optionality | Exact Wire Values / Semantics |
|---|---|---|---|
| `transfer` | `ModeTransferType` (**`camelCase`**) | Required | `"take"` \| `"borrow"` \| `"unborrow"` |
| `entity` | `Entity` (**`camelCase`**) | Required | `"controller"` (iPhone) \| `"accessory"` (host head unit) |
| `reason` | `BorrowReason \| null` (**`camelCase`**) | Optional | `"reverseCamera"` \| `"phoneCall"` \| `"speech"` \| `"navPrompt"` \| `"transientUi"` |
| `take_constraint` | `ResourceConstraint \| null` (**`camelCase`**) | Optional | `"anytime"` (AirPlay `100`, default) \| `"userInitiated"` (`500`) \| `"never"` (`1000`) |
| `borrow_constraint` | `ResourceConstraint \| null` (**`camelCase`**) | Optional | `"anytime"` (AirPlay `100`, default) \| `"userInitiated"` (`500`) \| `"never"` (`1000`) |

**AirPlay `transferType` mapping for `(transfer, entity)`** (see [`docs/WIRE_SPEC.md`](WIRE_SPEC.md#85-carplay-modes-enum-values--hot-screen-return-icon-rule) §8.5 for per-type wire keys):
- `("take", "accessory")` → AirPlay `Take` (`1`): host takes permanent ownership with `takeConstraint` and `borrowConstraint` (also marks Screen TCP EOF expected when applied to `screen`; if clamped to `Never`/`Never` on `main_audio` while `!audio_output_ready`, the original `(take_constraint, borrow_constraint)` are restored on `set_audio_output_ready { ready: true }`).
- `("take", "controller")` → bare AirPlay `Untake` (`2`): omits constraints on the wire; releases permanent ownership on `screen`, while on `main_audio` real iOS treats Accessory `Untake` only as permission for future user-initiated `Take` rather than transferring `MainAudio` back to Controller.
- `("borrow", _)` → AirPlay `Borrow` (`3`): host temporarily borrows the resource with `unborrowConstraint = max(take_constraint, borrow_constraint)` (e.g. reverse camera; marks Screen TCP EOF expected when applied to `screen`).
- `("unborrow", _)` → bare AirPlay `Unborrow` (`4`): omits constraints on the wire; decrements iOS's reference-counted borrow stack and returns the resource to `permanentEntity` at depth `0`.

**`SpeechState` object** (used in both `ModeChangeRequest.speech` and `ModeStateSnapshot.speech`):

| JSON Field | Type | Exact Wire Values (**`camelCase`**) |
|---|---|---|
| `entity` | `Entity` | `"controller"` \| `"accessory"` |
| `mode` | `SpeechMode` | `"speaking"` (AirPlay `1`) \| `"recognizing"` (AirPlay `2`) |

#### 3.3.2 `CarPlayHidAction` Schema

Internally tagged by `"kind"` in **`camelCase`** inside `send_hid.action`:

| `"kind"` Value (**`camelCase`**) | Additional Fields | Semantics |
|---|---|---|
| `"acHomePulse"` | *(none)* | CarPlay Home pulse (`105 ms` synthetic dock touch tap at `CPRX_SOFT_HOME_XY`) |
| `"acBack"` | `pressed`: `bool` (required) | Consumer AC Back press (`true`) or release (`false`) |
| `"siriVoicePulse"` | *(none)* | Siri / voice assistant activation pulse |
| `"playPausePulse"` | *(none)* | Media Play/Pause pulse |
| `"nextTrackPulse"` | *(none)* | Media Next Track pulse |
| `"prevTrackPulse"` | *(none)* | Media Previous Track pulse |
| `"callAnswerPulse"` | *(none)* | Telephony Answer / Hook Switch pulse |
| `"callHangupPulse"` | *(none)* | Telephony Hangup / Drop pulse |

#### 3.3.3 `OemIconDescriptor` Schema

**`OemIconDescriptor`** (elements of `set_oem_icons.icons`):

| JSON Field | Type | Optionality | Notes |
|---|---|---|---|
| `width_px` | `u16` | Required | Must equal `height_px` and be `120`, `180`, or `256` |
| `height_px` | `u16` | Required | Must equal `width_px` |
| `prerendered` | `bool` | Required | Advertised as `prerendered` in AirPlay `GET /info` |
| `byte_len` | `usize` | Required | Expected PNG file size (`<= 524,288` B) |
| `path` | `string \| null` | Optional | Regular PNG file path (`<= 256` B, no `..`, `O_NOFOLLOW`) |

### 3.4 Events (`cprxd → client`): Complete 13-Variant Schema

1. **`hello`:** Emitted immediately on every accepted client connection.  
   `{"v":1,"ts_ms":100,"event":{"type":"hello","rx_version":"cprxd-0.4.9","capabilities":["modes","night_mode","hid","hud","call_state","location","alt_audio","oem_icons","radio_priority","pairing_control","suspend","diag"]}}`
   - `rx_version` (`string`), `capabilities` (`string[]`).
2. **`session_state`:** `{ "connected": bool, "device_name"?: string, "wireless": bool, "peer_ip"?: string, "bt_mac"?: string, "session_id": u64 }` (`device_name`, `peer_ip`, and `bt_mac` are omitted when `None` / disconnected; `session_id` is a required monotonic per-process `u64` session identifier always serialized on the wire, `0` strictly for idle replay before any session and `>= 1` across every live connect, live identity refresh, attach replay, and matching disconnect).  
   - Connected: `{"v":1,"ts_ms":200,"event":{"type":"session_state","connected":true,"device_name":"Test Phone","wireless":true,"session_id":1}}`
   - Disconnected: `{"v":1,"ts_ms":201,"event":{"type":"session_state","connected":false,"wireless":true,"session_id":1}}`
3. **`modes_changed`:** `{ "snapshot": ModeStateSnapshot }` (full schema in [§3.4.1](#341-modestatesnapshot-schema)).  
   `{"v":1,"ts_ms":300,"event":{"type":"modes_changed","snapshot":{"carplay_connected":true,"screen_owner":"controller","screen_permanent_owner":"controller","screen_borrowed":false,"main_audio_owner":"controller","main_audio_permanent_owner":"controller","main_audio_borrowed":false,"turn_by_turn":null,"phone_call":null,"speech":null,"reverse_active":false}}}`  
   On OEM Return Icon tap in hot-screen mode (`CPRX_OEM_RETURN_TAKE_SCREEN=0`), overrides `screen_owner` to `"accessory"`, `screen_permanent_owner` to `"accessory"`, and `screen_borrowed` to `false` while preserving active `phone_call`, `turn_by_turn`, `speech`, and `main_audio`.
4. **`route_guidance`:** `{ "guidance": CarPlayRouteGuidance }` (from Wi-Fi iAP2 `0x5200..0x5203`; full schema & all 21 maneuver kinds in [§3.4.2](#342-carplayrouteguidance-schema)).  
   `{"v":1,"ts_ms":400,"event":{"type":"route_guidance","guidance":{"route_state":"active","maneuver":{"kind":"roundabout_exit","exit_number":2},"distance_to_maneuver_m":250,"distance_units":"meters","road_name":"Main St","current_road_name":"Oak Ave","destination_name":"Downtown","speed_limit_kph":50,"eta_seconds":420}}}`
5. **`call_state`:** `{ "call": CarPlayCallState }` (from Wi-Fi iAP2 `0x4154..0x4156`; full schema in [§3.4.3](#343-carplaycallstate--callstatus-schema)).  
   `{"v":1,"ts_ms":500,"event":{"type":"call_state","call":{"status":"active","call_uuid":"00000000-0000-4000-8000-000000000001","display_name":"Caller","started_mono_ms":500,"direction":"incoming","muted":false}}}`
6. **`location_control`:** `{ "active": bool, "mask": { "gpgga": bool, "gprmc": bool, "gpvtg": bool, "gphdt": bool } }`.  
   `{"v":1,"ts_ms":700,"event":{"type":"location_control","active":true,"mask":{"gpgga":true,"gprmc":true,"gpvtg":false,"gphdt":true}}}`
7. **`night_mode_ack`:** `{ "enabled": bool }`.  
   `{"v":1,"ts_ms":800,"event":{"type":"night_mode_ack","enabled":true}}`
8. **`hid_set_input_mode`:** `{ "uuid": string, "mode": HidInputMode }` (`mode` in **`camelCase`**: `"default"` | `"character"` | `"scrolling"` | `"scrollingWithCharacters"` | `"dialPad"`).  
   `{"v":1,"ts_ms":900,"event":{"type":"hid_set_input_mode","uuid":"9a2b3c4d-1111-4222-8333-000000000002","mode":"scrolling"}}`
9. **`disable_bluetooth`:** `{ "device_id": string }`.  
   `{"v":1,"ts_ms":1000,"event":{"type":"disable_bluetooth","device_id":"02:00:00:00:00:01"}}`
10. **`alt_audio_state`:** `{ "active": bool }` (spoken navigation / alert classifier edge).  
    `{"v":1,"ts_ms":1100,"event":{"type":"alt_audio_state","active":true}}`
11. **`radio_priority`:** `{ "wifi_priority": bool }`.  
    `{"v":1,"ts_ms":1200,"event":{"type":"radio_priority","wifi_priority":true}}`  
    Emitted on every logical Wi-Fi/BT radio priority transition so a single host supervisor owns hardware TDM coexistence while preserving fast cold-boot Wi-Fi handoff:
    - `wifi_priority: true`: for already-HAP-paired peers, after BT iAP2 `WifiCredentialsSent` RFCOMM fast-close + synchronous BT ACL `LMP_DETACH` (`<= 3,000 ms`, while pausing outbound BT paging `20 s` without clearing on same-MAC `Device1.Connected`); for first-time unpaired peers, RFCOMM and BT ACL stay passively open (up to `30 s`, matching the `30 s` unpaired paging pause) with balanced coex until Wi-Fi arrival (`rtsp_accept` flips `wifi_priority: true` when not deferred, while `mdns_ctrl_found` and authenticated `pair_verify_ok` cancel the RFCOMM hold, flip `wifi_priority: true`, and disconnect BT ACL; deferred while a paired `post_wifi_creds` detach is in flight); also on `session_live` or `set_pairing_mode(false)` while live.
    - `wifi_priority: false`: `10 s` post-creds connect watchdog expiry (calm coex restore without waking BT paging), `set_pairing_mode(true)` / BlueZ `Adapter1.Discoverable`, `set_suspended(true)`, `disconnect_session`, `forget_device` (when matching the active peer, unqualified, removing the last controller, or while idle; an unrelated active session keeps its radio priority), `clear_pairings`, `session_ended`, or daemon `shutdown`.
12. **`diag_dump`:** `{ "uptime_ms": u64, "errors": u32, "audio_trims": u32, "alsa_xruns": u32, "coex_watchdogs": u32, "sessions_connected": u32, "ring_bytes": u32, "truncated": bool, "lines": string[] }` (`alsa_xruns` is always serialized, including `0`).  
    `{"v":1,"ts_ms":1300,"event":{"type":"diag_dump","uptime_ms":1300,"errors":0,"audio_trims":1,"alsa_xruns":0,"coex_watchdogs":0,"sessions_connected":1,"ring_bytes":128,"truncated":false,"lines":["BOOT_STAGE stage=mdns_announced ts_us=50000 detail=_airplay._tcp"]}}`  
    Bounded tail snapshot of the 64 KiB flight recorder (`<= 10 KiB` raw payload so NDJSON stays safely under the `16 KiB` line cap).
13. **`time_observation`:** Normalized phone wall-clock observation following the signals-not-decisions boundary (`cprxd` **never** calls `clock_settime()` or arbitrates across time sources; all `cprxd` internal timers remain strictly `CLOCK_MONOTONIC`):
    - Valid observation (e.g. UTC + TZ + DST): `{"v":1,"ts_ms":1400,"event":{"type":"time_observation","source":"iap2_device_time","valid":true,"observed_mono_ms":1395,"utc_ms":1765315200000,"utc_offset_min":-360,"dst_offset_min":0,"uncertainty_ms":1000}}`
    - Valid UTC-only observation: `{"v":1,"ts_ms":1401,"event":{"type":"time_observation","source":"airplay_timesync","valid":true,"observed_mono_ms":1400,"utc_ms":1765315200123,"uncertainty_ms":4}}`
    - Source invalidation / session teardown: `{"v":1,"ts_ms":1402,"event":{"type":"time_observation","source":"iap2_device_time","valid":false,"observed_mono_ms":1402}}`
    - **Fields:**
      - `source`: `"iap2_device_time"` | `"airplay_timesync"` (**`snake_case`**), reporting each protocol transport independently.
      - `valid`: `bool` (`true` on fresh wire sample; emitted with `valid: false`, omitting `utc_ms` / offsets / uncertainty, on source loss or session teardown so hosts clear stale phone-time state).
      - `observed_mono_ms`: `u64` (`CLOCK_MONOTONIC` milliseconds at wire RX, immune to `CLOCK_REALTIME` steps, allowing exact freshness calculation and drift-free forward projection).
      - `utc_ms`: optional `i64` (signed Unix epoch milliseconds since `1970-01-01T00:00:00Z`, with zero opinionated year bounds).
      - `utc_offset_min`: optional `i16` (normalized **total** effective local-minus-UTC offset in minutes, **including DST** when active so `local = utc + utc_offset_min` with zero ambiguity; omitted on UTC-only sources).
      - `dst_offset_min`: optional `i16` (DST component in minutes, e.g. `0` or `60`, when reported by the source).
      - `uncertainty_ms`: optional `u32` (estimated ±half-width uncertainty in milliseconds).
    - **Provenance status:** The `v1` NDJSON schema, golden fixtures (`fixtures/ipc_v1_events.ndjson`), and `--sim time` emitter are live and tested; live iAP2 `DeviceTimeUpdate` and RTCP TimeSync wire producers (and live daemon replay/invalidation) remain gated on live iPhone silicon verification before `"phone_time"` is advertised in `Hello.capabilities`.

#### 3.4.1 `ModeStateSnapshot` Schema

All 11 fields are always serialized on every `modes_changed` event (`null` when optional fields are inactive):

| JSON Field | Type | Always Present | Exact Wire Values / Semantics |
|---|---|---|---|
| `carplay_connected` | `bool` | Yes | `true` while RTSP session is live |
| `screen_owner` | `Entity` (**`camelCase`**) | Yes | `"controller"` (iPhone) \| `"accessory"` (host) |
| `screen_permanent_owner` | `Entity` (**`camelCase`**) | Yes | `"controller"` \| `"accessory"` |
| `screen_borrowed` | `bool` | Yes | `true` when `screen_owner != screen_permanent_owner` |
| `main_audio_owner` | `Entity` (**`camelCase`**) | Yes | `"controller"` \| `"accessory"` |
| `main_audio_permanent_owner` | `Entity` (**`camelCase`**) | Yes | `"controller"` \| `"accessory"` |
| `main_audio_borrowed` | `bool` | Yes | `true` when `main_audio_owner != main_audio_permanent_owner` |
| `turn_by_turn` | `Entity \| null` | Yes (`null` if inactive) | `"controller"` \| `"accessory"` \| `null` |
| `phone_call` | `Entity \| null` | Yes (`null` if inactive) | `"controller"` \| `"accessory"` \| `null` |
| `speech` | `SpeechState \| null` | Yes (`null` if inactive) | `{"entity":"controller"\|"accessory","mode":"speaking"\|"recognizing"}` \| `null` |
| `reverse_active` | `bool` | Yes | Host reverse-camera flag (`false` when driven from iOS modes) |

#### 3.4.2 `CarPlayRouteGuidance` Schema

Optional fields marked **Omitted if `None`** use `skip_serializing_if = "Option::is_none"` and are absent from JSON when unknown:

| JSON Field | Type | Presence | Exact Wire Values / Units |
|---|---|---|---|
| `route_state` | `CarPlayRouteState` (**`snake_case`**) | Always | `"not_set"` \| `"active"` \| `"rerouting"` \| `"arrived"` \| `"paused"` \| `"cancelled"` |
| `maneuver` | `CarPlayManeuverType` (**`snake_case`**, tagged by `"kind"`) | Always | Object `{"kind":"<variant>"}` (plus `"exit_number": <u8>` when `"kind":"roundabout_exit"`) |
| `distance_to_maneuver_m` | `u32` | Omitted if `None` | Meters to next maneuver |
| `distance_units` | `DistanceUnits` (**`snake_case`**) | Omitted if `None` | `"kilometers"` \| `"miles"` \| `"meters"` \| `"yards"` \| `"feet"` |
| `road_name` | `string` | Omitted if `None` | After-maneuver road name (iAP2 `0x5202` param `0x0004`) |
| `current_road_name` | `string` | Omitted if `None` | Current road name (iAP2 `0x5201` param `0x0003`) |
| `destination_name` | `string` | Omitted if `None` | Destination name (iAP2 `0x5201` param `0x0004`) |
| `speed_limit_kph` | `u16` | Omitted if `None` | Posted speed limit in km/h (if available) |
| `eta_seconds` | `u32` | Omitted if `None` | Remaining seconds to destination (iAP2 `0x5201` param `0x0006`) |
| `distance_display` | `string` | Omitted if `None` | Pre-formatted next-maneuver distance string (iAP2 `0x5201` param `0x000B`, e.g. `"250 m"`) |
| `maneuver_state` | `u8` | Omitted if `None` | iAP2 `0x5201` param `0x0002`: `0` Continue, `1` Initial, `2` Prepare, `3` Execute |
| `driving_side_left` | `bool` | Omitted if `None` | iAP2 `0x5202` param `0x0008`: `false` right-hand traffic, `true` left-hand traffic |
| `junction_type` | `u8` | Omitted if `None` | iAP2 `0x5202` param `0x0009`: `0` Intersection, `1` Roundabout |
| `junction_exit_angle_deg` | `i16` | Omitted if `None` | iAP2 `0x5202` param `0x000B`: signed exit angle in degrees (`-180..=+180`) |
| `maneuver_raw_code` | `u16` | Omitted if `None` | Raw Apple iAP2 `ManeuverType` code (`0..=53`) |

**Complete `CarPlayManeuverType` `"kind"` values (21 variants, `snake_case`):**  
`"no_turn"`, `"straight"`, `"slight_left"`, `"left"`, `"sharp_left"`, `"slight_right"`, `"right"`, `"sharp_right"`, `"u_turn_left"`, `"u_turn_right"`, `"roundabout_exit"` (carries `"exit_number": <u8>`), `"merge_left"`, `"merge_right"`, `"keep_left"`, `"keep_right"`, `"off_ramp_left"`, `"off_ramp_right"`, `"arrive"`, `"arrive_left"`, `"arrive_right"`, `"off_route"`.

#### 3.4.3 `CarPlayCallState` & `CallStatus` Schema

| JSON Field | Type | Presence | Exact Wire Values / Semantics |
|---|---|---|---|
| `status` | `CallStatus` (**`snake_case`**) | Always | `"idle"` \| `"dialing"` \| `"incoming"` \| `"active"` \| `"holding"` \| `"disconnecting"` |
| `call_uuid` | `string` | Omitted if `None` | Call UUID from iAP2 `0x4155` |
| `display_name` | `string` | Omitted if `None` | Caller / contact display name |
| `started_mono_ms` | `u64` | Omitted if `None` | `CLOCK_MONOTONIC` milliseconds populated when `status == "active"` |
| `direction` | `CallDirection` (**`snake_case`**) | Omitted if `None` | `"incoming"` \| `"outgoing"` |
| `muted` | `bool` | Always | Current call mute state |

---

## 4. Channel 3: Low-Latency Unix `SOCK_DGRAM` HID Bridge (`/run/cprxd/hid.sock`)

`cprxd` binds a Unix `SOCK_DGRAM` socket at `--hid-sock` (default `/run/cprxd/hid.sock`, mode `0660`, symlink-safe unlink) driven by `50 µs` Linux timer slack (`PR_SET_TIMERSLACK` + `ppoll`) paired with a `WakeNotifier` (`eventfd` on Linux / pipe fallback) signaled on synthetic HID pulse enqueue, session reset, and shutdown (zero idle polling wakeups; rotary knob coalescing runs in `cprx-rtsp::events`).

Single-line ASCII datagrams (`<= 128` bytes, reject control characters other than trailing `\r`/`\n`):

| Prefix | Exact ASCII Wire Grammar | Semantics & Bounds |
|---|---|---|
| `T` | `T <down:0\|1> <x:0..=width> <y:0..=height>` | Single-finger slot `0` touch (`down=1` press/move, `down=0` lift). Bounds match `--width` / `--height` (default `800×480`). Forwarded immediately via zero-latency touch passthrough with pre-Up coordinate flush (§5). |
| `MT` | `MT <count:1..=4> <slot0:0..=3> <down0:0\|1> <x0> <y0> [...]` | 1..4 simultaneous multi-touch contacts (pinch/zoom/pan), encoding the 24-byte 4-finger Multi-Touch HID report (`WIRE_SPEC.md §9.1`). |
| `K` | `K <sel:0\|1> <back:0\|1> <home:0\|1> <dx:i8> <dy:i8> <wheel:i8>` | Rotary/D-pad knob input routed through the Rotary Knob Coalescer (§6.1). Neutral release is `K 0 0 0 0 0 0`. |

**Strict Channel Boundary:** `hid.sock` accepts **strictly** `T`, `MT`, and `K` datagrams. Mode changes (`change_modes`) and IDR keyframe requests (`request_keyframe`) live strictly on `control.sock` (§3.3); any non-`T`/`MT`/`K` datagram sent to `hid.sock` is dropped fail-closed and logged via `HID_PARSE_ERR`.

### 4.1 Channel 4: Raw NMEA-0183 Vehicle GNSS Ingress (`/run/cprxd/gps.sock`)

`cprxd` binds a Unix `SOCK_DGRAM` socket at `--gps-sock` / `CPRX_GPS_SOCK` (default `/run/cprxd/gps.sock`, mode `0660`, symlink-safe unlink) polled directly inside the existing event-driven `cprx-control` `poll(2)` loop (`0` extra threads, `0` idle CPU wakeups).

- **Framing & Bounds:** One or more newline-delimited (`\r\n` or `\n`) ASCII NMEA-0183 sentences per datagram, max **`1,024` bytes/datagram** and **`128` bytes/sentence** (`<= 16` sentences/datagram). Oversized datagrams, invalid UTF-8, control characters, or bad `*HH` XOR checksums are rejected fail-closed.
- **Normalization & Mask Filtering:** Accepts `$GPGGA`, `$GPRMC`, `$GPHDT`, `$GPVTG` and multi-GNSS `$GNGGA`, `$GNRMC`, `$GNHDT`, `$GNVTG`; rewrites `$GN` → `$GP` with recomputed XOR checksum and `\r\n` terminator; cleanly ignores `$GPVTG` without rejecting valid datagrams; forwards only kinds enabled by iOS's active `StartLocationInformation` (`0xFFFA`) mask; silently drops all datagrams when CarPlay location is inactive.
- **Pacing & iAP2 Link Safety:** Per-kind (`GGA`/`RMC`/`HDT`) `<= 2 Hz` (`500 ms`) coalescing/rate-limiter plus iAP2 Link `unacked < max_outstanding` and Reverse Event queue headroom checks so GPS updates never overflow the iAP2 window or create `tx_seq` gaps.

---

## 5. Zero-Latency Touch Passthrough & Ordered Synthetic HID Pulse Queue

`cprxd` forwards touch reports in **0 ms direct passthrough mode** inside `cprx-hid-dgram`:

- **0 ms press, move, and release latency:** Finger `Down`, movement, and `Up` emit immediately with zero lookback buffering.
- **Duplicate suppression & pre-`Up` coordinate flush:** Identical consecutive contact snapshots are suppressed, while a lift (`touch=0`) whose coordinate advances past the last emitted `touch=1` coordinate flushes a final `touch=1` report at the release coordinate strictly before `touch=0` so iOS gesture recognizers observe accurate fling velocity.
- **Ordered synthetic HID pulses:** `SendHid` pulse actions (`acHomePulse`, `siriVoicePulse`, media/telephony pulses) enqueue into a bounded FIFO (`HidPulseQueue`) driven by `cprx-hid-dgram`'s `poll(2)`/`ppoll(2)` deadline loop (`down -> hold -> up -> 20 ms gap`, zero per-keypress threads) and cancel cleanly on session reset.

---

## 6. Rotary Knob Coalescer & Socket QoS Rules

### 6.1 Rotary Knob Dispatch & Coalescer

- **Neutral no-op suppression:** `K` datagrams with no button/D-pad change and `wheel == 0` are dropped immediately so redundant neutral frames never consume Reverse Event RTT.
- **Pipelined dispatch with 1-in-flight rotary pacing & coalescing:** `cprx-hid` emits a single clamped signed relative `Wheel` report (`[-127, +127]`) carrying the previous button state strictly before any button/D-pad edge. On the Reverse Event channel, pure rotary turns (non-zero `wheel` with unchanged button/D-pad state) are paced to at most `1` unacknowledged rotary report in flight while queued turns coalesce their signed relative `Wheel` delta in-place within the HID descriptor's `[-127, +127]` range (splitting overflows losslessly and dropping opposite-direction sums that cancel to `0`), preventing 6-deep serial peer-handler queue buildup under rapid spins. Any knob button or D-pad edge (`Select`, `Back`, `Home`, directional tilt, or IPC `AcBack`) immediately unlocks queued rotary turns in strict spin-before-button FIFO order and bypasses rotary pacing.

### 6.2 Network Socket QoS

| Socket | WMM Access Category | `IP_TOS` / `IPV6_TCLASS` | Buffer & TCP Tuning |
|---|---|---|---|
| **Reverse Events TCP** (`hidSendReport` / commands) | **`AC_BE`** (default; opt-in `AC_VO` via `CPRX_EV_AC_VO=1`) | `0x00` (`0xC0` if `CPRX_EV_AC_VO=1`) | Pre-`listen()` `TCP_NODELAY=1`, per-chunk `TCP_QUICKACK`, `nice -10` on Linux, bounded pipelining (`max_inflight=6`, strict FIFO TCP order), 1-in-flight pacing + in-place coalescing for mid-drag touch (`CPRX_TOUCH_DRAG_INFLIGHT=1`) and pure rotary knob turns |
| **RTCP TimeSync / KeepAlive UDP** (`timingPort` / `keepAlivePort`) | **`AC_VO`** | `0xC0` (DSCP CS6) | Dual-stack non-blocking UDP driven by event-driven `poll(2)` + `WakeNotifier` (`0 Hz` idle keepalive), adaptive keep-awake cadence (`5×40 ms` lock burst, `80 ms` 4 s startup & 3 s transition boosts, `120 ms` active-screen and duplex speech, `500 ms` steady, `2000 ms` stalled; backs off to `250 ms` / `500 ms` on `1` / `>=2` unacked probes) |
| **Screen Video TCP** (H.264 RX) | **`AC_VI`** | `0x80` (DSCP CS4) | Pre-`listen()` `TCP_NODELAY=1` + `AC_VI` QoS (`SO_PRIORITY=5`), `SO_RCVBUF` unlocked (Linux TCP DRS unless `CPRX_SCREEN_RCVBUF > 0`), per-frame one-shot trailing `TCP_QUICKACK` flush (`1` then `0`) |
| **Uplink Mic Audio UDP** (Siri / Call TX) | **`AC_BE`** | `0x00` | Cloned `dataPort` UDP fd, `SO_SNDBUF = 32768`, drop frames `> 160 ms` old |
| **RTSP Control TCP** | **`AC_VO`** (`0xC0` pre-`listen()`) | `0xC0` (DSCP CS6) | Pre-`listen()` `TCP_NODELAY=1` + `AC_VO` QoS (`SO_PRIORITY=6`), `SO_KEEPALIVE` (`10 s` idle + `5×3 s` probes), `TCP_USER_TIMEOUT = 20 s` |
| **Video Sink Unix Stream** (`--vpu-sock`) | N/A | N/A | `SO_SNDBUF = 1,048,576` (`1 MiB`) |

---

## 7. CLI Options, Environment Variables & Persistent Key Files

Priority order (highest first): **CLI flags** → **`CPRX_*` env** → **head-unit-agnostic defaults**.

### 7.1 Primary CLI Flags & Environment Contract

| CLI Flag | `CPRX_*` Env | Default | Semantics |
|---|---|---|---|
| `--run-dir <dir>` | `CPRX_RUN_DIR` | `/run/cprxd` | Runtime socket directory (`0750`) |
| `--control-sock <path>` | `CPRX_CONTROL_SOCK` | `<run-dir>/control.sock` | Control NDJSON Unix `SOCK_STREAM` (`0660`) |
| `--hid-sock <path>` | `CPRX_HID_SOCK` | `<run-dir>/hid.sock` | HID ASCII Unix `SOCK_DGRAM` (`0660`) |
| `--gps-sock <path>` | `CPRX_GPS_SOCK` | `<run-dir>/gps.sock` | Raw NMEA-0183 vehicle GNSS Unix `SOCK_DGRAM` (`0660`) |
| `--vpu-sock <path>` | `CPRX_VPU_SOCK` | `<run-dir>/vpu-stream.sock` | Host H.264 Annex-B video sink socket |
| `--width <px>` | `CPRX_WIDTH` | `800` | Advertised CarPlay & HID touch width (`320..=3840`) |
| `--height <px>` | `CPRX_HEIGHT` | `480` | Advertised CarPlay & HID touch height (`240..=2160`) |
| `--width-mm <mm>` | `CPRX_WIDTH_MM` | *(derived ~130 DPI)* | Optional display physical width in mm (`50..=600`) |
| `--height-mm <mm>` | `CPRX_HEIGHT_MM` | *(derived ~130 DPI)* | Optional display physical height in mm (`50..=600`) |
| `--nav-split` / `--no-nav-split` | `CPRX_NAV_SPLIT` | `false` (`0`) | 20 ms smooth L-nav / R-media-mono split during live spoken nav prompts |
| `--start-audio-output-unready` | `CPRX_START_AUDIO_OUTPUT_UNREADY` | `false` (`0`) | Boot with `audio_output_ready=false` until host sends `set_audio_output_ready { ready: true }` (enables BT iAP2 `0x4154`/`0x4155` active-call deferral and CarPlay `MainAudio` `Never` withholding during silent pre-wake) |
| `--telephony-aec <on\|off>` / `--no-telephony-aec` | `CPRX_TELEPHONY_AEC` | `true` (`1`) | Enable/disable pure-Rust two-path 16 kHz PBFDAF telephony acoustic echo canceller on `audioType == "telephony"` uplinks (100% bypassed for Siri / speechRecognition / media) |
| `--iface <ifname>` | `CPRX_IFACE` | `wlan0` | AP network interface for mDNS & AirPlay |
| `--hci <hci>` | `CPRX_HCI` | `hci0` | BlueZ HCI adapter |
| `--ssid <ssid>` | `CPRX_SSID` | `CarPlay-AP` | Wi-Fi AP SSID sent over Bluetooth iAP2 (`0x5703`) |
| `--channel <1..=14>` | `CPRX_CHANNEL` | `6` | Wi-Fi AP 2.4 GHz channel sent over Bluetooth iAP2 (`0x5703`) |
| *(env only, never argv)* | `CPRX_PASS` | *(empty)* | Wi-Fi AP WPA2-PSK sent over iAP2 (`0x5703`); **never logged** |
| `--name <alias>` | `CPRX_NAME` | `CarPlay` | Accessory & Bluetooth friendly name |
| `--alsa-dev <dev>` | `CPRX_ALSA_DEV` | `hw:0,0` | Direct kernel Linux ALSA playback/capture PCM device |
| `--rtsp-port <port>` | `CPRX_RTSP_PORT` | `7000` | AirPlay RTSP/1.0 TCP port |
| `--mfi-bus <path>` | `CPRX_MFI_BUS` | `/dev/i2c-2` | Apple MFi 2.0C I2C device path (`0x10`) |
| `--mfi-reset-gpio <num\|none>` | `CPRX_MFI_RESET_GPIO` | `none` | Optional Linux sysfs GPIO number to pulse active-low before MFi I2C probe |
| `--homekit <path>` | `CPRX_HOMEKIT` | `/var/lib/cprxd/homekit.bin` | Persistent UTF-8 JSON v1 HAP pairing & Bluetooth peer store (`0600`) |
| `--bt-lib-dir <dir>` | `CPRX_BT_LIB_DIR` | `/var/lib/bluetooth` | Read-only BlueZ link-key directory for zero-D-Bus cold-boot direct RFCOMM |
| `--oem-icon-dir <dir>` | `CPRX_OEM_ICON_DIR` | `/usr/share/cprxd/assets` | Validated square `120`/`180`/`256` px OEM return icon PNGs |
| `--oem-icon-label <label>` | `CPRX_OEM_ICON_LABEL` | `Car` | Label under OEM return icon |
| `--sim` | *(CLI only)* | `false` | Run standalone simulated CarPlay daemon (binds `control.sock`/`hid.sock`/`gps.sock` without phone, BlueZ, SoftAP, ALSA, or MFi hardware; requires default `sim` Cargo feature) |
| `--sim-script <path>` | *(CLI only)* | *(stdin)* | Line-oriented scenario script file for `--sim` mode (fails closed on syntax errors) |
| `--sim-auto-attach` | *(CLI only)* | `false` | In `--sim` mode, auto-attach a simulated phone `100 ms` after the first `control.sock` client connects |
| `-v`, `--verbose` | `CPRX_VERBOSE` | `false` (`0`) | Enable `INFO` stderr logs |

### 7.2 Additional Tuning Variables (`CPRX_*`)

- **Input & Modes:** `CPRX_PRIMARY_INPUT` (`knob`|`touch`|`touchpad`, default `knob`), `CPRX_DISPLAY_FEATURES` (decimal or `0x` hex `displays[0].features` bitmask, default `10` = `0x0A` `KNOBS | HIGHFI_TOUCH`), `CPRX_SOFT_HOME_XY`, `CPRX_HID_MT` (`1`), `CPRX_MAX_FPS` (`60`), `CPRX_RIGHT_HAND_DRIVE` (`0`), `CPRX_OEM_RETURN_TAKE_SCREEN` (`0`).
- **HID & Socket QoS:** `CPRX_TOUCH_COALESCE` (`1`), `CPRX_TOUCH_DRAG_INFLIGHT` (`1`, clamped `1..=6`), `CPRX_EV_AC_VO` (`0`; when `1`, sets `IP_TOS=0xC0` / `IPV6_TCLASS=0xC0` + best-effort Linux `SO_PRIORITY=6`), `CPRX_TIMESYNC_STARTUP_MS` (`80`, clamped `40..=1000`), `CPRX_TIMESYNC_BOOST_MS` (`80`, clamped `40..=1000`), `CPRX_TIMESYNC_SCREEN_MS` (`120`, clamped `40..=1000`), `CPRX_TIMESYNC_STEADY_MS` (`500`, clamped `100..=2000`), `CPRX_SCREEN_RCVBUF` (`0` = unlocked DRS), `CPRX_MIC_TX_SNDBUF` (`32768`).
- **Wi-Fi / Bluetooth:** `CPRX_CHANNEL` (`6`), `CPRX_BSSID`, `CPRX_BT_MAC`, `CPRX_WIFI_IAP2` (`1`), `CPRX_IAP2_ROUTE_GUIDANCE` (`1`), `CPRX_IAP2_CALL_STATE` (`1`), `CPRX_BT_DISABLE_ON_IAP2` (`1`).

### 7.3 On-Disk Pairing Store (`--homekit`)

- **Unified `PairingStore` (`--homekit`, default `/var/lib/cprxd/homekit.bin`, `0600`):** Single atomic persistent UTF-8 JSON v1 store (`<path>.tmp` `0600` `O_NOFOLLOW` → `fsync` → `rename` → dir `fsync`, symlink-refusing, write-skipped when unchanged, read-only early-boot `EROFS` tolerated with deferred flush) holding the accessory Ed25519 identity, paired HAP controllers, most recently used `last_bt_mac`, and per-peer Bluetooth metadata (`bt_mac <-> controller_id` mapping and learned outbound iAP2 `rfcomm_channel: 1..=30` for zero-D-Bus direct RFCOMM cold boot).

---

## 8. Lifecycle Logging (`LIFE`), `BOOT_STAGE` Markers & 64 KiB Flight Recorder

### 8.1 Always-On `LIFE` Lines & Column-0 `BOOT_STAGE` Markers

Even in quiet mode (`CPRX_VERBOSE=0`), `cprxd` emits monotonic `[<secs:5>.<ms:03>s LIFE  cprxd]` lifecycle transitions (`DAEMON_START`, `CONTROL_LISTENING`, `HID_LISTENING`, `GPS_LISTENING`, `HID_FIRST_TOUCH`, `HID_FIRST_KNOB`, `HID_PARSE_ERR`, `HID_DROP_NO_SESSION`, `SEND_HID`, `OEM_ICONS_READY`, `OEM_ICONS_EMPTY`, `OEM_ICON_ERR`, `SESSION_CONNECTED`, `SESSION_LIVENESS`, `SESSION_DISCONNECTED`, `WIFI_IAP2_IDENTIFIED`, `LOCATION_CONTROL`, `LOCATION_TX_ACTIVE`, `BT_WAITING_HCI`, `BT_HCI_READY`, `BT_IAP2_CONNECTED`, `BT_RFCOMM_CLOSED`, `BT_COEX`, `BT_ACL_DISCONNECT`, `BT_CONTROLLER_MAP`, `DISABLE_BLUETOOTH`, `SCREEN_SETUP`, `SCREEN_FIRST_IDR`, `SCREEN_CADENCE` (with `clump4` and optional `pts_p50_ms`/`pts_p95_ms`), `SCREEN_CLOSED`, `ALSA_PLAYBACK_OPEN`, `AUDIO_RING_STATS` with `depth_ms`/`min_ms`/`max_ms`/`target_ms`/`drift_ppm`/`underruns`/`alt_underruns`/`trims`/`alt_max_ms`, `CARPLAY_OPEN_AUDIO`, `CARPLAY_CLOSE_AUDIO` with `rtp_ooo`/`rtp_lost`/`rtp_rtx_tx`/`rtp_rtx_ok` (plus `alt_underruns` on `AltPrompt`), `AUDIO_RX_ERR`, `CARPLAY_AUDIO_DUCK` with `volume_db`/`duration_ms`/`hw_split_bypass`/`media_muted`, `CARPLAY_AUDIO_UNDUCK` (wire `volume_db`/`duration_ms`/`media_muted` plus automatic `reason=alt_grace|watchdog`), `CARPLAY_ALT_AUDIO_STATE` (with `wait_ms` on `active=true`), `CARPLAY_AUDIO_NAV_SPLIT`, `SET_NAV_SPLIT`, `SET_MEDIA_MUTED`, `AUDIO_OUTPUT_READY`, `MAIN_AUDIO_HOLD`, `CHANGE_MODES_SUPPRESSED`, `REVERSE_CMD_REPLY`, `CALL_HIJACK_DEFER`, `CALL_HIJACK_RELEASED`, `SET_PAIRING_MODE`, `SET_PAIRING_MODE_IGNORED`, `PAIRING_MODE_SUPPRESS`, `SET_SUSPENDED`, `SUSPEND_SUPPRESS`, `BT_HANDOFF_SUPPRESSED`, `RECONNECT_SUPPRESS`, `FORGET_DEVICE`, `CLEAR_PAIRINGS`, `DISCONNECT_SESSION`, `CONNECT_SESSION`, `CONNECT_SESSION_IGNORED`) and column-0 `BOOT_STAGE stage=<name> ts_us=<mono_us> [detail=<token>]` markers to `stderr` (plus `ERROR` lines for `ALSA_PLAYBACK_XRUN`, `REVERSE_CMD_ERR`, `WIFI_IAP2_ERROR`, and rate-limited `LOCATION_TX_ERR`). Secrets (`CPRX_PASS`, Ed25519 seeds) are **never** logged.

### 8.2 Bounded ~64 KiB In-Memory Ring Flight Recorder (`SIGUSR1` / `DumpDiag`)

Every `LIFE`, `ERROR`, and `BOOT_STAGE` line is recorded into a bounded **`65,536` B (`64 KiB`)** in-memory FIFO ring alongside lock-free 32-bit atomic counters (`errors`, `audio_trims`, `alsa_xruns`, `coex_watchdogs`, `sessions_connected`).

- **`kill -USR1 $(pidof cprxd)`** (async-signal-safe `AtomicBool` latch polled in the main loop): dumps the complete 64 KiB flight recorder ring + counters to `stderr` (`=== CPRXD FLIGHT RECORDER DUMP ... ===`).
- **`DumpDiag` control command** (`{"v":1,"ts_ms":...,"cmd":{"type":"dump_diag"}}` on `/run/cprxd/control.sock`): dumps the full 64 KiB ring to `stderr` AND emits a bounded `diag_dump` event (`<= 16 KiB`) on `/run/cprxd/control.sock`.

---

## 9. Embedded ARMv7 Build, Dynamic ABI & Conformance Gate

Production ARMv7-A release builds (`cargo xtask build-armhf`) enforce:

1. **Footprint & SIMD:** `armv7-unknown-linux-gnueabihf` (`cortex-a9`, `+neon`, VFPv3, stripped release **`< 3.0 MiB`** soft bloat guardrail), zero per-frame heap allocations on Screen/Audio hot loops, zero `Instant::now() - Duration` subtractions.
2. **glibc Ceiling:** Maximum dynamic `GLIBC_*` version **`<= 2.34`** (`readelf -V`).
3. **Zero 64-bit `libatomic` Imports:** No `libatomic.so.1` dependency and zero undefined `__atomic_*_8` symbols (`readelf -d` / `nm -D -u`).
4. **100% GPL-3.0-or-later Dependency Stack:** Native L16 BE PCM (`vrev16.8` NEON), pure-Rust MPL-2.0 `symphonia-codec-aac`, and BSD-3-Clause pure-Rust `opus-pure` (zero `fdk-aac`, zero OpenSSL).
5. **Automated Golden Fixtures:** `cargo test --workspace --locked` verifies every `v=1` command/event/invalid NDJSON fixture in `fixtures/` plus sanitized iOS 15/18/26 wire vectors (`duckAudio` dB→linear, 48 kHz omitted-`spf` Opus, `txtAirPlay`, `PAUSE`, `FLUSHBUFFERED`, `GET_PARAMETER volume`, `RadioPriority`, `SetPairingMode`, `ForgetDevice`, `ClearPairings`, and `DumpDiag`).

---

## 10. Standalone Simulator Mode (`--sim`)

`cprxd --sim` runs a self-contained mock CarPlay daemon on macOS and Linux for local UI integration and headless CI testing with **zero** iPhone, BlueZ, SoftAP, ALSA, or MFi hardware dependencies:

- **100% production wire parity:** Binds `<run-dir>/control.sock` (using `ControlServer` + all 18 `v1` `ContinuityCommand` and 13 `ContinuityEvent` types), `<run-dir>/hid.sock` (using `parse_hid_datagram_bounds`, accepting `T`/`MT`/`K` and rejecting invalid datagrams such as `M take` fail-closed via `HID_PARSE_ERR`), and `<run-dir>/gps.sock` (sharing the production `LocationForwarder` `$GN -> $GP` normalization, active `LocationMask` filtering, `<= 2 Hz` per-kind rate limiting, `LOCATION_TX_ACTIVE` / `SIM_LOCATION_TX`, and rate-limited `LOCATION_TX_ERR` diagnostics for both `SendLocation` and `gps.sock`).
- **Optional `--vpu-sock` video framing:** If a video sink is listening on `--vpu-sock`, `attach` and `request_keyframe` deliver a valid `[u32_le len][H.264 Annex-B SPS+PPS+IDR]` test frame and `disconnect` closes the socket (sending EOF); otherwise `--sim` silently operates as a null sink.
- **Unprivileged temp directories:** Pass `--run-dir /tmp/cprxd-sim` (or `CPRX_RUN_DIR`) to run without root privileges.
- **Interactive vs. scripted triggers:**
  - Without `--sim-script`, `cprxd --sim` reads line-oriented triggers from `stdin` (non-blocking) and stays alive cleanly across `stdin` EOF (e.g. `</dev/null`) until `SIGINT`, `SIGTERM`, or `quit`.
  - With `--sim-script <path>`, the entire script is validated fail-closed up front (ignoring blank lines and `#` comments). Include `quit` as the final line for deterministic headless CI exit; omitting `quit` leaves the daemon running until `SIGINT`/`SIGTERM`.
  - With `--sim-auto-attach`, a simulated session attaches automatically `100 ms` after the first `control.sock` client connects.
- **Cargo feature & installation:** Enabled by default on host builds (`default = ["sim"]`). Minimal embedded ARMv7 release builds (`cargo xtask build-armhf`) omit `sim` via `--no-default-features` to keep the embedded binary lean under the `< 3.0 MiB` soft bloat guardrail.
  - **Prebuilt host binaries (recommended):** Download `cprxd-sim-macos-arm64` (Apple Silicon macOS) or `cprxd-sim-linux-x86_64` (Linux x86_64) plus `SHA256SUMS` (covering all release assets) from [GitHub Releases](https://github.com/OpenMZD/cprxd/releases/latest), verify the checksum (`grep ' cprxd-sim-macos-arm64$' SHA256SUMS | shasum -a 256 -c -` on macOS or `grep ' cprxd-sim-linux-x86_64$' SHA256SUMS | sha256sum -c -` on Linux), `chmod +x`, and run `--sim --run-dir /tmp/cprxd-sim --sim-auto-attach`.
  - **Build from release tarball (any host arch):** Because `OpenMZD/cprxd` uses Git's SHA-256 object format, `cargo install --git https://github.com/OpenMZD/cprxd.git cprxd` is not yet supported by Cargo's `libgit2` backend. Instead, download a GitHub `.tar.gz` release archive (`curl -fsSL https://github.com/OpenMZD/cprxd/archive/refs/tags/v0.4.9.tar.gz | tar -xz && cargo install --locked --path cprxd-0.4.9/crates/cprxd`).

### 10.1 Scenario Script & Interactive `stdin` Trigger DSL

Arguments support single quotes (`'...'`) and double quotes (`"..."` with `\"` / `\\` escapes); `#` outside quotes starts a comment. Unknown commands, unknown or duplicate flags, or invalid arguments fail closed.

| Command | Arguments | Effect / Emitted `v1` Events |
|---|---|---|
| `wait-client` | `[timeout_ms]` (default `30000`, `0` = wait forever) | Pauses script until a `control.sock` client connects (exits non-zero on timeout) |
| `sleep` | `<ms>` | Waits `<ms>` ms while continuing to service `control.sock`, `hid.sock`, and signals |
| `attach` | `[device_name] [bt_mac]` | Touches `carplay-incoming`, sends synthetic `--vpu-sock` IDR if connected, emits `radio_priority(true)`, `session_state(connected=true, session_id=N)`, `modes_changed` (`controller`) |
| `disconnect` | *(none)* | Closes `--vpu-sock` (EOF), clears active call/guidance/alt-audio/location, emits `session_state(connected=false, session_id=N)`, `modes_changed` (`accessory`), `radio_priority(false)` |
| `pairing` | `<on\|off>` | Mirrors `set_pairing_mode` (`on` disconnects any live session & clears `wifi_priority`) |
| `call` | `<idle\|dialing\|incoming\|ringing\|active\|holding\|held\|disconnecting> [caller]` | Emits `call_state` + updated `modes_changed` (`phone_call`) |
| `alt-audio` | `<on\|off>` | Emits `alt_audio_state` |
| `route-guidance` | `<active\|inactive\|rerouting\|arrived\|paused\|cancelled> [maneuver] [distance_m] [road_name] [--current-road <STR>] [--dest <STR>] [--speed-limit <KPH>] [--eta <SECS>]` | Accepts any `snake_case` `CarPlayManeuverType` (`roundabout_exit:N`) or raw iAP2 code `0..=53`, plus optional quote-aware `--current-road`, `--dest`, `--speed-limit` (`u16` km/h), and `--eta` (`u32` s) flags matching production `CarPlayRouteGuidance`; emits `route_guidance` + `modes_changed` (`turn_by_turn`) |
| `oem-exit` | *(none)* | Simulates tapping the OEM return icon; emits `modes_changed` returning `screen_owner` to `"accessory"` |
| `radio-priority` | `<wifi\|bt\|balanced>` | Emits `radio_priority` (`wifi` → `true`, `bt`/`balanced` → `false`) |
| `location` | `<on [gga\|rmc\|hdt...] \| off>` | Updates active `LocationMask` (default `gpgga+gprmc+gphdt` on bare `location on`; case-insensitive `gga`/`gpgga`, `rmc`/`gprmc`, `hdt`/`gphdt` selective tokens; unknown tokens fail closed; `location off` clears mask and resets `LocationForwarder`), emits `location_control` and `LOCATION_CONTROL` |
| `speech` | `<off\|speaking\|recognizing>` | Emits `modes_changed` updating `speech` |
| `time` | `<off \| <utc_ms> [utc_offset_min] [dst_offset_min]>` | Emits valid or invalid `time_observation` (`iap2_device_time`) |
| `quit` | *(none)* | Cleanly shuts down and unlinks `control.sock`, `hid.sock`, and `gps.sock` |
