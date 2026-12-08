# Greenlight OS IPC & Runtime ABI Specification (`cprxd`)

**License:** GPL-3.0-or-later  
**Applies To:** Any drop-in Wireless CarPlay receiver executable staged at `/usr/bin/greenlight-carplay-rx` (specifically `cprxd`) interfacing with `greenlightd`, `greenlight-vpu`, and `/init` on ARMv7 Linux automotive head units.

---

## Table of Contents

1. [Process Lifecycle & Failure Semantics](#1-process-lifecycle--failure-semantics)
2. [Channel 1 — H.264 Video Stream Socket (`/run/greenlight/vpu-stream.sock`)](#2-channel-1--h264-video-stream-socket-rungreenlightvpu-streamsock)
3. [Channel 2 — Continuity Control & Metadata IPC (`/run/greenlight/carplay-continuity.sock`)](#3-channel-2--continuity-control--metadata-ipc-rungreenlightcarplay-continuitysock)
4. [Channel 3 — Low-Latency UDP HID Bridge (`127.0.0.1:49876`)](#4-channel-3--low-latency-udp-hid-bridge-12700149876)
5. [50 Hz → 60 Hz PWL-EMA Touch Resampler & Wait-Free Video-Frame PLL](#5-50-hz--60-hz-pwl-ema-touch-resampler--wait-free-video-frame-pll)
6. [Commander Knob Coalescer & Socket QoS Rules](#6-commander-knob-coalescer--socket-qos-rules)
7. [Complete Environment Variable Contract (`GL_*` / `GREENLIGHT_*`)](#7-complete-environment-variable-contract-gl_--greenlight_)
8. [Always-On Lifecycle Logging (`LIFE`) & `BOOT_STAGE` Waterfall Markers](#8-always-on-lifecycle-logging-life--boot_stage-waterfall-markers)
9. [ARMv7 Target Build, Dynamic ABI & Conformance Gate](#9-armv7-target-build-dynamic-abi--conformance-gate)

---

## 1. Process Lifecycle & Failure Semantics

`/init` launches the receiver binary under `supervise.sh` with stdout/stderr redirected to `/tmp/carplay-rx.log` under a hard **`524,288` B (`512 KiB`)** rotation cap:

1. **Single-owner hardware discipline:** `cprxd` owns Bluetooth `hci0` iAP2 RFCOMM, MFi 2.0C `/dev/i2c-2 @ 0x10`, AirPlay TCP/UDP listeners on `GL_IFACE` (`wlan0`), and CarPlay ALSA playback/capture (`hw:0,0`) while a CarPlay audio stream is live. `greenlightd` remains sole DRM Master, VIP SPI master, and LVDS touch/hardkey owner.
2. **Walk-away / graceful disconnect hygiene:** Whenever the connected phone disconnects (TEARDOWN, TCP EOF, timing timeout, or `DisconnectSession`), `cprxd` MUST:
   - Emit `ContinuityEvent::SessionState { connected: false, device_name: None, wireless: true }`.
   - Emit `ContinuityEvent::AltAudioState { active: false }` if navigation audio was active.
   - Immediately **close** its `/run/greenlight/vpu-stream.sock` connection (sending EOF to `greenlight-vpu` so no frozen last frame remains painted on screen).
   - Silence and release ALSA audio rings cleanly.
   - Reset touch resampler, Video-Frame PLL, and knob coalescer state, and return immediately to listening/reconnecting without exiting.
3. **Crash-restart idempotency:** If `cprxd` terminates unexpectedly mid-drive, `greenlightd` detects Continuity/VPU EOF, clears CarPlay screen/audio/HUD/call state, and returns to native UI. Upon restart by `supervise.sh`, `cprxd` reconnects to `/run/greenlight/carplay-continuity.sock`, emits `Hello`, and receives fresh `SetNightMode`, `SetOemIcons`, and `SetNavGain` automatically.
4. **Clean `SIGTERM` / `SIGINT`:** Close active AirPlay session, VPU socket, and Continuity socket cleanly, then exit with status `0`.
5. **Single-authoritative-transport invariant:** Once `cprxd` connects to `/run/greenlight/carplay-continuity.sock` and emits `Hello`, `greenlightd` routes Continuity commands strictly over Unix (never duplicating onto UDP `:49877`) and sends discrete Consumer/Telephony HID actions strictly via `ContinuityCommand::SendHid` (never duplicating onto legacy UDP `:49876`).

---

## 2. Channel 1 — H.264 Video Stream Socket (`/run/greenlight/vpu-stream.sock`)

### 2.1 Transport & Connection Model

- **Primary path:** `GL_VPU_STREAM_SOCK` (default `/run/greenlight/vpu-stream.sock`), `AF_UNIX`, `SOCK_STREAM`.
- **Owner / Direction:** `greenlight-vpu --daemon` binds and listens (`0600`). **`cprxd` connects as a client** when the CarPlay Screen TCP stream opens (attaches to pre-warmed CODA960 in `< 1 ms`) and closes the socket when the Screen stream closes.
- **Socket tuning:** Set `SO_SNDBUF = 1,048,576` (`1 MiB`) on the connected Unix socket to absorb IDR bursts without blocking the Screen TCP reader.
- **Fallback decoder spawn:** If `/run/greenlight/vpu-stream.sock` does not exist or refuses connection AND `GL_DECODER` (default `/usr/bin/greenlight-vpu`) is executable, spawn `$GL_DECODER` with optional `$GL_SHM` argument, expand stdin pipe via `fcntl(fd, F_SETPIPE_SZ, 1048576)`, and write the identical framed stream to child stdin.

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
| Hard maximum (`MAX_VPU_FRAME_BYTES`) | **`4,194,304` B (`4 MiB`)** — frames exceeding this bound MUST be dropped / rejected fail-closed |
| Bitstream format | `800×480 @ 60 fps` H.264 Annex-B (`00 00 00 01` 4-byte start codes; YUV420) |
| Parameter sets (`SPS` + `PPS`) | MUST prepend cached Annex-B `SPS` (`NAL & 0x1F == 7`) + `PPS` (`NAL & 0x1F == 8`) before EVERY `IDR` (`NAL & 0x1F == 5`), on the first frame after socket connect/reconnect, and upon `RequestKeyframe` / `M keyframe` |
| Broken pipe / VPU restart | On `EPIPE`/`ECONNRESET`, close fd, attempt bounded reconnect to `/run/greenlight/vpu-stream.sock`, trigger `forceKeyFrame` to iPhone, and resume with `SPS+PPS+IDR` |

---

## 3. Channel 2 — Continuity Control & Metadata IPC (`/run/greenlight/carplay-continuity.sock`)

### 3.1 Transport, Role & Framing Limits

| Transport | Endpoint | Owner / Role | Framing & Hard Size Cap |
|---|---|---|---|
| **Primary (Unix stream)** | `GL_CONTINUITY_SOCK` (default `/run/greenlight/carplay-continuity.sock`, mode `0600` in `0700` dir) | `greenlightd` binds & listens; **`cprxd` connects as client** (retry every `250 ms` if not yet up, auto-reconnect on EOF) | UTF-8 `\n`-delimited JSON (`NDJSON`), **max `16,384` B (`16 KiB`) per line** |
| **Fallback (UDP, ONLY when Unix disconnected)** | `GL_CONTINUITY_CMD_UDP` (`127.0.0.1:49877`, rx listens) / `GL_CONTINUITY_EVT_UDP` (`127.0.0.1:49878`, rx sends) | Unidirectional localhost UDP pair | Single NDJSON line per datagram, **max `8,192` B (`8 KiB`)** |

### 3.2 Versioned Wire Envelope (`CONTINUITY_API_VERSION = 1`)

Every message is a single UTF-8 JSON object terminated by `\n`:

```json
{"v":1,"ts_ms":12345,"cmd":{"type":"..."}}
{"v":1,"ts_ms":12346,"event":{"type":"..."}}
```

- `v`: Required integer `1`. Any message with `v != 1` MUST be rejected fail-closed.
- `ts_ms`: Monotonic millisecond timestamp (`CLOCK_MONOTONIC`).
- Body key: `"cmd"` (`greenlightd → cprxd`) or `"event"` (`cprxd → greenlightd`), internally tagged by `"type"` (`snake_case`).
- Partial reads across non-blocking `WouldBlock` polls MUST be buffered; any line exceeding `16,384` B MUST fail closed without unbounded allocation.

### 3.3 Commands (`greenlightd → cprxd`) — Complete 9-Variant Schema

#### 1. `set_night_mode`
```json
{"v":1,"ts_ms":1005,"cmd":{"type":"set_night_mode","enabled":true}}
```
- Cache latest `enabled` value for `/info` `nightMode`, send AirPlay `/command setNightMode` if session is live, and reply with `ContinuityEvent::NightModeAck { enabled }`.

#### 2. `change_modes`
```json
{
  "v":1,"ts_ms":2000,
  "cmd":{
    "type":"change_modes",
    "request":{
      "screen":{"transfer":"borrow","entity":"accessory","reason":"reverseCamera","take_constraint":"never","borrow_constraint":"never"},
      "main_audio":{"transfer":"take","entity":"accessory","take_constraint":"anytime","borrow_constraint":"anytime"},
      "turn_by_turn":null,
      "phone_call":null,
      "speech":null
    }
  }
}
```
All 5 fields inside `request` are optional (`skip_serializing_if = "Option::is_none"`):
- `screen`, `main_audio`: `{ "transfer": "take"|"borrow"|"unborrow", "entity": "controller"|"accessory", "reason"?: "reverseCamera"|"phoneCall"|"speech"|"navPrompt"|"transientUi", "take_constraint"?: "anytime"|"userInitiated"|"never", "borrow_constraint"?: "anytime"|"userInitiated"|"never" }`
- `turn_by_turn`, `phone_call`: omitted (no change) OR `null` (clear) OR `"controller"` | `"accessory"`
- `speech`: omitted (no change) OR `null` (clear) OR `{ "entity": "controller"|"accessory", "mode": "speaking"|"recognizing" }`
- **Hot-Screen Rule (`GL_OEM_RETURN_TAKE_SCREEN=0`):** When `greenlightd` operates in hot-screen mode, it omits `screen` transfers on Home/Reverse transitions while continuing to sync `main_audio` and `turn_by_turn`. If `change_modes` explicitly requests `screen`, translate to AirPlay `/command changeModes` (`ResourceID=1`).

#### 3. `request_ui`
```json
{"v":1,"ts_ms":2100,"cmd":{"type":"request_ui","url":"maps:"}}
```
- `url`: `""` (CarPlay Home/Dashboard), `"maps:"`, `"nowplaying:"`, `"mobilephone:"`, `"sms:"`, or custom URL.
- **Validation:** `url.len() <= 256` bytes, zero ASCII/Unicode control characters.
- Action: send AirPlay `/command requestUI` with `params.url` (omit `url` key if empty string, or pass `""` per iOS version).

#### 4. `request_keyframe`
```json
{"v":1,"ts_ms":2105,"cmd":{"type":"request_keyframe"}}
```
- Action: send AirPlay `/command forceKeyFrame` for the main display UUID; ensure cached `SPS + PPS` are prepended to the resulting IDR frame sent to VPU.

#### 5. `send_hid`
```json
{"v":1,"ts_ms":2200,"cmd":{"type":"send_hid","action":{"kind":"acHomePulse"}}}
```
Exact `"action"` tagged union (`"kind"`, `camelCase`):
- `{"kind":"acHomePulse"}` — Consumer `0x000C / 0x0223` (`AC Home`). Hold press **`>= 100 ms`** before sending release!
- `{"kind":"acBack","pressed":true|false}` — Consumer `0x000C / 0x0224` (`AC Back`) on Commander Knob report bit 2.
- `{"kind":"siriVoicePulse"}` — Trigger Siri (`requestSiri` `ButtonDown (2)` → `100 ms` → `ButtonUp (3)`).
- `{"kind":"playPausePulse"}` — Media HID `[0x03]` → `[0x00]`.
- `{"kind":"nextTrackPulse"}` — Media HID `[0x04]` → `[0x00]`.
- `{"kind":"prevTrackPulse"}` — Media HID `[0x05]` → `[0x00]`.
- `{"kind":"callAnswerPulse"}` — Telephony HID `[0x01]` → `[0x00]`.
- `{"kind":"callHangupPulse"}` — Telephony HID `[0x03]` → `[0x00]`.

#### 6. `set_oem_icons`
```json
{
  "v":1,"ts_ms":1010,
  "cmd":{
    "type":"set_oem_icons",
    "label":"Mazda",
    "icons":[
      {"width_px":120,"height_px":120,"prerendered":true,"byte_len":9412,"path":"/usr/share/greenlight/assets/carplay-mazda-oem-120.png"},
      {"width_px":180,"height_px":180,"prerendered":true,"byte_len":16204,"path":"/usr/share/greenlight/assets/carplay-mazda-oem-180.png"},
      {"width_px":256,"height_px":256,"prerendered":true,"byte_len":27810,"path":"/usr/share/greenlight/assets/carplay-mazda-oem-256.png"}
    ]
  }
}
```
- **Validation (fail-closed):** `label.len() <= 64` B (no control chars), `icons.len() <= 8`, each `path` non-empty `<= 256` B, no control chars, no `..` parent traversal, must be a regular file (reject symlinks), `file_size <= 524,288` B (`512 KiB`), valid PNG signature + IHDR + chunk CRC-32 + 8-bit non-interlaced RGB/RGBA square `120`/`180`/`256` px.

#### 7. `send_location`
```json
{
  "v":1,"ts_ms":3000,
  "cmd":{
    "type":"send_location",
    "fix":{
      "timestamp_utc_ms":1796493600000,"latitude_deg":43.0731,"longitude_deg":-89.4012,
      "altitude_m":266.0,"geoid_separation_m":-33.0,"speed_kph":54.0,"heading_deg":180.5,
      "satellites":10,"hdop":0.8,"fix_quality":"GpsFix"
    },
    "nmea_sentences":["$GPGGA,...*XX\r\n","$GPRMC,...*XX\r\n","$GPHDT,...*XX\r\n"]
  }
}
```
- `fix_quality` enum (PascalCase): `"Invalid"` | `"GpsFix"` | `"DgpsFix"` | `"DeadReckoning"`.
- Action: When Wi-Fi iAP2 `StartLocationInformation` (`0xFFFA`) is active, forward each validated NMEA 0183 sentence matching the active `NmeaSentenceMask` in iAP2 `LocationInformation` (`0xFFFB`) over `iAPSendMessage`.
- **Fail-Closed Real-Car GNSS Rule:** NEVER invent static or synthetic coordinates unless `GREENLIGHT_BENCH_GPS=1` (exact string `"1"`)!

#### 8. `set_nav_gain`
```json
{"v":1,"ts_ms":4000,"cmd":{"type":"set_nav_gain","gain_db":-3.0}}
```
- **Validation:** `gain_db` MUST be finite and within **`-24.0..=+12.0`** dB.
- Action: Apply linear gain `10^(gain_db / 20)` smoothly to spoken navigation (`AltAudio` / `is_alt_prompt`) PCM in the ALSA mixer without altering media volume.

#### 9. `disconnect_session`
```json
{"v":1,"ts_ms":5000,"cmd":{"type":"disconnect_session","clear_bt_last":true,"bt_mac":"AA:BB:CC:DD:EE:FF"}}
```
- `clear_bt_last`: `bool` (default `false`); `bt_mac`: `Option<String>` (`1..=32` chars, no control chars).
- Action: Tear down any active AirPlay RTSP/iAP2 session immediately, emit `SessionState { connected: false, .. }`, close VPU socket, and if `clear_bt_last == true` remove `GL_BT_CACHE` (`bt-last.txt`) + cancel any pending auto-reconnect targeting `bt_mac` (or all targets if `bt_mac` is omitted). If `bt_mac` is `None` and `clear_bt_last == true` (Clear All Pairings), also clear `paired_controllers` if requested by policy or forget Bluetooth target cleanly.

---

### 3.4 Events (`cprxd → greenlightd`) — Complete 11-Variant Schema

#### 1. `hello`
```json
{
  "v":1,"ts_ms":100,
  "event":{
    "type":"hello",
    "rx_version":"cprxd-0.1.0",
    "capabilities":["modes","night_mode","hid","hud","call_state","location","alt_audio","oem_icons"]
  }
}
```
- Emit immediately upon connecting to `/run/greenlight/carplay-continuity.sock` (and after every reconnect). Triggers immediate bootstrap (`set_night_mode` + `set_oem_icons` + `set_nav_gain`) from `greenlightd`.

#### 2. `session_state`
```json
{"v":1,"ts_ms":500,"event":{"type":"session_state","connected":true,"device_name":"iPhone","wireless":true}}
```
- `device_name`: `Option<String>` (`skip_serializing_if = "Option::is_none"`). On disconnect, emit `connected: false`, `device_name: None`.

#### 3. `modes_changed`
```json
{
  "v":1,"ts_ms":510,
  "event":{
    "type":"modes_changed",
    "snapshot":{
      "carplay_connected":true,
      "screen_owner":"controller",
      "screen_permanent_owner":"controller",
      "screen_borrowed":false,
      "main_audio_owner":"controller",
      "main_audio_permanent_owner":"controller",
      "main_audio_borrowed":false,
      "turn_by_turn":null,
      "phone_call":null,
      "speech":null,
      "reverse_active":false
    }
  }
}
```
- **OEM Return Icon tap (`GL_OEM_RETURN_TAKE_SCREEN=0`):** Emit `modes_changed` with `screen_owner: "accessory"`, `screen_permanent_owner: "accessory"`, `screen_borrowed: false` on EVERY tap of the CarPlay OEM Return Icon without tearing down the iOS Screen TCP stream! `greenlightd` handles repeat taps `#1/#2/#N` cleanly and ignores repeated `Controller` echoes after initial session focus.

#### 4. `route_guidance`
```json
{
  "v":1,"ts_ms":6000,
  "event":{
    "type":"route_guidance",
    "guidance":{
      "route_state":"active",
      "maneuver":{"kind":"left"},
      "distance_to_maneuver_m":250,
      "distance_units":"meters",
      "road_name":"Main St",
      "current_road_name":"Oak Ave",
      "destination_name":"Downtown",
      "speed_limit_kph":50,
      "eta_seconds":420
    }
  }
}
```
- `route_state` (`snake_case`): `"not_set"` | `"active"` | `"rerouting"` | `"arrived"` | `"paused"` | `"cancelled"`.
- `distance_units` (`snake_case`): `"kilometers"` | `"miles"` | `"meters"` | `"yards"` | `"feet"`.
- `maneuver` (tagged `"kind"`, `snake_case`): `"no_turn"`, `"straight"`, `"slight_left"`, `"left"`, `"sharp_left"`, `"slight_right"`, `"right"`, `"sharp_right"`, `"u_turn_left"`, `"u_turn_right"`, `{"kind":"roundabout_exit","exit_number":2}`, `"merge_left"`, `"merge_right"`, `"keep_left"`, `"keep_right"`, `"off_ramp_left"`, `"off_ramp_right"`, `"arrive"`, `"arrive_left"`, `"arrive_right"`, `"off_route"`.

#### 5. `call_state`
```json
{
  "v":1,"ts_ms":7000,
  "event":{
    "type":"call_state",
    "call":{
      "status":"active",
      "call_uuid":"1234-5678",
      "display_name":"Alex",
      "started_mono_ms":7000,
      "direction":"incoming",
      "muted":false
    }
  }
}
```
- `status` (`snake_case`): `"idle"` | `"dialing"` | `"incoming"` | `"active"` | `"holding"` | `"disconnecting"`.
- `direction` (`snake_case`, optional): `"incoming"` | `"outgoing"`.

#### 6. `oem_icon_requested`
```json
{"v":1,"ts_ms":450,"event":{"type":"oem_icon_requested","sizes_px":[120,180,256]}}
```

#### 7. `location_control`
```json
{
  "v":1,"ts_ms":550,
  "event":{
    "type":"location_control",
    "active":true,
    "mask":{"gpgga":true,"gprmc":true,"gpvtg":false,"gphdt":true}
  }
}
```

#### 8. `night_mode_ack`
```json
{"v":1,"ts_ms":1008,"event":{"type":"night_mode_ack","enabled":true}}
```

#### 9. `hid_set_input_mode`
```json
{"v":1,"ts_ms":1200,"event":{"type":"hid_set_input_mode","uuid":"9a2b3c4d-1111-4222-8333-000000000002","mode":"scrolling"}}
```
- `mode` (`camelCase`): `"default"` | `"character"` | `"scrolling"` | `"scrollingWithCharacters"` | `"dialPad"`.

#### 10. `disable_bluetooth`
```json
{"v":1,"ts_ms":1500,"event":{"type":"disable_bluetooth","device_id":"AA:BB:CC:DD:EE:FF"}}
```

#### 11. `alt_audio_state`
```json
{"v":1,"ts_ms":8500,"event":{"type":"alt_audio_state","active":true}}
```
- Emitted on every edge transition of the spoken navigation / alert classifier (`WIRE_SPEC.md §11.2`), causing `greenlightd` to switch the vehicle Bose/audio bus between `Media` and `Navigation` so the physical volume knob adjusts Navigation volume independently while maps are speaking!

---

## 4. Channel 3 — Low-Latency UDP HID Bridge (`127.0.0.1:49876`)

`cprxd` binds a localhost UDP socket on **`127.0.0.1:49876`** (non-blocking or dedicated high-priority thread) receiving single-line ASCII datagrams (`<= 128` bytes, reject control characters other than trailing `\r`/`\n`).

| Prefix | Exact ASCII Wire Grammar | Semantics & Bounds |
|---|---|---|
| `T` | `T <down:0\|1> <x:0..=800> <y:0..=480>` | Single-finger primary slot (`0`) touch event. `down=1` press/move, `down=0` lift. Clamped to `0..=800`, `0..=480`. Fed into 50→60 Hz PWL-EMA touch resampler (§5). |
| `MT` | `MT <count:1..=4> <slot0:0..=3> <down0:0\|1> <x0> <y0> [...]` | 1..4 simultaneous multi-touch contacts (pinch/zoom/pan). Each contact tuple is 4 whitespace-separated integers (`slot`, `down`, `x`, `y`). Encodes the 24-byte 4-finger Multi-Touch HID report (`WIRE_SPEC.md §9.1`). |
| `K` | `K <sel:0\|1> <back:0\|1> <home:0\|1> <dx:i8> <dy:i8> <wheel:i8>` | Commander Knob state: `sel` (Button 1), `back` (AC Back), `home` (AC Home), `dx/dy` (`-127..=127` or `-1..=1`), `wheel` (`-127..=127`). Routed through Commander Knob Coalescer (§6.1). Neutral release is `K 0 0 0 0 0 0`. |
| `G` | `G <action>` *(optional diagnostic/gesture alias)* | Reserved for optional gesture/control helpers; ignore unrecognized `G` tokens gracefully without erroring. |
| `M` | `M take` \| `M untake` \| `M keyframe` | Legacy mode/keyframe commands: `take` = AirPlay `changeModes(Take MainScreen, UserInitiated)`; `untake` = AirPlay `Untake MainScreen` + `requestUI("")`; `keyframe` = AirPlay `forceKeyFrame` (`SPS+PPS+IDR`). |

**Input Pacing Note from `greenlightd`:**
- `greenlightd` forwards Touch `Down` and `Up` edges immediately (`< 50 µs`), flushes a pre-lift final move before `Up` to preserve flick velocity, and uses a relaxed `4.0 ms` burst guard so all raw ~50 Hz LVDS UART polls (including `< 14.5 ms` jittered samples) flow directly into `cprxd`'s 60 Hz PWL-EMA resampler!

---

## 5. 50 Hz → 60 Hz PWL-EMA Touch Resampler & Wait-Free Video-Frame PLL

Automotive LVDS digitizers commonly sample at **50 Hz (`20 ms`)** while CarPlay renders at **60 Hz (`16.667 ms`)**, causing a 10 Hz beat stutter during drags/scrolls if raw samples are forwarded unresampled. `cprxd` MUST implement the deterministic fixed-point **PWL-EMA + Wait-Free 60 Hz Video-Frame PLL** resampler (enabled by default, `GL_TOUCH_RESAMPLE=1`):

### 5.1 Fixed-Point Per-Finger State (`slots 0..4`)

Per finger slot:
- 4-entry circular history buffer (`HIST_CAP = 4`) of real hardware samples `(t_us: u64, x: u16, y: u16)`.
- Smoothed Q12 velocity `(vx_q12: i32, vy_q12: i32)` in **Q12 pixels per millisecond** (`1 px/ms = 4096`).
- Last emitted coordinate `(emit_x: u16, emit_y: u16)` plus flags `active`, `moved`, `has_emitted`, `dirty`.

### 5.2 Exact Feed Rules (On Incoming `T` / `MT` Datagram at `now_us`)

1. **Finger Down:** Reset history to single sample `(x, y, now_us)`, `vx_q12 = vy_q12 = 0`, `emit = (x, y)`, **emit immediately (0 ms press latency)**!
2. **Stationary Pre-Move Repeat (`!moved && x == last.x && y == last.y`):** Refresh `last.t_us = now_us` without polluting history; do not emit.
3. **Stationary Mid-Drag Repeat (`moved && x == last.x && y == last.y`):** Zero velocity immediately (`vx_q12 = vy_q12 = 0`) so extrapolation cannot drift past a resting finger, while keeping the prior chord intact for monotonicity.
4. **First Movement (`!moved`):** Set `moved = true`. If `2000 <= dt_us <= 35000`, initialize `v = ((coord - last) * 4096000) / dt_us` and push sample; if `dt_us > 35000` (long hold before drag), re-anchor history with `v = 0`. **Emit immediately (0 ms drag-start latency)**!
5. **Subsequent Moves (`moved`):**
   - If `dt_us < 2000` (back-to-back burst): overwrite `last` in place without dividing by tiny `dt`.
   - If `dt_us > 60000` (resumed after hold): clear history, re-anchor with `v = 0`, emit immediately.
   - Otherwise compute instantaneous `vx, vy` in Q12 px/ms. If `count < 2 || dt_us > 50000`, set `v = v_inst`; else apply **`0.65 * v_new + 0.35 * v_prev`** EMA using exact integer arithmetic:
     `v_ema = (166 * v_new + 90 * v_prev) >> 8` (truncating toward zero). Push sample.
6. **Streaming Active Check:** A finger needs periodic 60 Hz ticks while `active && moved && count >= 2 && (now_us - last.t_us) <= 23000`.

### 5.3 Exact 60 Hz Tick Evaluation (`FRAME_US = 16,667`)

Evaluate at `t_eval = now_us - latency_us` (default `latency_us = 10000` = `10 ms`, `max_pred_us = 8000` = `8 ms`):

1. **Piecewise-Linear Interpolation (`t_eval <= t_last`):**
   Find the two bracketing consecutive real samples `(t0, p0)` and `(t1, p1)` with `t0 <= t_eval <= t1` (`0 < t1 - t0 <= 1_000_000 µs`):
   `p_q12 = p0 * 4096 + ((p1 - p0) * 4096 * (t_eval - t0)) / (t1 - t0)`
   (Zero overshoot, zero phase lag.)
2. **Bounded Extrapolation (`t_eval > t_last`):**
   `pred_us = clamp(t_eval - t_last, 0, min(max_pred_us, (dt_last * 3) / 5))` *(never exceed `0.6 × dt_last`)*
   `p_q12 = p_last * 4096 + (v_q12 * pred_us) / 1000`
3. **Single General Monotonicity Invariant (Chromium Rule):**
   Let real chord `(rdx, rdy) = (last.x - prev.x, last.y - prev.y)` and candidate displacement `(cdx, cdy) = (xq12 - emit_x*4096, yq12 - emit_y*4096)`.
   If `cdx * rdx + cdy * rdy < 0`, **clamp output to `(emit_x, emit_y)`** so resampled coordinates NEVER snap backward against the latest real hardware motion!
4. **Rounding & Clamping:** `out = clamp((vq12 + 2048) >> 12, 0, max_coord)`.
5. **Velocity-Consistent Finger Up:** If lift arrives with `(raw_x, raw_y) == (last.x, last.y)` within `<= 24000 µs` of `last.t_us`, evaluate the resampler at `now_us` for the lift coordinate (else hold `emit_x, emit_y`); if `(raw_x, raw_y)` moved, apply the same monotonicity dot-product check against `(emit_x, emit_y)` before emitting the immediate lift report.

### 5.4 Wait-Free ARMv7 32-Bit Seqlock Video-Frame PLL

Eliminates head-unit vs. iPhone crystal drift across iOS's 60 Hz frame-latch boundary **without** 64-bit atomic instructions (zero `__atomic_*_8` / `libatomic` calls on ARMv7!):

- **Fields (all 32-bit atomics):** `seq: AtomicU32`, `anchor_lo: AtomicU32`, `anchor_hi: AtomicU32`, `locked_gen: AtomicU32`, `reset_gen: AtomicU32` (increments by `+2`, always even; locked sentinel = `reset_gen | 1`, always odd and never `0`), `writer_lock: AtomicU32`.
- **On every incoming Screen `VideoFrame` (`observe_frame(now_us)`):**
  1. Non-blocking try-lock `writer_lock` (`swap(1, Acquire)`); return immediately if contended.
  2. Compute `dt = now_us - prev_vf_us`. **Outlier gate:** ignore if `dt < 14,000 µs` or `dt > 19,000 µs` (filters out static idle screens and Wi-Fi retry bursts!).
  3. Advance previous `anchor` by nearest integer multiple of `16,667 µs` (`steps = (diff + 8333) / 16667`), compute phase error `err = clamp(now_us - anchor, -2500, +2500)`, adjust `anchor += err / 16` (`sar4`).
  4. Write `seq + 1` → `Release` fence → store `anchor_lo`, `anchor_hi` → `seq + 2 (Release)` → `locked_gen = reset_gen | 1 (Release)` → `writer_lock = 0 (Release)`.
- **Reader (`next_tick_us(now_us, min_gap_us, phase_us)`):**
  - Read `anchor_lo`/`anchor_hi` under standard seqlock retry loop (max 8 tries, `Acquire` fence before verifying `s1 == s2` and `reset_gen` unchanged).
  - If locked, snap next tick to `anchor + phase_us + k * 16,667 >= now_us + min_gap_us`.
  - If unlocked (idle screen), pace freely at `now_us + 16,667 µs`.
- **Reset (`pll_reset()`):** `reset_gen.fetch_add(2, Release)` on session start/disconnect.

---

## 6. Commander Knob Coalescer & Socket QoS Rules

### 6.1 Commander Knob Wheel Coalescer

Because Reverse Events are stop-and-wait (`1` in-flight `POST /command`), rapid rotary encoder spins (`30–60 detents/s`) can queue up faster than wireless RTT. `cprxd` MUST coalesce knob traffic cleanly:

1. Track `inflight: bool`, `pending_wheel: i8`, and `pending_buttons: Option<KnobButtonsState>` (plus `sess_gen: u64` to discard stale completions across reconnects).
2. When a `K` datagram arrives:
   - Accumulate `wheel` into `pending_wheel` via saturating `i8` addition (`-127..=+127`).
   - **Ordering Invariant (CRITICAL):** Whenever a button (`sel`, `back`, `home`) or 4-way D-pad (`dx`, `dy`) edge changes while `pending_wheel != 0`, **flush the accumulated `pending_wheel` report FIRST** (carrying the *previous* button state), THEN send the new button/tilt edge report (with `wheel = 0`)! This guarantees that spinning 3 clicks and immediately pushing Select ALWAYS highlights item +3 before clicking it.
   - If `inflight == false`, dispatch immediately; when the Reverse Event `200 OK` returns, immediately drain any accumulated `pending_wheel` or queued button edge.

### 6.2 Network Socket QoS Summary (Real-Silicon Verified on 2.4 GHz AP)

| Socket | WMM Access Category | `IP_TOS` / `IPV6_TCLASS` | Buffer & TCP Tuning |
|---|---|---|---|
| **Reverse Events TCP** (`hidSendReport` / commands) | **`AC_VO`** (default `GL_EV_AC_VO=1`) | `0xC0` (DSCP CS6) | `TCP_NODELAY=1`, one-shot `TCP_QUICKACK`, strict stop-and-wait (`GL_EV_STOP_WAIT=1`) |
| **Screen Video TCP** (H.264 RX) | **`AC_VI`** | `0x80` (DSCP CS4) | `SO_RCVBUF` **unlocked** (Linux TCP DRS unless `GL_SCREEN_RCVBUF > 0`), one-shot `TCP_QUICKACK` |
| **Uplink Mic Audio UDP** (Siri / Call TX) | **`AC_BE`** | `0x00` | Bounded **`SO_SNDBUF = 32768`** (`GL_MIC_TX_SNDBUF`), drop queued packets `> 160 ms` old |
| **RTSP Control TCP** | `AC_BE` | `0x00` | `TCP_NODELAY=1` |
| **VPU Unix Stream** (`/run/greenlight/vpu-stream.sock`) | N/A | N/A | `SO_SNDBUF = 1048576` (`1 MiB`) |

---

## 7. Complete Environment Variable Contract (`GL_*` / `GREENLIGHT_*`)

### 7.1 Required Variables Exported by `/init` (Conformance-Verified)

| Variable | Example / Default on Head Unit | Semantics |
|---|---|---|
| `GL_PRIMARY_INPUT` | `knob` (`knob` \| `touch` \| `touchpad`) | Maps to `/info` `displays[].primaryInputDevice` (`3`, `1`, `2`) |
| `GL_IFACE` | `wlan0` | AP network interface for mDNS, IPv4/IPv6 `fe80::` scope, and AirPlay listeners |
| `GL_SSID` | `Greenlight-CarPlay` | Wi-Fi AP SSID advertised over Bluetooth iAP2 (`0x5703`) |
| `GL_PASS` | Per-car CSPRNG WPA2-PSK (`8..=63` chars) | Wi-Fi WPA2 passphrase advertised over iAP2 (`0x5703`). **MUST NEVER be logged!** |
| `GL_DECODER` | `/usr/bin/greenlight-vpu` | Fallback H.264 decoder binary if `GL_VPU_STREAM_SOCK` is absent |
| `GL_OEM_ICON_DIR` | `/usr/share/greenlight/assets` | Directory containing validated `120`/`180`/`256` px square OEM return icon PNGs |
| `GL_CONTINUITY_SOCK` | `/run/greenlight/carplay-continuity.sock` | Primary Unix NDJSON Continuity IPC socket path |

### 7.2 Optional / Tuning Variables & Exact Defaults

| Variable | Default | Semantics |
|---|---|---|
| `GL_VPU_STREAM_SOCK` | `/run/greenlight/vpu-stream.sock` | Direct pre-warmed CODA960 VPU Unix stream socket path |
| `GL_HOMEKIT` | `/var/lib/greenlight/carplay/homekit.bin` | Persistent HAP identity & paired controllers file (`0600`); auto-detects both drop-in 151-byte binary `homekit.bin` (§7.3) and JSON (`WIRE_SPEC.md §7.5`) |
| `GL_BT_CACHE` | `/var/lib/greenlight/carplay/bt-last.txt` | Cached last-paired phone Bluetooth MAC for fast active reconnect (`0600`) |
| `GL_HCI` | `hci0` | Local BlueZ Bluetooth HCI adapter name |
| `GL_BT_MAC` | *(auto-read from `hci0`)* | Local Bluetooth adapter MAC (`AA:BB:CC:DD:EE:FF`) |
| `GL_BT_ALIAS` | `Greenlight` | Local Bluetooth friendly alias & AirPlay accessory name |
| `GL_BSSID` | *(auto-read from `GL_IFACE`)* | 6-byte Wi-Fi AP BSSID included in iAP2 `0x5703` |
| `GL_CHANNEL` | `6` (`1` \| `6` \| `11`) | Operating 2.4 GHz Wi-Fi channel included in iAP2 `0x5703` |
| `GL_MFI_BUS` | `/dev/i2c-2` | Linux I2C device path for MFi 2.0C coprocessor (addr `0x10`) |
| `GL_OEM_ICON_LABEL` | `Mazda` | Text label under OEM return icon in CarPlay app grid |
| `GL_OEM_RETURN_TAKE_SCREEN` | **`0`** (`false`) | `0` = hot-screen OEM return (emit `ModesChanged(Accessory)` without tearing down iOS Screen); `1` = send AirPlay `Take Screen` |
| `GL_EV_AC_VO` | **`1`** (`true`) | `1` = mark Reverse Event TCP socket with `IP_TOS`/`IPV6_TCLASS=0xC0` (`AC_VO`); `0`/`false`/`off` = `0x00` for A/B testing |
| `GL_EV_STOP_WAIT` | **`1`** (`true`) | Strict 1-in-flight stop-and-wait serialization on Reverse Event TCP |
| `GL_TOUCH_RESAMPLE` | **`1`** (`true`) | Enable 50→60 Hz PWL-EMA touch resampler + wait-free Video-Frame PLL |
| `GL_TOUCH_RS_LATENCY_US` | `10000` | Resampler evaluation lag `latency_us` in microseconds (`0..=25000`) |
| `GL_TOUCH_RS_MAX_PRED_US` | `8000` | Maximum extrapolation horizon `max_pred_us` in microseconds (`0..=15000`) |
| `GL_TOUCH_RS_PHASE_US` | `0` | Video-Frame PLL target phase offset `phase_us` (`0..=16666`) |
| `GL_TOUCH_COALESCE` | **`1`** (`true`) | Coalesce in-flight single-touch move bursts when resampler is disabled |
| `GL_SCREEN_RCVBUF` | `0` (**unlocked**) | `0` = leave Linux TCP DRS unlocked; `> 0` = explicit `SO_RCVBUF` bytes |
| `GL_MIC_TX_SNDBUF` | `32768` (`32 KiB`) | Bounded `SO_SNDBUF` on uplink mic RTP UDP socket (`AC_BE`) |
| `GL_BOSE_NAV_SPLIT` | **`1`** (`true`) | Enable 20 ms smooth L-nav / R-media-mono split ONLY when live `is_alt` prompt is active |
| `GL_MAX_FPS` | `60` | Advertised `/info` `displays[].maxFPS` (`30` or `60`) |
| `GL_HID_MT` | **`1`** (`true`) | `1` = advertise 4-finger 24-byte Multi-Touch descriptor; `0` = legacy 5-byte single-touch |
| `GL_KNOB_MODE` | `full` | `full` (`MazdaFull` `±127` + Wheel `0x38`) or `apple_dial` (`AppleSpecDial` `±1` + Dial `0x37`) |
| `GL_RIGHT_HAND_DRIVE` | `0` | Advertised `/info` `rightHandDrive` boolean |
| `GL_WIFI_IAP2` | **`1`** (`true`) | Enable in-session Wi-Fi iAP2 over `iAPSendMessage` (Location, RouteGuidance, CallState) |
| `GL_IAP2_ROUTE_GUIDANCE` | **`1`** (`true`) | Subscribe to iAP2 RouteGuidance (`0x5200`) for HUD updates |
| `GL_IAP2_CALL_STATE` | **`1`** (`true`) | Subscribe to iAP2 CallState (`0x4154`) for call timer updates |
| `GL_BT_DISABLE_ON_IAP2` | **`1`** (`true`) | Disconnect BT ACL / honor `disableBluetooth` once Wi-Fi CarPlay is live |
| `GREENLIGHT_BENCH_GPS` | *(unset / disabled)* | **Strict fail-closed opt-in (`"1"` ONLY):** enables synthetic bench NMEA generation; ANY other value disables mock GNSS! |
| `GL_CONTINUITY_CMD_UDP` | `127.0.0.1:49877` | Fallback Continuity command UDP listen address |
| `GL_CONTINUITY_EVT_UDP` | `127.0.0.1:49878` | Fallback Continuity event UDP target address |
| `GL_VERBOSE` | `0` | `1` = enable info-level diagnostic logs; `0` = quiet production mode (only errors + always-on `LIFE` stderr lines) |

### 7.3 Drop-In On-Disk Pairing Files (`homekit.bin` & `bt-last.txt`)

To operate as a **100% drop-in, zero-re-pair replacement** on existing car vaults and bench rigs, `cprxd` MUST read and write `/var/lib/greenlight/carplay/homekit.bin` (default `GL_HOMEKIT`, mode `0600`) AND `/var/lib/greenlight/carplay/bt-last.txt` (default `GL_BT_CACHE`, mode `0600`):

#### Exact Binary Layout of `homekit.bin` (`102 + 49 * N` bytes; **`151` bytes for `N = 1` controller**)

Pure cryptographic key-material wire layout (unsigned varint length prefixes, compatible with existing vaults):

| Byte Offset | Size (B) | Field | Exact Encoding / Notes |
|---:|---:|---|---|
| `0` | `1` | `pkcs8_len` | `0x53` (`83` decimal — length of RFC 8410 PKCS#8v2 Ed25519 DER) |
| `1..84` | `83` | `accessory_pkcs8_der` | Standard 83-byte PKCS#8v2 (`OneAsymmetricKey`) Ed25519 DER:<br>• Bytes `1..17` (16 B): fixed DER header `30 51 02 01 01 30 05 06 03 2B 65 70 04 22 04 20`<br>• Bytes **`17..49`** (32 B): raw Accessory Ed25519 private seed (**LTSK** — **NEVER log!**)<br>• Bytes `49..52` (3 B): fixed DER tag `81 21 00`<br>• Bytes **`52..84`** (32 B): raw Accessory Ed25519 public key (**LTPK**, advertised in mDNS `pk`) |
| `84` | `1` | `acc_uuid_len` | `0x10` (`16` decimal) |
| `85..101` | `16` | `accessory_uuid` | 16 raw big-endian RFC 4122 UUID bytes (advertised in mDNS `pi` and Pair-Setup/Verify `Identifier`) |
| `101` | `1` | `controller_count` | `N` (`0..=127` as single-byte varint; `0x01` for 1 paired phone → `151` bytes total) |
| `102 + 49*i` | `1` | `ctrl[i].uuid_len` | `0x10` (`16` decimal) |
| `103 + 49*i` | `16` | `ctrl[i].uuid` | 16 raw big-endian RFC 4122 Controller Pairing UUID bytes (`iOSDevicePairingID`) |
| `119 + 49*i` | `32` | `ctrl[i].ltpk` | 32 raw bytes of Controller Ed25519 Long-Term Public Key (`iOSDeviceLTPK`) |

**Format Auto-Detection & Atomic Persistence Rules:**
1. **Auto-detect on load:** Peek the first non-whitespace byte of `GL_HOMEKIT`:
   - `'{'` → parse UTF-8 JSON schema (`WIRE_SPEC.md §7.5`).
   - `0x53` → parse binary `homekit.bin` layout above (verify fixed DER prefix bytes `1..17` and `49..52`, verify `acc_uuid_len == 0x10`, verify every `ctrl[i].uuid_len == 0x10`, and verify derived Ed25519 public key from `bytes[17..49]` matches `bytes[52..84]`).
2. **Preserve format on write:** Save in binary `homekit.bin` format whenever `GL_HOMEKIT` ends in `.bin` (or was loaded from binary), and JSON whenever `GL_HOMEKIT` ends in `.json` (or was loaded from JSON).
3. **Atomic write-temp-fsync-rename (`0600`):** Serialize in full to memory, write `<path>.tmp` (`0600`), `fsync()`, `rename(<path>.tmp, <path>)`, `fsync(parent_dir)`. Never truncate the existing file in place.

#### Exact Format of `bt-last.txt` (`/var/lib/greenlight/carplay/bt-last.txt`, mode `0600`)

Single ASCII line containing the uppercase colon-separated Bluetooth MAC of the last connected phone followed by `\n` (e.g. `AA:BB:CC:DD:EE:FF\n`). Trim whitespace and validate exact 6 hex octets separated by `:` before initiating BlueZ reconnect; remove atomically on `DisconnectSession { clear_bt_last: true, .. }`.

---

## 8. Always-On Lifecycle Logging (`LIFE`) & `BOOT_STAGE` Waterfall Markers

### 8.1 Always-On `LIFE` Stderr Lines (`< 3 KiB / drive`)

Even in quiet production mode (`GL_VERBOSE=0`, `RUST_LOG=error`), `cprxd` MUST emit rare session/audio lifecycle transitions directly to `stderr` using the unified `CLOCK_MONOTONIC` prefix so post-drive triage never lacks root-cause evidence while staying well under `/tmp/carplay-rx.log`'s `512 KiB` cap:

```text
[<mono_secs:9.3>s LIFE  cprxd] <EVENT_NAME>: <key=value ...>
```

Example lines:
```text
[   12.408s LIFE  cprxd] SESSION_CONNECTED: device="iPhone" wireless=true
[   12.815s LIFE  cprxd] CARPLAY_OPEN_AUDIO: stream_type=102 audio_type=media duplex=false format=aac_lc_48k
[   45.102s LIFE  cprxd] CARPLAY_OPEN_AUDIO: stream_type=101 audio_type=default duplex=false format=aac_eld_24k is_alt=true
[   45.103s LIFE  cprxd] CARPLAY_AUDIO_DUCK: volume=0.20 duration_ms=500
[   45.103s LIFE  cprxd] CARPLAY_ALT_AUDIO_STATE: active=true reason=alt_stream
[   45.125s LIFE  cprxd] CARPLAY_AUDIO_NAV_SPLIT: active=true
[   50.410s LIFE  cprxd] CARPLAY_AUDIO_UNDUCK: duration_ms=500
[   50.411s LIFE  cprxd] CARPLAY_ALT_AUDIO_STATE: active=false reason=idle
[  900.120s LIFE  cprxd] DISCONNECT_SESSION: reason=teardown clear_bt_last=false
```

**Mandatory always-on events:** `SESSION_CONNECTED`, `SESSION_DISCONNECTED`, `DISCONNECT_SESSION`, `CARPLAY_OPEN_AUDIO`, `CARPLAY_CLOSE_AUDIO`, `CARPLAY_AUDIO_DUCK`, `CARPLAY_AUDIO_UNDUCK`, `CARPLAY_ALT_AUDIO_STATE`, `CARPLAY_AUDIO_NAV_SPLIT`, `CARPLAY_MFI_ERROR`, `CARPLAY_PAIR_VERIFY_FAIL`.  
*(NEVER log `GL_PASS`, `ed25519_seed_hex`, or per-frame/per-touch messages on `LIFE`.)*

### 8.2 Unprefixed `BOOT_STAGE` Waterfall Markers

Emit canonical boot-profiling milestones directly to `stderr` starting at **column 0** (no timestamp prefix, matching `grep '^BOOT_STAGE '`):

```text
BOOT_STAGE stage=<stage_name> ts_us=<monotonic_us> [detail=<single_token>]
```

Key stages emitted by `cprxd`:
- `mdns_announced` — immediately after `_airplay._tcp` mDNS announcement is sent on `wlan0`
- `hci0_ready` — after BlueZ iAP2 profile registration succeeds on `hci0`
- `bt_page_sent` — when active reconnect initiates BlueZ connect to cached BT peer
- `bt_acl_connected` — when Bluetooth RFCOMM iAP2 connects
- `rtsp_setup` — upon first AirPlay `SETUP` request from iPhone
- `vpu_client_attach` — when `cprxd` connects to `/run/greenlight/vpu-stream.sock` (`detail=direct`)

---

## 9. ARMv7 Target Build, Dynamic ABI & Conformance Gate

Any production `cprxd` binary deployed to the dual-core ARMv7-A Cortex-A9 head unit MUST satisfy ALL build, footprint, and conformance gates:

1. **Target Triple, SIMD & Footprint:** `armv7-unknown-linux-gnueabihf` (hard-float, `-C target-feature=+neon`, VFPv3-D16, `opt-level = 3` on crypto/media hot loops, stripped release binary). Target **`< 2 MB` stripped binary** and **`< 6 MB` steady-state `VmRSS`** with zero per-frame heap allocations on Screen/Audio hot loops and zero busy-spin threads.
2. **glibc Symbol Ceiling:** Maximum dynamic `GLIBC_*` version **`<= 2.34`** (verify via `readelf -V`).
3. **Zero 64-bit `libatomic` Imports:** MUST NOT depend on `libatomic.so.1` or emit undefined `__atomic_load_8` / `__atomic_store_8` / `__atomic_fetch_add_8` symbols (verify via `readelf -d` & `nm -u`). Use 32-bit atomics / seqlocks where lock-free 64-bit values are needed.
4. **Minimal `DT_NEEDED` Set & Strict GPL-3.0 Licensing:** Link ONLY standard target-present system libraries (`libdbus-1.so.3` or pure-Rust D-Bus over `/run/dbus/system_bus_socket`, `libasound.so.2`, `libgcc_s.so.1`, `libm.so.6`, `libc.so.6`). Use **100% GPL-3.0-compatible audio codecs** (native L16 BE PCM + BSD-3-Clause `libopus` + pure-Rust MPL-2.0 `symphonia-codec-aac`) — **NEVER link GPL-incompatible `fdk-aac`**.
5. **Drop-In Conformance Verification:**
   - Must interoperate cleanly with Greenlight OS's automated receiver conformance harness (`cargo test --locked -p greenlight-carplay --test receiver_conformance`), satisfying all 9 safety & behavioral invariants (NightMode sync, 0/6 return-icon bounce under 1500 ms focus grace, `>= 100 ms` `AC Home` pulse, FMVSS 111 Reverse preemption, bounded frames, walk-away hygiene, crash-restart idempotency, and fail-closed GNSS).
