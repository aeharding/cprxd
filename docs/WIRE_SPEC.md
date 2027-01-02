# Wireless CarPlay Receiver Wire-Protocol Specification (`cprxd`)

**License:** GPL-3.0-or-later  
**Target Platform:** ARMv7-A Linux automotive head unit (configurable display geometry, default `800×480 @ 60 Hz` with configurable `--width-mm`/`--height-mm` or ~130 DPI default, 2.4 GHz Wi-Fi AP, BlueZ Bluetooth stack, hardware Apple MFi 2.0C coprocessor on `/dev/i2c-2 @ 0x10`)  
**Scope:** Complete clean-room, implementation-ready wire-level specification for a standalone Wireless CarPlay receiver daemon (`cprxd`). All binary layouts, bitmasks, cryptographic key derivations, TLV tags, binary plist keys, USB HID report descriptors, state machines, and test vectors are specified directly at the wire boundary.

---

## Table of Contents

1. [Target Hardware & Performance Optimization Profile](#1-target-hardware--performance-optimization-profile)
2. [End-to-End Connection Lifecycle](#2-end-to-end-connection-lifecycle)
3. [Hardware MFi 2.0C Coprocessor (`/dev/i2c-2 @ 0x10`)](#3-hardware-mfi-20c-coprocessor-devi2c-2--0x10)
4. [802.11 Wireless AP Vendor Information Element](#4-80211-wireless-ap-vendor-information-element)
5. [Bluetooth (BlueZ D-Bus) & iAP2 Bootstrap + Control Session](#5-bluetooth-bluez-d-bus--iap2-bootstrap--control-session)
6. [mDNS / DNS-SD Service Discovery (RFC 6762 / RFC 6763)](#6-mdns--dns-sd-service-discovery-rfc-6762--rfc-6763)
7. [HAP Pairing, Session Verification, Stream Encryption & Key Storage](#7-hap-pairing-session-verification-stream-encryption--key-storage)
8. [AirPlay CarPlay RTSP Control Channel & Reverse Event Channel](#8-airplay-carplay-rtsp-control-channel--reverse-event-channel)
9. [USB HID Report Descriptors & Input Report Layouts](#9-usb-hid-report-descriptors--input-report-layouts)
10. [Screen Video TCP Stream (H.264 AVCC → Annex-B)](#10-screen-video-tcp-stream-h264-avcc--annex-b)
11. [RTP Audio Streams, GPL-3.0 Codecs, Spoken Nav Classification, L/R Split & ALSA Mixer](#11-rtp-audio-streams-gpl-30-codecs-spoken-nav-classification-lr-split--alsa-mixer)
12. [Timing Synchronization (Apple RTCP TimeSync / NTP)](#12-timing-synchronization-apple-rtcp-timesync--ntp)
13. [Wire Test Vectors](#13-wire-test-vectors)

---

## 1. Target Hardware & Performance Optimization Profile

`cprxd` MUST be architected and optimized from line 1 for the target automotive embedded silicon:

| Subsystem | Target Hardware Specification | Mandatory `cprxd` Optimization & Design Rule |
|---|---|---|
| **CPU** | Embedded dual-core ARMv7-A Cortex-A9 class SoCs (`-C target-feature=+neon`, VFPv3-D16, **NO AES-NI / NO ARMv8 crypto extensions**) | Use **ARMv7 NEON-accelerated ChaCha20-Poly1305** (and NEON `vrev16q_u8` L16 byte-swap where applicable), in-place zero-allocation packet decryption on Screen and Audio hot loops, `opt-level = 3` on crypto/media hot paths, and strict 2-core thread discipline (minimal worker threads, event-driven I/O, **zero busy-spin loops**). |
| **RAM & Bus** | Constrained embedded RAM with shared memory bus (contended concurrently by host 3D GPU, hardware video decoder, and camera capture) | Minimize DDR buffer copies: decrypt Screen/Audio frames **in-place** directly inside pre-allocated ring/socket write buffers. Target **`< 3.0 MiB` stripped release binary** (soft bloat guardrail) and **`< 6 MB` steady-state `VmRSS`**. |
| **Wi-Fi / BT Radio** | 2.4 GHz 1×1 combo Wi-Fi + BT radios (e.g. `beacon_int=40`, `uapsd=0`, AP EDCA `BE CWmax=63`, `VO/VI AIFS=1`) | Keep Reverse Event / HID TCP in `AC_BE` (`0x00`) by default (opt-in `AC_VO = 0xC0` via `CPRX_EV_AC_VO=1`), use `TCP_QUICKACK = 1` on Event/Control sockets and a one-shot trailing `TCP_QUICKACK` flush (`1` then `0`) per completed Screen frame, **do NOT clamp Screen TCP `SO_RCVBUF`** (let Linux TCP DRS scale naturally), and bound uplink Siri/call mic UDP `SO_SNDBUF = 32 KiB` (`64 KiB` kernel effective, `AC_BE = 0x00`). Disconnect Bluetooth ACL after Wi-Fi CarPlay is online (`disableBluetooth`). |
| **Video Hardware** | Hardware H.264 decoder via `--vpu-sock` (e.g. `/run/cprxd/vpu-stream.sock` or host decoder socket, `800×480 @ 60 fps`, Annex-B H.264) | **Zero software H.264 decoding inside `cprxd`!** Perform fast in-place AVCC→Annex-B start-code rewriting, prepend cached `SPS+PPS` on keyframes/reconnects, and write `[u32_le len][Annex-B]` straight to `--vpu-sock` (`SO_SNDBUF = 1 MiB`). |
| **Display & Input** | Configurable panel (default `800×480 @ 60 Hz`, `--width-mm`/`--height-mm` or ~130 DPI default) + `50 Hz` capacitive touch + rotary knob | Forward multi-touch in **0 ms direct passthrough** with pre-Up release flush, emit clamped signed rotary knob wheel deltas ahead of button/tilt edges, serialize synthetic HID pulses in `cprx-hid-dgram`, and keep Screen TCP hot in the background (`CPRX_OEM_RETURN_TAKE_SCREEN=0`) for `< 16 ms` Home↔CarPlay return transitions. |
| **Audio Hardware** | Direct Linux kernel ALSA PCM (`/dev/snd/pcmC<card>D<dev>{p,c}`, default `hw:0,0`, `48 kHz` stereo) feeding stereo or external split-channel amplifiers | Shared real-time `48 kHz` `S16_LE` stereo ALSA mixer using direct kernel ioctls (**zero `libasound.so.2`**); **100% GPL-3.0 compatible codecs** (`L16 PCM` + BSD-3-Clause `Opus` + pure-Rust MPL-2.0 `AAC-LC`; **NEVER link GPL-incompatible `fdk-aac`**); apply 20 ms smooth external-amplifier L/R channel split (`--nav-split` / `set_nav_split`) **ONLY** when a live spoken navigation (`is_alt`) stream or hold is active. |
| **MFi Auth HW** | Apple MFi 2.0C coprocessor on `/dev/i2c-2 @ 0x10` (`100 kHz` I2C bus, optional `--mfi-reset-gpio` / `CPRX_MFI_RESET_GPIO`, default `none`) | Read and cache the ~900 B X.509 device certificate **once in RAM at daemon startup** (saves ~150 ms of 100 kHz I2C traffic on every Bluetooth/Wi-Fi session!). |
| **ABI & Toolchain** | `armv7-unknown-linux-gnueabihf`, max symbol version **`GLIBC_2.34`** | Minimal `DT_NEEDED` (`libdbus-1.so.3` when built with `--features bluez-dbus`, `libgcc_s.so.1`, `libm.so.6`, `libc.so.6`; **zero `libasound.so.2`** via direct kernel ALSA PCM ioctls) and **ZERO `libatomic` 64-bit helper symbols** (`__atomic_*_8`). |

---

## 2. End-to-End Connection Lifecycle

A Wireless CarPlay session progresses through five ordered phases:

```text
Phase 1: Hardware & Network Readiness
  - Optionally wake MFi 2.0C via configured Linux sysfs GPIO (`--mfi-reset-gpio` / `CPRX_MFI_RESET_GPIO`, default none: LOW 30 ms -> HIGH 35 ms), read & cache X.509 cert once in RAM.
  - Wi-Fi AP (2.4 GHz, channel 1/6/11, WPA2-PSK, 802.11 OUI 00:A0:40 Vendor IE) active on wlan0.
  - Bind AirPlay RTSP TCP listener (default port 7000, dual-stack IPv6 + IPv4).
  - Publish mDNS `_airplay._tcp.local.` (A and/or AAAA for available wlan0 IPv4 and non-tentative fe80:: addresses).

Phase 2: Bluetooth iAP2 Discovery & Wi-Fi Credential Handoff
  - BlueZ registers iAP2 RFCOMM profile (Server UUID 00000000-deca-fade-deca-deafdecacaff, ch 19)
    and advertises CarPlay EIR UUID (ec884348-cd41-40a2-9727-575d50bf1fd3).
  - Active reconnect: page last-paired phone BT MAC if cached; accept incoming RFCOMM anytime.
  - Over RFCOMM: iAP2 Detect (6 B) -> Link SYN/SYN-ACK/ACK -> MFi Cert + Challenge Sign ->
    StartIdentification / IdentificationInformation -> RequestAccessoryWiFiConfigurationInformation
    -> AccessoryWiFiConfigurationInformation (BSSID, SSID, WPA2 passphrase, channel).
  - iPhone joins the Wi-Fi AP and discovers the receiver via mDNS (`_airplay._tcp`) or announces
    `_carplay-ctrl._tcp` (which receiver may also browse to invite the phone via `GET /ctrl-int/1/connect`
    or wait for direct iPhone RTSP connection to port 7000).
  - On 2.4 GHz combo radios, delegate Wi-Fi priority via `RadioPriority` IPC once Wi-Fi CarPlay is
    online and honor `disableBluetooth` / post-creds BT disconnect so BT ACL traffic never contends
    with 2.4 GHz video/audio airtime.

Phase 3: AirPlay RTSP Pairing & Session Encryption (TCP port 7000)
  - First-time pairing:
      POST /pair-setup (M1..M6, SRP-6a 3072-bit SHA-512, fixed CarPlay PIN "3939")
      (Legacy/optional MFi-SAP v1: POST /auth-setup)
  - Every session (first-time immediately after pair-setup, and every reconnect):
      POST /pair-verify (M1..M4, X25519 + Ed25519 + ChaCha20-Poly1305)
      -> Upgrade RTSP TCP socket in-place to encrypted HAP framing (Control-Salt keys).

Phase 4: Capability Negotiation & Stream Setup (Encrypted RTSP)
  - GET /info (binary plist) -> Receiver returns displays (configured WxH@maxFPS and physical mm, ~130 DPI default), audioFormats,
    audioLatencies, hidDevices (5 descriptors), modes, oemIcons, nightMode, extendedFeatures.
  - Initial SETUP (binary plist): iPhone sends deviceID, sessionUUID, timingPort, features.
    Receiver binds Reverse Event TCP listener + Timing UDP socket and returns eventPort + timingPort.
  - iPhone connects to eventPort -> receiver upgrades Event TCP to encrypted HAP framing (Events-Salt)
    with `AC_BE` (`0x00`) by default (opt-in `AC_VO` via `CPRX_EV_AC_VO=1`) and one-shot `TCP_QUICKACK`.
  - Timing UDP client syncs monotonic clock against iPhone timingPort (RTCP 0xD2/0xD3).
  - Subsequent SETUP calls open:
      * Screen stream (type=110) -> receiver binds Screen TCP listener, returns dataPort.
      * Audio streams (type=100 MainAudio, 101 AltAudio, 102 MainHighAudio) -> receiver binds UDP
        RTP data/control sockets, returns dataPort (+ controlPort).
  - RECORD -> Session transitions to Live; receiver sends initial `changeModes` (if configured) and
    begins accepting Screen H.264 frames, RTP audio packets, reverse commands, and HID reports.

Phase 5: Active Session & Clean Teardown
  - Periodic POST /feedback (2 s keepalive) + Screen KeepAlive frames.
  - Bi-directional POST /command (changeModes, modesChanged, hidSendReport, setNightMode,
    requestUI, duckAudio, unduckAudio, disableBluetooth, forceKeyFrame, iAPSendMessage).
  - In-session Wi-Fi iAP2 tunneled via `iAPSendMessage` carries LocationInformation (NMEA),
    RouteGuidanceUpdate/ManeuverUpdate, and CallStateUpdate.
  - TEARDOWN (or socket EOF / keepalive timeout) -> close streams, emit SessionState(connected=false, session_id=N),
    close VPU stream socket, silence ALSA rings, reset touch/pulse/knob state, return to listen state.
```

---

## 3. Hardware MFi 2.0C Coprocessor (`/dev/i2c-2 @ 0x10`)

### 3.1 Bus, Address & Reset GPIO

| Parameter | Value | Notes |
|---|---|---|
| Linux I2C Device | `/dev/i2c-2` | Overridable via `CPRX_MFI_BUS` |
| 7-bit I2C Slave Address | `0x10` | Standard Apple CP 2.0C address |
| Reset / Wake GPIO | Optional Linux sysfs GPIO (`--mfi-reset-gpio` / `CPRX_MFI_RESET_GPIO`, default `none`) | When configured, export `/sys/class/gpio/gpio<N>`, direction `out` |
| Wake Sequence | Drive `0` for `30 ms`, then `1` for `35 ms` | Holds CP 2.0C awake for session; keep `1` while active, optionally `0` on shutdown |

### 3.2 Register Map (`0x00..0x3A`)

Multi-byte integers are **big-endian**.

| Reg | Name | Size (B) | Access | Description |
|---:|---|---:|---|---|
| `0x00` | `DEVICE_VERSION` | 1 | R | Chip device version (e.g. `0x05` for CP 2.0C) |
| `0x01` | `FIRMWARE_VERSION` | 1 | R | Coprocessor firmware revision |
| `0x02` | `AUTH_PROTO_MAJOR` | 1 | R | Auth protocol major version (`0x02` for 2.0C) |
| `0x03` | `AUTH_PROTO_MINOR` | 1 | R | Auth protocol minor version (`0x00`) |
| `0x04` | `DEVICE_ID` | 4 | R | 32-bit BE device identifier (`0x00000200` on CP 2.0C) |
| `0x05` | `ERROR_CODE` | 1 | R | Last error code when status bit 7 (`0x80`) is set |
| `0x10` | `AUTH_CTRL_STATUS` | 1 | R/W | Write `0x01` to trigger RSA challenge signing. Read: bit 7 (`0x80`) = error; bits `[6:4]` = proc result (`0x10` = signature ready) |
| `0x11` | `CHALLENGE_RESP_LEN` | 2 | R | 16-bit BE length of generated RSA signature (typically `128` bytes for 1024-bit RSA on 2.0C) |
| `0x12` | `CHALLENGE_RESP_DATA` | 1..128 | R | Raw RSA PKCS#1 v1.5 signature bytes |
| `0x20` | `CHALLENGE_LEN` | 2 | R/W | 16-bit BE length of input challenge digest (`20` bytes SHA-1 on CP 2.0C; `32` bytes SHA-256 on CP 3.0) |
| `0x21` | `CHALLENGE_DATA` | 1..128 | R/W | Raw challenge bytes to sign |
| `0x30` | `CERT_DATA_LEN` | 2 | R | 16-bit BE total byte length of the DER X.509 accessory certificate (valid range `64..=1280`, typically ~`900..1000` bytes) |
| `0x31..0x3A` | `CERT_DATA_PAGES` | 128/page | R | Up to 10 consecutive 128-byte pages (`0x31` = bytes `0..127`, `0x32` = `128..255`, ..., up to `CERT_DATA_LEN`) |

### 3.3 Transaction Framing, NACK Retry & Caching Rules

1. **Separate STOP-START transactions (CRITICAL on embedded Linux I2C controllers):**
   - Do **NOT** use combined repeated-START (`nmsgs=2`) `I2C_RDWR` calls. CP 2.0C sleeps between I2C transactions and NACKs the first address phase while waking.
   - Use single-message `I2C_RDWR` (`ioctl(fd, 0x0707, &rdwr)` with `nmsgs = 1`):
     - **Write register:** `flags = 0`, payload = `[reg, data...]`. Retry on `ENXIO`/`EREMOTEIO`/`EIO` NACK (`1 ms`, up to `150` attempts) and use stepped backoff (`2 -> 5 -> 10 ms`, bounded to `600 ms`) on `EAGAIN`/`EBUSY`/`ETIMEDOUT` bus-busy / arbitration errors.
     - **Read register:** First write `[reg]` (`flags = 0`), wait `500 µs` turnaround, then issue a separate read (`flags = I2C_M_RD = 0x0001`). Re-select `[reg]` before retrying `I2C_M_RD` on any `EAGAIN`/`EBUSY`/`ETIMEDOUT` error or after `4` consecutive read NACKs so the coprocessor register pointer never goes stale after bus recovery or auto-sleep.
     - **2-byte block info reads (`ver=0x03` silicon quirk):** Read `0x00` as **2 bytes** (`[DEVICE_VERSION, FIRMWARE_VERSION]`) and `0x02` as **2 bytes** (`[AUTH_PROTO_MAJOR, AUTH_PROTO_MINOR]`) instead of standalone 1-byte reads of `0x01`/`0x03`; on `ver=0x03` CP 2.0C silicon on embedded I2C controllers, a standalone 1-byte `I2C_M_RD` of `0x01` deterministically drives `SDA` LOW and wedges the bus in `-EAGAIN` until hardware reset.
     - **Boot-probe & lazy recovery:** Retry full `open_cached` init up to `3` times with fresh wake GPIO pulses on failure (zero extra delay when attempt #1 succeeds), and never permanently poison the lazy MFi provider on a transient startup error (allow bounded single-flight lazy re-initialization on later session calls).
2. **Certificate read & boot-once in-RAM caching:**
   - Read `0x30` (`CERT_DATA_LEN`, 2 B BE). Reject if `< 64` or `> 1280`.
   - Read `CERT_DATA_LEN` bytes starting at register `0x31` (either a single sequential read from `0x31` if supported by the adapter, or chunked 128-byte reads from registers `0x31`, `0x32`, ... up to `ceil(len / 128)` pages; chunking by 128-byte page registers `0x31 + page_idx` works universally across all I2C controllers).
   - **Cache the factory-immutable DER certificate once in memory at startup** so subsequent Bluetooth iAP2, Wi-Fi iAP2, and `/auth-setup` requests reuse the verified DER bytes without repeating I2C cert-page reads.
3. **Challenge signing procedure (`sign_challenge(challenge)`):**
   1. Write `0x20` (`CHALLENGE_LEN`) = `(challenge.len() as u16).to_be_bytes()`.
   2. Write `0x21` (`CHALLENGE_DATA`) = `challenge`.
   3. Write `0x10` (`AUTH_CTRL_STATUS`) = `[0x01]`.
   4. Sleep `15 ms`, then poll `0x10` for `>= 1,000 ms` total budget (`10 × 5 ms` fast polls for fast CP 2.0C/3.0 revisions, followed by `100 × 10 ms` steady polls totaling `1,065 ms`, tolerating up to 2 consecutive transient I2C NACKs while computing).
   5. Check status byte: if `(status & 0x80) != 0`, read `0x05` (`ERROR_CODE`) and return error.
   6. Read `0x11` (`CHALLENGE_RESP_LEN`, 2 B BE); validate `1 <= sig_len <= 256`.
   7. Read `0x12` (`CHALLENGE_RESP_DATA`, `sig_len` bytes).
   8. Serialize all I2C bus access behind a single mutex so concurrent Bluetooth iAP2 and Wi-Fi iAP2 / `/auth-setup` requests never interleave registers.

---

## 4. 802.11 Wireless AP Vendor Information Element

Although `hostapd` manages the 2.4 GHz AP outside `cprxd`, Wireless CarPlay iOS discovery (`wifid`) requires the AP's Beacon and Association Response frames to contain Apple's `0xDD` Vendor-Specific Information Element under OUI `00:A0:40`. Receivers generating or validating `hostapd.conf` MUST verify this exact TLV format:

```text
Offset  Size  Value / Format
  0      1    0xDD                  (IEEE 802.11 Vendor-Specific Element ID)
  1      1    L                     (Total remaining byte length = payload.len())
  2      3    0x00, 0xA0, 0x40      (Apple Wireless CarPlay OUI)
  5      1    0x00                  (Subtype = CarPlay Device Info)
  6..    ...  Concatenated [tag: u8][len: u8][val: len B] sub-TLVs:
```

| Sub-TLV Tag | Length | Format | Required Value |
|---:|---:|---|---|
| `0x00` | `2` | `u16 BE` | Capability flags = `0x0022` (Wireless CarPlay AP) |
| `0x01` | `N+1` | NUL-terminated UTF-8 | Device name (e.g. `"CarPlay\0"`) |
| `0x02` | `N+1` | NUL-terminated UTF-8 | Manufacturer (e.g. `"cprxd\0"`) |
| `0x03` | `N+1` | NUL-terminated UTF-8 | Model name (e.g. `"cprxd\0"`) |
| `0x04` | `3` | `[u8; 3]` | Accessory Wi-Fi OUI (`wifi_mac[0..3]`) |
| `0x06` | `6` | `[u8; 6]` | Accessory Bluetooth MAC address (6 raw bytes) |
| `0x07` | `6` | `[u8; 6]` | Accessory Wi-Fi BSSID / MAC address (6 raw bytes) |

> Without this IE in both `vendor_elements=` and `assocresp_elements=`, iOS classifies the AP as a generic network (`type=0`) rather than a CarPlay profile (`type=1`) and refuses to associate automatically.

---

## 5. Bluetooth (BlueZ D-Bus) & iAP2 Bootstrap + Control Session

### 5.1 BlueZ D-Bus Profile, SDP Record & EIR Constants

| Constant | Value | Purpose |
|---|---|---|
| iAP2 Accessory Server UUID | `00000000-deca-fade-deca-deafdecacaff` | Registered via BlueZ `org.bluez.ProfileManager1.RegisterProfile` (`Role="server"`, `Channel=19`, `RequireAuthentication=true`, `RequireAuthorization=false`) |
| iAP2 Phone Client UUID | `00000000-deca-fade-deca-deafdecacafe` | Advertised by iPhone; receiver may also initiate outbound RFCOMM to this UUID |
| RFCOMM Channel | `19` (`0x13`) | Default channel in SDP Protocol Descriptor List |
| CarPlay Accessory EIR UUID | `ec884348-cd41-40a2-9727-575d50bf1fd3` | 128-bit UUID advertised in Extended Inquiry Response / SDP so iOS Settings → General → CarPlay lists the head unit |
| CarPlay Phone EIR UUID | `2d8d2466-e14d-451c-88bc-7301abea291a` | iPhone CarPlay capability UUID |
| HCI Class of Device | `0x020040` (or `0x200408` Audio/Hands-Free Car) | Major/minor class advertised on `hci0` |

*(Bluetooth SSP pairing agent registration is owned by the host platform Bluetooth supervisor; `cprxd` registers only the iAP2 server/client profiles and CarPlay EIR UUID and observes BlueZ `Adapter1`/`Device1` state signals.)*

**Required SDP XML Record (passed as `ServiceRecord` option to `RegisterProfile`):**
- Attribute `0x0001` (ServiceClassIDList): `<uuid value="00000000-deca-fade-deca-deafdecacaff"/>`
- Attribute `0x0004` (ProtocolDescriptorList): L2CAP (`0x0100`) + RFCOMM (`0x0003`, `uint8` channel `19`)
- Attribute `0x0009` (BluetoothProfileDescriptorList): Serial Port (`0x1101`, version `0x0102`)
- Attribute `0x0100` (ServiceName): `"Wireless iAP"`

**Active Reconnect & Direct Kernel RFCOMM/MGMT Fast Path:**
- Persist the last successfully connected phone Bluetooth MAC (`last_bt_mac`, `AA:BB:CC:DD:EE:FF`) and each peer's learned outbound `IAP2_PHONE_UUID` RFCOMM channel (`rfcomm_channel: 1..=30`, recorded via `getpeername()` strictly on `IAP2_CLIENT_PROFILE_PATH`) inside the unified atomic JSON v1 `PairingStore` (`--homekit` / `CPRX_HOMEKIT`, default `/var/lib/cprxd/homekit.bin`, `0600`, skipping disk writes when unchanged).
- On Linux cold boot, if unified `PairingStore` holds `last_bt_mac` plus a cached `rfcomm_channel` for that peer and BlueZ's read-only `[LinkKey]` (`<bt-lib-dir>/<adapter>/<peer>/info`) is present, `cprxd` brings `hci0` up directly via Linux Kernel Bluetooth Management Socket (`HCI_CHANNEL_CONTROL`, loading `[LinkKey]` via `MGMT_OP_LOAD_LINK_KEYS` only if `hci0` is cold/`Powered=0`) and dials `AF_BLUETOOTH` `BTPROTO_RFCOMM` (`BT_SECURITY_MEDIUM`) directly without waiting for `dbus-daemon`, `bluetoothd`, or a fresh SDP lookup. On cache miss, `ECONNREFUSED` (which evicts the stale cached channel), or first-time pairing, `cprxd` falls back cleanly to BlueZ `Device1.ConnectProfile(IAP_CLIENT_UUID)` with bounded exponential backoff (`1 s -> 2 s -> 4 s -> 8 s -> 15 s`, capped at `6` consecutive attempts), while keeping the RFCOMM server listener open for incoming connections.
- During iAP2 RFCOMM bring-up, `IAP2_DETECT` retries at `180 ms` for the first `500 ms` (then `200 ms`). For already-HAP-paired peers, post-`AccessoryWiFiConfigurationInformation` RFCOMM fast-close waits `15 ms` after the final iAP2 ACK (`unacked == 0`, capped at `450 ms`) and disconnects the BT ACL synchronously via kernel `MGMT_OP_DISCONNECT` (`0x0014`, `BDADDR_BREDR`, with BlueZ `Device1.Disconnect()` fallback) so 2.4 GHz combo radios enter Wi-Fi priority immediately with zero `LMP_DETACH` contention. For first-time unpaired peers, RFCOMM and BT ACL stay passively open (up to `30 s`) under balanced coex so the user can finish iOS consent prompts, closing and detaching immediately once Wi-Fi CarPlay arrives (`mdns_ctrl_found` / `pair_verify_ok` / `session_live`).

### 5.2 iAP2 Link Layer Framing (`0xFF 0x5A`)

Used identically on both **Bluetooth RFCOMM** (stream transport) and **Wi-Fi AirPlay `iAPSendMessage`** (message transport).

#### 5.2.1 Detection Handshake

Immediately upon RFCOMM connection (or Wi-Fi iAP2 init), the accessory sends the 6-byte iAP2 detection sequence:

```text
TX (Accessory -> iPhone): FF 55 02 00 EE 10
RX (iPhone -> Accessory): FF 55 02 00 EE 10   (iAP2 confirmed)
```

*(If the peer replies `FF 55 02 00 EE 10`, proceed immediately to `SYN`.)*

#### 5.2.2 Link Packet Header (9 bytes, Big-Endian)

```text
Byte  Field           Type    Description
0..1  StartOfPacket   u16 BE  Always 0xFF 0x5A
2..3  PacketLength    u16 BE  Total packet bytes including 9-byte header + payload + 1-byte payload checksum (9 if no payload; valid range 9..65525)
4     ControlByte     u8      Bitmask:
                                bit 7 (0x80) = SYN (Link Synchronization Payload present)
                                bit 6 (0x40) = ACK (AckNumber valid; session payload may be present)
                                bit 5 (0x20) = EAK (Extended ACK payload present; paired with ACK)
                                bit 4 (0x10) = RST (Link reset)
                                bit 3 (0x08) = SLP (Device sleep)
                                bits [2:0]   = 0 (reserved)
5     SeqNumber       u8      Modulo-256 packet sequence number (incremented on SYN and every data packet; pure ACK reuses last sent seq)
6     AckNumber       u8      Last contiguous peer SeqNumber received in order (valid when ACK bit set)
7     SessionID       u8      0x00 for Link Control packets (SYN/ACK-only/RST/SLP); Control Session ID (typically 0x0A or 0x0B, negotiated in SYN) for Control Session payloads
8     HeaderChecksum  u8      Two's-complement checksum over bytes [0..8]
```

**Payload & Payload Checksum (when `PacketLength > 9`):**
- Bytes `[9 .. PacketLength - 1]`: Payload bytes (`payload_len = PacketLength - 10`).
- Byte `[PacketLength - 1]`: `PayloadChecksum` = two's-complement checksum over payload bytes `[9 .. PacketLength - 1]`.

**Two's-Complement Checksum Function:**
```text
checksum(bytes) = (-(sum(bytes) mod 256)) mod 256
                = (0u8.wrapping_sub(bytes.iter().fold(0u8, |a, &b| a.wrapping_add(b))))
Verification: (sum(bytes_including_checksum) mod 256) == 0
```

#### 5.2.3 Link Synchronization Payload (LSP, carried in `SYN` and `SYN|ACK`)

Minimum 10 bytes + `3 * N` session descriptor bytes (Big-Endian):

| Offset | Size | Field | Recommended Accessory Value |
|---:|---:|---|---|
| `0` | 1 | `LinkVersion` | `0x01` |
| `1` | 1 | `MaxOutstandingPackets` | `5` (valid `1..=127`; sender MUST NOT have more unacked packets in flight than peer's advertised value) |
| `2..3` | 2 | `MaxPacketLength` | `0x0400` (`1024`) or `0x4000` (`16384`) |
| `4..5` | 2 | `RetransmissionTimeoutMs` | `2000` (`0x07D0`) |
| `6..7` | 2 | `CumulativeAckTimeoutMs` | `100` (`0x0064`) or `200` (`0x00C8`) |
| `8` | 1 | `MaxRetransmissions` | `3`..`10` |
| `9` | 1 | `MaxCumulativeAcks` | `3` |
| `10 + 3*i` | 1 | `Session[i].ID` | Non-zero session ID (e.g. `0x0A` for Control Session) |
| `11 + 3*i` | 1 | `Session[i].Type` | `0x00` = Control Session, `0x01` = File Transfer, `0x02` = External Accessory |
| `12 + 3*i` | 1 | `Session[i].Version` | `0x01` (Control Session v1) |

**Handshake Sequence:**
1. Accessory sends `SYN` (`ctrl=0x80`, `seq=S0`, `ack=0`, `session_id=0`, LSP with Control Session `{id=0x0A, type=0x00, ver=1}`).
2. iPhone responds `SYN|ACK` (`ctrl=0xC0`, `seq=P0`, `ack=S0`, `session_id=0`, LSP confirming negotiated parameters & Control Session ID).
3. Accessory sends `ACK` (`ctrl=0x40`, `seq=S0`, `ack=P0`, `session_id=0`, no payload). Link is now **OPEN**; all subsequent Control Session messages use `ctrl=0x40`, `session_id = negotiated_control_session_id`.

**Sliding Window & Retransmission Rules:**
- Maintain modulo-256 sequence numbers (`SeqNumber`).
- Send cumulative `ACK` immediately (or within `CumulativeAckTimeoutMs` / `MaxCumulativeAcks` packets).
- Retransmit unacknowledged packets after `RetransmissionTimeoutMs`; abort/reset link (`RST`, `ctrl=0x10`) after `MaxRetransmissions`.
- If `EAK` (`ctrl=0x60`) is received, its payload is a list of out-of-order received `u8` sequence numbers; retransmit missing sequence numbers between `AckNumber + 1` and max EAK entry.

### 5.3 iAP2 Control Session Messages (`0x40 0x40`)

Every Control Session packet payload begins with a 6-byte Big-Endian header followed by zero or more TLV parameters:

```text
Control Session Message Header (6 bytes BE):
  [0..2]  StartOfMessage = 0x40, 0x40
  [2..4]  MessageLength  = u16 BE (total bytes including 6-byte header and all parameters)
  [4..6]  MessageID      = u16 BE

Control Session Parameter TLV (repeated until MessageLength):
  [0..2]  ParamLength    = u16 BE (total bytes including 4-byte TLV header + value; minimum 4)
  [2..4]  ParamID        = u16 BE
  [4..L]  ParamValue     = (ParamLength - 4) bytes
          - Strings (UTF-8): ALWAYS NUL-terminated (`\0` included in ParamLength)
          - Integers: Big-Endian (`u8`, `u16`, `u32`, `u64`)
          - Groups / Sub-components: Nested `[ParamLength: u16 BE][ParamID: u16 BE][Value]` TLVs
          - Empty/boolean-flag presence params: `ParamLength = 4` (zero value bytes)
```

#### 5.3.1 Required Message IDs & Exact Flow

| Msg ID | Name | Direction | Purpose & Key Parameter IDs |
|---:|---|---|---|
| `0xAA00` | `RequestAuthenticationCertificate` | iOS → Acc | Requests MFi X.509 certificate (no params) |
| `0xAA01` | `AuthenticationCertificate` | Acc → iOS | Param `0x0000`: Raw DER X.509 certificate bytes from MFi 2.0C (`0x31..0x3A`) |
| `0xAA02` | `RequestAuthenticationChallengeResponse` | iOS → Acc | Param `0x0000`: Raw challenge bytes (20 B SHA-1 for CP 2.0C) |
| `0xAA03` | `AuthenticationResponse` | Acc → iOS | Param `0x0000`: Raw RSA signature bytes from MFi 2.0C (`0x12`) |
| `0xAA04` | `AuthenticationFailed` | iOS → Acc | Fatal auth failure; tear down link |
| `0xAA05` | `AuthenticationSucceeded` | iOS → Acc | Auth passed; await `StartIdentification` |
| `0x1D00` | `StartIdentification` | iOS → Acc | Requests accessory `IdentificationInformation` |
| `0x1D01` | `IdentificationInformation` | Acc → iOS | Complete accessory & Wireless CarPlay capability declaration (see §5.3.2) |
| `0x1D02` | `IdentificationAccepted` | iOS → Acc | Identification accepted; iOS proceeds to Wi-Fi credential request / subscriptions |
| `0x5702` | `RequestAccessoryWiFiConfigurationInformation` | iOS → Acc | Requests head unit's Wi-Fi AP credentials (sent over BT iAP2!) |
| `0x5703` | `AccessoryWiFiConfigurationInformation` | Acc → iOS | Wi-Fi AP credentials (see §5.3.3) |
| `0x4E03` | `StartBluetoothConnectionUpdates` | Acc → iOS | Subscribe to BT transport availability / CarPlay handoff status |
| `0x4E04` | `BluetoothConnectionUpdate` | iOS → Acc | BT transport status update |
| `0xFFFA` | `StartLocationInformation` | iOS → Acc | iPhone subscribes to NMEA sentences: Param `0x0000`=ComponentID, bare flags `0x0001`=GGA / `0x0002`=RMC / `0x0003`=GSV / `0x0007`=HDT, and min-interval filter params `0x8001` (`32769`)=GGA / `0x8002` (`32770`)=RMC / `0x8007` (`32775`)=HDT (if only ComponentID or empty params arrive, default to all advertised kinds: GGA+RMC+HDT) |
| `0xFFFB` | `LocationInformation` | Acc → iOS | Param `0x0000`: UTF-8 NUL-terminated NMEA 0183 sentence (`$GPGGA...*XX\r\n`, `$GPRMC...*XX\r\n`, `$GPHDT...*XX\r\n`; multi-GNSS `$GN` talkers normalized to `$GP` with recomputed XOR checksum) |
| `0xFFFC` | `StopLocationInformation` | iOS → Acc | Stop emitting `LocationInformation` |
| `0x5200` | `StartRouteGuidanceUpdates` | Acc → iOS | Subscribe to turn-by-turn guidance updates (sent over Wi-Fi iAP2 after `0x1D02`) |
| `0x5201` | `RouteGuidanceUpdate` | iOS → Acc | Active route state, current road, destination, ETA, distance to maneuver |
| `0x5202` | `RouteGuidanceManeuverUpdate` | iOS → Acc | Maneuver index, maneuver type (`0..=53`), turn angle, exit number, road name |
| `0x5203` | `StopRouteGuidanceUpdates` | Acc → iOS | Unsubscribe route guidance |
| `0x4154` | `StartCallStateUpdates` | Acc → iOS | Subscribe to active phone call updates (sent over Wi-Fi iAP2 after `0x1D02`) |
| `0x4155` | `CallStateUpdate` | iOS → Acc | Param `0x0000`=remoteID, `0x0001`=displayName, `0x0002`=status (`u8`: 0=Disconnected, 1=Sending/Dialing, 2=Ringing/Incoming, 3=Connecting, 4=Active, 5=Held, 6=Disconnecting), `0x0003`=direction (`0`=Incoming, `1`=Outgoing), `0x0004`=callUUID |
| `0x4156` | `StopCallStateUpdates` | Acc → iOS | Unsubscribe call state updates |

#### 5.3.2 `IdentificationInformation` (`0x1D01`) Parameters for Wireless CarPlay

| Param ID | Name | Type | Exact Value for Wireless CarPlay Head Unit |
|---:|---|---|---|
| `0x0000` | `Name` | C-String | Head unit name (e.g. `"CarPlay"`, non-empty) |
| `0x0001` | `ModelIdentifier` | C-String | Model identifier (e.g. `"cprxd-1"`) |
| `0x0002` | `Manufacturer` | C-String | Manufacturer string (e.g. `"cprxd"`) |
| `0x0003` | `SerialNumber` | C-String | Unique stable serial string (e.g. derived from Wi-Fi MAC) |
| `0x0004` | `FirmwareVersion` | C-String | Receiver version string (e.g. `"1.0.0"`) |
| `0x0005` | `HardwareVersion` | C-String | Hardware version string (e.g. `"1.0"`) |
| `0x0006` | `MessagesSentByAccessory` | Packed `[u16 BE]` | Exhaustive list of iAP2 Msg IDs accessory will send: `[0x5703]` on BT (plus `0x4154`, `0x4156` when `enable_call_state` is true); on Wi-Fi iAP2, enabled subset of `[0xFFFB, 0x5200, 0x5203, 0x4154, 0x4156]` (omits `0x5703` so `accessoryd` never re-requests Wi-Fi credentials over an active Wi-Fi link) |
| `0x0007` | `MessagesReceivedFromDevice` | Packed `[u16 BE]` | Exhaustive list of iAP2 Msg IDs accessory accepts: `[0x5702]` on BT (plus `0x4155` when `enable_call_state` is true); on Wi-Fi iAP2, enabled subset of `[0xFFFA, 0xFFFC, 0x5201, 0x5202, 0x4155]` (omits `0x5702`) |
| `0x0008` | `PowerProvidingCapability` | `u8` | `0x02` (`Advanced`) |
| `0x0009` | `MaximumCurrentDrawnFromDevice` | `u16 BE` | `0x0000` |
| `0x000C` | `CurrentLanguage` | C-String | `"en"` |
| `0x000D` | `SupportedLanguage` | C-String | `"en"` |
| `0x0011` | `BluetoothTransportComponent` | Group | Sub-params: `0x0000` ComponentID (`u16 BE`, e.g. `1`), `0x0001` Name (`"IAP2-Bluetooth"`), `0x0002` SupportsiAP2Connection (empty flag), `0x0003` BluetoothTransportMediaAccessControlAddress (`[u8; 6]` raw BT adapter MAC) |
| `0x0014` | `VehicleInformationComponent` | Group | Sub-params: `0x0000` Identifier (`u16 BE`, e.g. `1`), `0x0001` Name (`"VEH_INFO_USE"`), `0x0002` EngineType (`u8`: `0`=Gasoline), `0x0006` DisplayName (`"CarPlay"`) |
| `0x0016` | `LocationInformationComponent` | Group (Wi-Fi iAP2 only, when enabled) | Sub-params: `0x0000` ComponentID (`4001`), `0x0001` Name (`"LOC_USE"`), `0x0011` (`17`) `$GPGGA`, `0x0012` (`18`) `$GPRMC`, `0x0017` (`23`) `$GPHDT` (empty flags) |
| `0x0018` | `WirelessCarPlayTransportComponent` | Group (CRITICAL for Wireless CarPlay!) | Sub-params: `0x0000` ComponentID (`u16 BE`, e.g. `2`), `0x0001` Name (`"IAP2-Wireless"`), `0x0002` SupportsiAP2Connection (empty flag), `0x0004` SupportsCarPlay (empty flag) |
| `0x001E` | `RouteGuidanceDisplayComponent` | Group (Wi-Fi iAP2 only, when enabled) | Sub-params: `0x0000` ComponentID (`5001`), `0x0001` Name (`"HUD"`), `0x0002` MaxCurrentRoadNameLength (`48`), `0x0003` MaxDestinationNameLength (`48`), `0x0004` MaxAfterManeuverRoadNameLength (`48`), `0x0005` MaxManeuverDescriptionLength (`64`), `0x0006` MaxGuidanceManeuverStorageCapacity (`32`), `0x0007` MaxLaneGuidanceDescriptionLength (`64`), `0x0008` MaxLaneGuidanceStorageCapacity (`16`) |

> **Critical Wireless Bootstrap Rule:** On the initial **Bluetooth RFCOMM** iAP2 session, advertising `WirelessCarPlayTransportComponent` (`0x0018` with sub-param `0x0004` `SupportsCarPlay`) + `0x5702`/`0x5703` in `MessagesReceivedFromDevice`/`MessagesSentByAccessory` is what triggers iOS to immediately send `RequestAccessoryWiFiConfigurationInformation` (`0x5702`) right after `IdentificationAccepted` (`0x1D02`)! Do NOT subscribe to NowPlaying/RouteGuidance/CallState on the temporary Bluetooth bootstrap session (except `0x4154`/`0x4155` active-call deferral when `audio_output_ready == false`); wait for the post-RTSP Wi-Fi iAP2 session (`iAPSendMessage`).

#### 5.3.3 `AccessoryWiFiConfigurationInformation` (`0x5703`) Parameters

| Param ID | Name | Type | Exact Value |
|---:|---|---|---|
| `0x0000` | `WiFiBSSID` | `[u8; 6]` | 6 raw bytes of `wlan0` AP BSSID (`CPRX_BSSID`), strongly recommended so iOS skips blind multi-channel scanning |
| `0x0001` | `WiFiSSID` | C-String | Runtime AP SSID (`CPRX_SSID`, NUL-terminated) |
| `0x0002` | `Passphrase` | C-String | Runtime WPA2-PSK (`CPRX_PASS`, 8..63 chars, NUL-terminated; **NEVER log in plaintext**) |
| `0x0003` | `SecurityType` | `u8` | `0x00` = None, `0x01` = WEP, `0x02` = **WPA/WPA2 Personal** (always `0x02` for `cprxd`) |
| `0x0004` | `Channel` | `u8` | Operating 2.4 GHz channel (`1`, `6`, or `11` matching `CPRX_CHANNEL` / `hostapd.conf`) |

---

## 6. mDNS / DNS-SD Service Discovery (RFC 6762 / RFC 6763)

Bind UDP port `5353` on multicast `224.0.0.251` (IPv4) and/or `ff02::fb` (IPv6) bound specifically to `CPRX_IFACE` (`wlan0`) for each available address family (supporting IPv4-only interfaces with `disable_ipv6=1` as well as dual-stack). Wait for `wlan0` to hold a valid IPv4 address **or** a non-tentative IPv6 link-local `fe80::/64` address (`IFA_F_TENTATIVE` cleared) before announcing, and independently bind, rebind, or drop `sock_v4` and `sock_v6` via Netlink whenever interface addresses change.

### 6.1 Published Service: `_airplay._tcp.local.`

- **Instance Name:** `<AccessoryName>._airplay._tcp.local.`
- **SRV Target:** `<Hostname>.local.`, Port `7000` (or bound RTSP port), priority `0`, weight `0`.
- **Address Records:** Publish `A` (when `wlan0` has an IPv4 address) and/or `AAAA` (when `wlan0` has a non-tentative IPv6 link-local `fe80::...` address), TTL `120 s`.
- **TXT Record Keys (exact case-sensitive strings):**

| Key | Format / Example | Meaning |
|---|---|---|
| `deviceid` | `AA:BB:CC:DD:EE:FF` | Uppercase colon-separated Wi-Fi MAC of `wlan0` |
| `features` | `0x44540380,0x61` (`0x<LOW32_HEX>,0x<HIGH32_HEX>`) | 64-bit AirPlay feature bitmask split as `<low32>,<high32>` |
| `flags` | `0x04` (`0x<HEX2>`) | 8-bit AirPlay status flags (`0x04` = `AUDIO` cable/sink ready; `0x02` = unconfigured; `0x01` = problem) |
| `model` | `CarPlay` | Accessory model string |
| `pi` | `<UUIDv4 lowercase>` | Persistent HomeKit/HAP accessory UUID (`device_id` from key file), enabling fast Pair-Verify reconnect without re-pairing |
| `pk` | `<64 lowercase hex chars>` | 32-byte Ed25519 long-term public key of the accessory |
| `protovers` | `1.0` | AirPlay protocol version |
| `srcvers` | `320.20` | AirPlay server version string |

*(Apple TV keys `vv` and `pw` are intentionally omitted from `_airplay._tcp` TXT and `GET /info` `txtAirPlay` records.)*

**Classic Wireless CarPlay `features` 64-bit Bitmask (`AIRPLAY_FEATURES = 0x44540380,0x61`):**

| Bit | Mask | Name | Wireless CarPlay Status |
|---:|---|---|---|
| 7 | `1 << 7` | `SCREEN` | Set (mandatory) |
| 8 | `1 << 8` | `ROTATE` | Set |
| 9 | `1 << 9` | `AUDIO` | Set (mandatory) |
| 18 | `1 << 18` | `AUDIO_PCM` | Set (mandatory for L16 PCM bring-up & fallback) |
| 20 | `1 << 20` | `AUDIO_AAC_LC` | Set (efficient `MainHighAudio` 102 media via MPL-2.0 `symphonia`) |
| 21 | `1 << 21` | `AUDIO_AAC_ELD` | **Omitted** (use **Opus** + **L16 PCM** instead; NEVER link GPL-incompatible `fdk-aac`!) |
| 22 | `1 << 22` | `AUDIO_UNENCRYPTED` | Set |
| 26 | `1 << 26` | `AUDIO_AES_128_MFI_SAP_V1` | Set (required by iOS 15.8.8 which closes RTSP after `pair-verify` if unset) |
| 30 | `1 << 30` | `UNIFIED_BONJOUR` | Set |
| 32 | `1 << 32` | `CAR` | Set (**mandatory**) |
| 37 | `1 << 37` | `CARPLAY_CONTROL` | Set (browsing `_carplay-ctrl._tcp`) |
| 38 | `1 << 38` | `HK_PAIRING_AND_ENCRYPT` | Set (**mandatory** — enables HAP Pair-Setup/Verify + ChaCha20-Poly1305) |

*(Do **NOT** set AirPlay 2 bits `46` / `47` / `48`, which cause CoreUtils to require AirPlay 2 `psi=` instead of classic CarPlay `pi=`, and do **NOT** set bit `42` `HEVC` when the host hardware video decoder supports H.264 only.)*

### 6.2 Secondary Service: `_carplay-ctrl._tcp.local.` (Browsed by Receiver)

When an iPhone joins the head unit's Wi-Fi AP, iOS advertises `_carplay-ctrl._tcp.local.` with TXT keys:
- `id` = Phone's Bluetooth MAC address (`AA:BB:CC:DD:EE:FF`)
- `srcvers` = iOS AirPlay source version string

The receiver MUST actively browse `_carplay-ctrl._tcp.local.` on `wlan0` (paired on Linux with a non-blocking `AF_NETLINK` `NETLINK_ROUTE` monitor on `RTMGRP_NEIGH | RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR` so active `RTM_NEWNEIGH` ARP/NDP arrivals trigger an immediate rate-limited mDNS announce+query burst without waiting for a periodic timer) and, upon resolving the phone's IPv4/IPv6 addresses and SRV port, prefer IPv4 ahead of `fe80::` link-local (`sin6_scope_id = if_nametoindex(CPRX_IFACE)`) using RFC 8305 Happy-Eyeballs via non-blocking `poll(2)` (`75 ms` head start for IPv4 before racing `fe80::` in parallel, with immediate `0 ms` failover on early error, `TCP_NODELAY`, `TCP_QUICKACK`, `DSCP CS6 = 0xC0`), immediately closing any losing socket and sending the exact HTTP/1.1 CarPlay Control invite:

```http
GET /ctrl-int/1/connect HTTP/1.1\r\n
Host: carplay:<srv_port>\r\n
AirPlay-Receiver-Device-ID: <mac_u48_decimal>\r\n
User-Agent: cprxd/0.1\r\n
Connection: close\r\n
\r\n
```

where `<mac_u48_decimal>` is the receiver's `wlan0` MAC address converted to a 48-bit big-endian unsigned decimal integer (e.g. `AA:BB:CC:DD:EE:FF` → `187723572702975`). Upon receiving `200 OK`, iPhone matches `AirPlay-Receiver-Device-ID` to the receiver's `_airplay._tcp` advertisement and connects immediately to RTSP port `7000`. Retry every ~`1.5 s` while idle until the RTSP session connects.

**IPv6 Link-Local (`fe80::`) Handling:**
- Always attach `sin6_scope_id = if_nametoindex(CPRX_IFACE)` when connecting or binding IPv6 link-local addresses (`fe80::/10`).
- Listen on `[::]:7000` with `IPV6_V6ONLY = 0` so a single TCP listener accepts both IPv6 link-local and IPv4-mapped clients seamlessly.

---

## 7. HAP Pairing, Session Verification, Stream Encryption & Key Storage

All HAP pairing endpoints use **RTSP `POST`** with `Content-Type: application/octet-stream` carrying **TLV8** payloads per the Apple Public HomeKit Accessory Protocol (Non-Commercial Specification, Chapter 4 & 12).

### 7.1 TLV8 Wire Encoding & Tag Table

Each TLV item is `[Type: u8][Length: u8][Value: Length bytes]`. Values longer than `255` bytes (such as 384-byte SRP public keys or encrypted sub-TLVs) are **fragmented across consecutive TLV items with the identical `Type` byte** (each chunk `<= 255` bytes); decoders MUST concatenate contiguous same-type items.

| Tag | Name | Description |
|---:|---|---|
| `0x00` | `kTLVType_Method` | `0x00` = Pair-Setup, `0x01` = Pair-Setup with Auth, `0x02` = Pair-Verify, `0x03` = Add Pairing, `0x04` = Remove Pairing, `0x05` = List Pairings |
| `0x01` | `kTLVType_Identifier` | UTF-8 pairing UUID string (no NUL terminator) |
| `0x02` | `kTLVType_Salt` | 16-byte CSPRNG SRP salt |
| `0x03` | `kTLVType_PublicKey` | 384-byte SRP-3072 public key (`A`/`B`), 32-byte X25519 public key, or 32-byte Ed25519 LTPK |
| `0x04` | `kTLVType_Proof` | 64-byte SRP SHA-512 proof (`M1`/`M2`) |
| `0x05` | `kTLVType_EncryptedData` | `ciphertext || 16-byte Poly1305 tag` |
| `0x06` | `kTLVType_State` | Step number `0x01..0x06` (`M1..M6`) |
| `0x07` | `kTLVType_Error` | `0x01`=Unknown, `0x02`=Authentication, `0x03`=Backoff, `0x04`=MaxPeers, `0x05`=MaxTries, `0x06`=Unavailable, `0x07`=Busy |
| `0x08` | `kTLVType_RetryDelay` | `u16 LE` seconds |
| `0x09` | `kTLVType_Certificate` | X.509 certificate (optional MFi) |
| `0x0A` | `kTLVType_Signature` | 64-byte Ed25519 signature (or MFi RSA signature) |
| `0x13` | `kTLVType_Flags` | `u32 LE` pairing flags |
| `0xFF` | `kTLVType_Separator` | Zero-length separator |

**ChaCha20-Poly1305 Nonce Rule (IETF RFC 8439, 12 bytes):**
- All HAP 8-byte ASCII labels (`"PS-Msg05"`, `"PS-Msg06"`, `"PV-Msg02"`, `"PV-Msg03"`) and all 64-bit little-endian stream counters are formatted as **`[0x00, 0x00, 0x00, 0x00] || 8_byte_nonce`**.

### 7.2 `POST /pair-setup` (M1..M6: First-Time Pairing)

CarPlay uses **SRP-6a** with the **RFC 5054 3072-bit prime group (`N` = 384 bytes, `g = 5`)**, hash **`SHA-512`**, username **`I = "Pair-Setup"`**, and the fixed CarPlay setup code **`P = "3939"`**:
- `k = SHA-512(N || pad_384(g))`
- `x = SHA-512(salt || SHA-512("Pair-Setup:3939"))`
- `v = g^x mod N`
- `B = (k*v + g^b) mod N` (384 bytes BE; `b` = 64-byte CSPRNG secret)
- `u = SHA-512(pad_384(A) || pad_384(B))`
- `S = (A * v^u)^b mod N` (reject if `A mod N == 0`)
- `K = SHA-512(S)` (64-byte SRP session key)
- `M1 = SHA-512( (SHA-512(N) XOR SHA-512(g)) || SHA-512("Pair-Setup") || salt || A || B || K )`
- `M2 = SHA-512( A || M1 || K )`

*(Performance note for ARMv7 Cortex-A9: precomputing `salt`, `v`, `b`, `B` in the background on startup saves ~120–200 ms on first pairing; still generate a fresh ephemeral `(salt, b, B)` after each Pair-Setup attempt.)*

| Step | Dir | Outer TLV8 Fields | Cryptographic Operations |
|---|---|---|---|
| **M1** | iOS → Acc | `State=1`, `Method=0` (or `1`), optional `Flags` | Accessory generates fresh 16 B `salt`, 64 B `b`, computes `v`, `B` (384 B). |
| **M2** | Acc → iOS | `State=2`, `Salt` (16 B), `PublicKey` (`B`, 384 B) | Sent in `200 OK` response body. |
| **M3** | iOS → Acc | `State=3`, `PublicKey` (`A`, 384 B), `Proof` (`M1`, 64 B) | Accessory validates `A mod N != 0`, computes `K = SHA-512(S)`, verifies `M1` constant-time, computes `M2`. |
| **M4** | Acc → iOS | `State=4`, `Proof` (`M2`, 64 B) | *(If MFi auth in Pair-Setup is requested via `Method=1` + MFi flag, optionally include encrypted sub-TLV with MFi cert+sig; standard CarPlay uses `State=4, Proof=M2` here and authenticates MFi during Bluetooth iAP2 and/or `/auth-setup`.)* |
| **M5** | iOS → Acc | `State=5`, `EncryptedData` | Derive `enc_key = HKDF-SHA-512(ikm=K, salt="Pair-Setup-Encrypt-Salt", info="Pair-Setup-Encrypt-Info", len=32)`. Decrypt with ChaCha20-Poly1305 (`nonce = 00000000 || "PS-Msg05"`, AAD empty). Parse sub-TLV: `Identifier` (`iOSDevicePairingID`), `PublicKey` (`iOSDeviceLTPK`, 32 B), `Signature` (64 B). Derive `iOSDeviceX = HKDF-SHA-512(ikm=K, salt="Pair-Setup-Controller-Sign-Salt", info="Pair-Setup-Controller-Sign-Info", len=32)`. Verify Ed25519 signature over `iOSDeviceX || iOSDevicePairingID || iOSDeviceLTPK`. Persist `(iOSDevicePairingID, iOSDeviceLTPK)` atomically to key file! |
| **M6** | Acc → iOS | `State=6`, `EncryptedData` | Derive `AccessoryX = HKDF-SHA-512(ikm=K, salt="Pair-Setup-Accessory-Sign-Salt", info="Pair-Setup-Accessory-Sign-Info", len=32)`. Compute Ed25519 signature over `AccessoryX || AccessoryPairingID || AccessoryLTPK`. Encode sub-TLV `[Identifier(AccessoryPairingID), PublicKey(AccessoryLTPK), Signature]`. Encrypt with `enc_key` (`nonce = 00000000 || "PS-Msg06"`, AAD empty) and append 16-byte Poly1305 tag. |

### 7.3 `POST /pair-verify` (M1..M4: Session Key Establishment)

Executed on **every** CarPlay session to establish the 32-byte X25519 `shared_secret`:

| Step | Dir | Outer TLV8 Fields | Cryptographic Operations |
|---|---|---|---|
| **M1** | iOS → Acc | `State=1`, `PublicKey` (`A_pub`, 32 B X25519) | Accessory generates ephemeral X25519 keypair `(B_priv, B_pub)`. Computes `shared_secret = X25519(B_priv, A_pub)` (32 B; reject all-zero). |
| **M2** | Acc → iOS | `State=2`, `PublicKey` (`B_pub`, 32 B), `EncryptedData` | Compute `AccessoryInfo = B_pub || AccessoryPairingID || A_pub`. Sign with accessory Ed25519 secret key -> `AccessorySig` (64 B). Encode sub-TLV `[Identifier(AccessoryPairingID), Signature(AccessorySig)]`. Derive `session_key = HKDF-SHA-512(ikm=shared_secret, salt="Pair-Verify-Encrypt-Salt", info="Pair-Verify-Encrypt-Info", len=32)`. Encrypt sub-TLV with ChaCha20-Poly1305 (`nonce = 00000000 || "PV-Msg02"`, AAD empty) + 16 B tag. |
| **M3** | iOS → Acc | `State=3`, `EncryptedData` | Decrypt `EncryptedData` with `session_key` (`nonce = 00000000 || "PV-Msg03"`, AAD empty). Extract `Identifier` (`iOSDevicePairingID`) & `Signature`. Look up `iOSDeviceLTPK` in key store (if missing -> return `State=4, Error=0x02 Authentication`). Verify Ed25519 signature over `A_pub || iOSDevicePairingID || B_pub`. |
| **M4** | Acc → iOS | `State=4` | Send `200 OK` **in plaintext**, then IMMEDIATELY switch the RTSP TCP socket to HAP encrypted stream framing (§7.4) using `Control` keys derived from `shared_secret`! |

#### Legacy Optional `POST /auth-setup` (MFi-SAP v1)

If an older controller sends `POST /auth-setup` with a 33-byte body `[version: u8][client_x25519_pub: 32 B]`:
1. Generate ephemeral X25519 keypair `(server_priv, server_pub)`, compute `shared = X25519(server_priv, client_pub)`.
2. Derive AES-128-CTR `key = SHA-1("AES-KEY" || shared)[0..16]`, `iv = SHA-1("AES-IV" || shared)[0..16]`.
3. Compute challenge digest = `SHA-1(server_pub || client_pub)` (20 B for CP 2.0C; `SHA-256` 32 B for CP 3.0).
4. Sign digest via hardware MFi 2.0C (`sign_challenge`), then XOR-encrypt the signature bytes with `AES-128-CTR(key, iv)`.
5. Reply `200 OK` with `[server_pub: 32 B][cert_len: u32 BE][cert][enc_sig_len: u32 BE][enc_sig]`.

### 7.4 Encrypted Session Framing & HKDF Key Derivations

After `POST /pair-verify` M4 completes, **Control RTSP TCP**, **Reverse Event TCP**, **Screen TCP**, and **RTP Audio UDP** derive 32-byte ChaCha20-Poly1305 keys via **HKDF-SHA-512** from the 32-byte Pair-Verify `shared_secret`:

| Channel | HKDF Salt | Server Read Key Info (iOS → Acc) | Server Write Key Info (Acc → iOS) |
|---|---|---|---|
| **RTSP Control TCP** | `"Control-Salt"` | `"Control-Write-Encryption-Key"` | `"Control-Read-Encryption-Key"` |
| **Reverse Events TCP** | `"Events-Salt"` | `"Events-Read-Encryption-Key"` | `"Events-Write-Encryption-Key"` |
| **Data Stream (Screen / RTP Audio)** | `"DataStream-Salt<streamConnectionID>"` *(ASCII decimal u64)* | `"DataStream-Output-Encryption-Key"` | `"DataStream-Input-Encryption-Key"` |

> **Directionality Trap (READ CAREFULLY!):**
> - On **Control** (iPhone = HTTP client, Accessory = HTTP server), Apple names keys from the HTTP client (iPhone) perspective: the Receiver decrypts iPhone → Acc with `Control-Write-Encryption-Key` and encrypts Acc → iPhone with `Control-Read-Encryption-Key`.
> - On **Reverse Events** (Accessory = HTTP client, iPhone = HTTP server!), Apple again names keys from the HTTP client (**Accessory**) perspective: the Receiver encrypts Acc → iPhone `POST /command` with **`Events-Write-Encryption-Key`** and decrypts iPhone → Acc `200 OK` with **`Events-Read-Encryption-Key`**!
> - On **DataStream** (`Screen` & `RTP Audio`), the Receiver decrypts incoming media from iPhone (`iPhone -> Accessory`) using `DataStream-Output-Encryption-Key` and encrypts outgoing mic audio (`Accessory -> iPhone`) using `DataStream-Input-Encryption-Key`.

**HAP Encrypted TCP Record Framing (RTSP Control & Reverse Events):**
```text
+------------------+----------------------------------+--------------------+
| AAD: len (u16 LE)| Ciphertext (len bytes, <= 1024 B)| Poly1305 Tag (16 B)|
+------------------+----------------------------------+--------------------+
```
- Maximum plaintext chunk size per encrypted frame: **`1024` bytes** (`0x0400`). Larger RTSP messages are split into consecutive `<= 1024`-byte frames.
- **AAD** = exact 2-byte little-endian length prefix `[len & 0xFF, len >> 8]`.
- **Nonce** = `[0, 0, 0, 0] || counter.to_le_bytes()`, where `counter: u64` starts at `0` independently for read and write directions and increments by `1` per frame.

*(Legacy AES-128-CTR fallback for non-HAP streams, only when `et` / `ekey` / `eiv` are used without Pair-Verify: `key = SHA-512("AirPlayStreamKey" || decimal(streamConnectionID) || session_key)[0..16]`, `iv = SHA-512("AirPlayStreamIV" || decimal(streamConnectionID) || session_key)[0..16]`.)*

### 7.5 Unified Persistent `PairingStore` (UTF-8 JSON v1, `0600`)

`cprxd` persists accessory Ed25519 identity, paired HAP controllers, most recently used Bluetooth MAC (`last_bt_mac`), and per-peer Bluetooth metadata (`bt_peers`: MAC-to-controller mapping, learned outbound `rfcomm_channel`, and recency sequence) in ONE atomic UTF-8 JSON v1 `PairingStore` file (`--homekit` / `CPRX_HOMEKIT`, default `/var/lib/cprxd/homekit.bin`, mode `0600`, deferring persistence cleanly on early-boot `EROFS`). Unified JSON v1 schema (`0600`):

```json
{
  "version": 1,
  "device_id": "11111111-2222-3333-4444-555555555555",
  "ed25519_seed_hex": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "ed25519_public_hex": "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
  "paired_controllers": [
    {
      "id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
      "ltpk_hex": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
    }
  ],
  "last_bt_mac": "02:11:22:33:44:55",
  "bt_peers": [
    {
      "bt_mac": "02:11:22:33:44:55",
      "controller_id": "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
      "bt_mac_verified": true,
      "rfcomm_channel": 19,
      "last_used_seq": 1
    }
  ]
}
```

**Schema & Atomicity Invariants:**
1. `version`: Integer `1`.
2. `device_id`: Lowercase hyphenated RFC 4122 UUIDv4 string (advertised in mDNS `pi` TXT record and used as `AccessoryPairingID` in Pair-Setup M6 / Pair-Verify M2).
3. `ed25519_seed_hex`: 64 lowercase hex characters (raw 32-byte RFC 8032 Ed25519 private seed). **NEVER log this field.**
4. `ed25519_public_hex`: 64 lowercase hex characters (32-byte Ed25519 public key; MUST match key derived from `ed25519_seed_hex`; advertised in mDNS `pk` TXT record).
5. `paired_controllers`: Array of `{ "id": "<UUID>", "ltpk_hex": "<64 hex chars>" }` (capped at `32` peers).
6. `last_bt_mac` & `bt_peers`: Optional unified Bluetooth peer metadata (`last_bt_mac` omitted when `None`; `bt_peers` omitted when empty; each entry holds canonical uppercase `bt_mac` plus optional `controller_id`, `bt_mac_verified` (omitted when `false`; set `true` once corroborated by authoritative `disableBluetooth`), `rfcomm_channel` in `1..=30`, and `last_used_seq`).
7. **Atomic durability & symlink refusal:** Serialize completely in memory, skip writes when unchanged, write to `<path>.tmp` with mode `0600` + `O_NOFOLLOW`, `fsync()` the file, atomically `rename(<path>.tmp, <path>)`, and `fsync()` the parent directory. Never truncate the live key file in place or follow symlinks.
8. **Cold initialization & read-only tolerance:** If the file does not exist, generate a fresh CSPRNG UUIDv4 + Ed25519 32-byte seed and save immediately (or defer flush cleanly on early-boot `EROFS`). If the file exists but is corrupt/unreadable, back it up as `<path>.corrupt` before regenerating so keys are never silently lost.

---

## 8. AirPlay CarPlay RTSP Control Channel & Reverse Event Channel

### 8.1 RTSP Framing & Endpoints (TCP Port `7000`)

Standard RTSP/1.0 framing (`\r\n`-delimited headers, `CSeq` echoed identically in responses, `Content-Length`, binary plist `Content-Type: application/x-apple-binary-plist` or `application/octet-stream` for HAP TLV8).

| Method & URI | Encrypted? | Request Body | Response Body |
|---|---|---|---|
| `POST /pair-setup` | Plaintext | HAP TLV8 (M1/M3/M5) | HAP TLV8 (M2/M4/M6) |
| `POST /pair-verify` | Plaintext (switches after M4!) | HAP TLV8 (M1/M3) | HAP TLV8 (M2/M4) |
| `POST /auth-setup` | Plaintext (optional legacy) | 33 B MFi-SAP v1 | MFi-SAP v1 response |
| `OPTIONS *` | Either | Empty | `Public: ANNOUNCE, SETUP, RECORD, PAUSE, FLUSH, FLUSHBUFFERED, TEARDOWN, OPTIONS, POST, GET, PUT, GET_PARAMETER, SET_PARAMETER` |
| `GET /info` (or `POST /info`) | Encrypted | Optional qualifier bplist | Full Receiver Capability Binary Plist (§8.2) |
| `SETUP rtsp://...` | Encrypted | Initial Setup or Stream Setup bplist (§8.3) | `eventPort`, `timingPort`, or `streams[]` response bplist |
| `RECORD rtsp://...` | Encrypted | Empty | `200 OK` (session becomes live) |
| `FLUSH rtsp://...` | Encrypted | Empty (headers `RTP-Info`) | `200 OK` (flush audio jitter ring) |
| `TEARDOWN rtsp://...` | Encrypted | Optional `streams[]` bplist (per-stream or full session if empty) | `200 OK` (tear down specified stream(s) or entire session) |
| `POST /feedback` | Encrypted | Optional stats bplist | `200 OK` + optional empty bplist (resets keepalive watchdog) |
| `POST /command` | Encrypted | `{ "type": "<cmd>", "params": { ... } }` bplist (§8.4) | `{ "status": 0, ... }` bplist |

### 8.2 `GET /info` Binary Plist Specification

Exact top-level binary plist keys returned by `cprxd` (shown with default `800×480 @ 60 Hz` geometry and derived ~130 DPI physical dimensions unless `--width-mm`/`--height-mm` are configured):

```text
{
  "deviceID": "<AA:BB:CC:DD:EE:FF>",             // wlan0 uppercase MAC
  "macAddress": "<AA:BB:CC:DD:EE:FF>",           // wlan0 uppercase MAC
  "features": <u64>,                             // Same 64-bit mask as mDNS features
  "statusFlags": <u32>,                          // Same as mDNS flags (e.g. 4)
  "manufacturer": "cprxd",
  "firmwareRevision": "1.0",
  "hardwareRevision": "1.0",
  "model": "CarPlay",
  "name": "<CPRX_NAME or CarPlay>",
  "sourceVersion": "320.20",
  "protocolVersion": "1.0",
  "pi": "<accessory UUID>",
  "pk": <32-byte raw Ed25519 pubkey data>,
  "bluetoothIDs": ["<BT adapter MAC AA:BB:CC:DD:EE:FF>"],
  "nightMode": <bool>,                           // Current live Day/Night state
  "limitedUI": false,
  "limitedUIElements": ["softKeyboard", "softPhoneKeypad", "nonMusicLists", "musicLists", "japanMaps"],
  "rightHandDrive": <bool>,                      // From CPRX_RIGHT_HAND_DRIVE (default false)
  "keepAliveLowPower": false,                    // Paired with keepAlivePort in Initial SETUP -> carplay-kplv LowPowerOnIdle
  "keepAliveSendStatsAsBody": true,
  "extendedFeatures": ["vocoderInfo", "enhancedRequestCarUI"],
  "oemIconLabel": "<label, default 'Car' or CPRX_OEM_ICON_LABEL>",
  "oemIconVisible": true,
  "oemIcons": [
    { "widthPixels": 120, "heightPixels": 120, "prerendered": true, "imageData": <PNG bytes> },
    { "widthPixels": 180, "heightPixels": 180, "prerendered": true, "imageData": <PNG bytes> },
    { "widthPixels": 256, "heightPixels": 256, "prerendered": true, "imageData": <PNG bytes> }
  ],
  "displays": [
    {
      "uuid": "e5f7a68d-7b0f-4305-984b-974f677a150b",
      "widthPixels": 800,
      "heightPixels": 480,
      "widthPhysical": 156,                      // mm (from --width-mm or ~130 DPI default from widthPixels)
      "heightPhysical": 94,                      // mm (from --height-mm or ~130 DPI default from heightPixels)
      "maxFPS": 60,                              // Overridable via CPRX_MAX_FPS (default 60)
      "features": 10,                            // Bitmask: KNOBS (0x02) | HIGHFI_TOUCH (0x08) = 0x0A (10); overridable via CPRX_DISPLAY_FEATURES
      "primaryInputDevice": 3                    // 1=TouchScreen, 2=Touchpad, 3=Knob (default 3 from CPRX_PRIMARY_INPUT=knob)
    }
  ],
  "audioFormats": [ ... ],                       // See table below
  "audioLatencies": [ ... ],                     // See table below
  "hidDevices": [ ... ],                         // 5 USB HID descriptors (see §9)
  "modes": { ... }                               // Initial resource/appState mode table (see §8.5)
}
```

#### `audioFormats` Array Entries & GPL-3.0 Codec Matrix (CRITICAL: ZERO `fdk-aac`)

**GPL-3.0 License Constraint:** Fraunhofer **`fdk-aac` is GPL-3.0 incompatible** and MUST NOT be linked into `cprxd`. Fortunately, **iOS Wireless CarPlay (`iOS 15.8.8` through `iOS 26`) works natively and completely cleanly WITHOUT `fdk-aac` or `AAC-ELD`** using a 100% GPL-3.0-compatible codec stack:

1. **L16 PCM (Zero dependencies; instant Phase 1 bring-up):** Supported by iOS for `MainAudio` (`100`: `media`, `alert`, `default`, `telephony`, `speechRecognition`) and `AltAudio` (`101`), at `44.1/48 kHz` stereo and `16/24/48 kHz` mono. Ideal for immediate bring-up; costs `1.536 Mbps` for uncompressed `48 kHz` stereo media over 2.4 GHz Wi-Fi.
2. **Opus (Pure-Rust BSD-3-Clause `opus-pure` or `libopus`; 100% GPL-3.0 compatible):** Apple's **preferred** low-latency Wireless CarPlay voice/prompt codec on iOS 15–26 (`16 kHz`, `24 kHz`, `48 kHz` mono, bits `28..30`) for `AltAudio` (`101`), Siri `speechRecognition` duplex (downlink + uplink mic!), `telephony` duplex, and `alert` prompts at ~24–48 kbps with built-in packet-loss concealment (PLC). Eliminates `AAC-ELD` / `fdk-aac` completely!
3. **AAC-LC (Pure-Rust MPL-2.0 `symphonia-codec-aac`; 100% GPL-3.0 compatible):** Advertised on `MainHighAudio` (`102`, `44.1 kHz` / `48 kHz` stereo, bits `22..23`) so iOS streams wireless music at ~128–256 kbps instead of `1.536 Mbps` uncompressed PCM, freeing >1.2 Mbps of 2.4 GHz Wi-Fi airtime for 60 fps H.264 video!

**CRITICAL iOS `APEndpointCarPlay` Parsing Rules (Live-Silicon Verified):**
- `audioFormats[]` **MUST** be split into explicit per-`(type, audioType)` entries (9 entries total when `MainHighAudio 102` AAC-LC is enabled, 8 entries without `102`).
- Each entry **MUST** advertise **at most ONE compressed codec family** alongside L16 PCM: combining both `Opus` and `AAC-LC` in the same `(type, audioType)` entry triggers iOS `mediaserverd` error `"Multiple compression formats specified"` and aborts ALL audio stream registration (`starkPort = 0`)!
- **Omit `"audioInputFormats"` completely** on output-only entries (never emit `0`).
- **Omit `"inputLatencyMicros"` completely** on output-only `audioLatencies[]` entries.

| `#` | Stream `type` | `"audioType"` | `"audioInputFormats"` | `"audioOutputFormats"` |
|---:|---:|---|---|---|
| 1 | `100` (`MainAudio`) | `"compatibility"` | `PCM_8K\|16K\|24K_MONO` (`0x54`) | `PCM_48K\|44.1K_STEREO \| PCM_8K\|16K\|24K_MONO` (`0x8854`) |
| 2 | `101` (`AltAudio`) | `"compatibility"` | *(omit)* | `PCM_48K\|44.1K_STEREO` (`0x8800`) |
| 3 | `100` (`MainAudio`) | `"alert"` | *(omit)* | `PCM_48K\|44.1K_STEREO \| OPUS_48K_MONO` (`0x40008800`) |
| 4 | `100` (`MainAudio`) | `"default"` | `PCM_16K\|24K_MONO \| OPUS_16K\|24K_MONO` (`0x30000050`) | `PCM_16K\|24K_MONO \| OPUS_16K\|24K_MONO` (`0x30000050`) |
| 5 | `100` (`MainAudio`) | `"media"` | *(omit)* | `PCM_48K\|44.1K_STEREO` (`0x8800`) |
| 6 | `100` (`MainAudio`) | `"telephony"` | `PCM_16K\|24K\|32K_MONO \| OPUS_16K\|24K_MONO` (`0x30000150`) | `PCM_16K\|24K\|32K_MONO \| OPUS_16K\|24K_MONO` (`0x30000150`) |
| 7 | `100` (`MainAudio`) | `"speechRecognition"` | `PCM_16K\|24K_MONO \| OPUS_16K\|24K_MONO` (`0x30000050`) | `PCM_16K\|24K_MONO \| OPUS_16K\|24K_MONO` (`0x30000050`) |
| 8 | `101` (`AltAudio`) | `"default"` | *(omit)* | `PCM_48K\|44.1K_STEREO \| OPUS_48K_MONO` (`0x40008800`) |
| 9 | `102` (`MainHighAudio`) | `"media"` | *(omit)* | `AAC_LC_48K\|44.1K_STEREO` (`0x00C00000`) *(omit entry if AAC-LC disabled)* |

**Complete `AudioFormat` Wire Bitmask Reference (`1 << bit`):**

| Bit | Hex Value | Codec & Rate | GPL-3.0 Status in `cprxd` |
|---:|---|---|---|
| 2 | `0x0000_0004` | L16 PCM 8000 Hz 16-bit BE Mono | Supported (native) |
| 4 | `0x0000_0010` | L16 PCM 16000 Hz 16-bit BE Mono | Supported (native) |
| 6 | `0x0000_0040` | L16 PCM 24000 Hz 16-bit BE Mono | Supported (native) |
| 8 | `0x0000_0100` | L16 PCM 32000 Hz 16-bit BE Mono | Supported (native) |
| 10 | `0x0000_0400` | L16 PCM 44100 Hz 16-bit BE Mono | Supported (native) |
| 11 | `0x0000_0800` | L16 PCM 44100 Hz 16-bit BE Stereo | Supported (native) |
| 14 | `0x0000_4000` | L16 PCM 48000 Hz 16-bit BE Mono | Supported (native) |
| 15 | `0x0000_8000` | L16 PCM 48000 Hz 16-bit BE Stereo | Supported (native) |
| 22 | `0x0040_0000` | AAC-LC 44100 Hz Stereo | Supported (MPL-2.0 `symphonia-codec-aac`) |
| 23 | `0x0080_0000` | AAC-LC 48000 Hz Stereo | Supported (MPL-2.0 `symphonia-codec-aac`) |
| 24 | `0x0100_0000` | AAC-ELD 44100 Hz Stereo | Reference only (**DO NOT link `fdk-aac`**) |
| 25 | `0x0200_0000` | AAC-ELD 48000 Hz Stereo | Reference only (**DO NOT link `fdk-aac`**) |
| 26 | `0x0400_0000` | AAC-ELD 16000 Hz Mono | Reference only (**DO NOT link `fdk-aac`**) |
| 27 | `0x0800_0000` | AAC-ELD 24000 Hz Mono | Reference only (**DO NOT link `fdk-aac`**) |
| 28 | `0x1000_0000` | **Opus 16000 Hz Mono** | **Supported (Pure-Rust BSD-3-Clause `opus-pure`)** |
| 29 | `0x2000_0000` | **Opus 24000 Hz Mono** | **Supported (Pure-Rust BSD-3-Clause `opus-pure`)** |
| 30 | `0x4000_0000` | **Opus 48000 Hz Mono** | **Supported (Pure-Rust BSD-3-Clause `opus-pure`)** |
| 31 | `0x8000_0000` | AAC-ELD 44100 Hz Mono | Reference only (**DO NOT link `fdk-aac`**) |
| 32 | `0x1_0000_0000` | AAC-ELD 48000 Hz Mono | Reference only (**DO NOT link `fdk-aac`**) |

*(Note: Ensure every `audioLatencies` entry references a `stream_type` present in `audioFormats[]`; prune any `type 102` latency entry whenever `type 102` is omitted from `audioFormats[]`!)*

#### `audioLatencies` Array Entries

Each entry is `{ "type": <u8>, "audioType"?: "<string>", "inputLatencyMicros"?: <u64>, "outputLatencyMicros": <u64> }`:
- Advertise all 9 matching entries (omitting `"inputLatencyMicros"` on output-only entries, and omitting `"audioType"` on the base fallback entries):
  1. `(100, None)`: `inputLatencyMicros: 0`, `outputLatencyMicros: 0`
  2. `(100, "default")`: `inputLatencyMicros: 0`, `outputLatencyMicros: 0`
  3. `(100, "media")`: `outputLatencyMicros: 0` *(omit `inputLatencyMicros`)*
  4. `(100, "telephony")`: `inputLatencyMicros: 0`, `outputLatencyMicros: 0`
  5. `(100, "speechRecognition")`: `inputLatencyMicros: 0`, `outputLatencyMicros: 0`
  6. `(100, "alert")`: `outputLatencyMicros: 0` *(omit `inputLatencyMicros`)*
  7. `(101, None)`: `outputLatencyMicros: 0` *(omit `inputLatencyMicros`)*
  8. `(101, "default")`: `outputLatencyMicros: 0` *(omit `inputLatencyMicros`)*
  9. `(102, "media")`: `outputLatencyMicros: 0` *(omit `inputLatencyMicros`; omit entire entry if `MainHighAudio 102` is disabled)*

### 8.3 `SETUP` Requests & Responses

1. **Initial Session `SETUP`:**
   - Request keys: `deviceID`, `macAddress`, `model`, `name`, `osBuildVersion`, `sessionUUID`, `sourceVersion`, `timingPort` (`u16`), `keepAliveLowPower` (`bool`), `features` (`[String]`).
   - Response keys: `eventPort` (`u16`, bound Reverse Event TCP listener), `timingPort` (`u16`, bound local Timing UDP socket), `keepAlivePort` (`u16`, bound dual-stack UDP keepalive sink), `enabledFeatures` (subset of requested features supported by receiver).
2. **Screen Stream `SETUP` (`streams` array containing `{ "type": 110, "streamConnectionID": <i64>, "latencyMs": <u64>, "uuid": "<display-uuid>" }`):**
   - Bind Screen TCP listener on `wlan0` (port `0` ephemeral), configure `IP_TOS`/`IPV6_TCLASS = 0x80` + Linux `SO_PRIORITY = 5` (**WMM `AC_VI`**), leave `SO_RCVBUF` **unlocked** (Linux TCP Dynamic Right-Sizing; do NOT hard-clamp `SO_RCVBUF` unless `CPRX_SCREEN_RCVBUF` is explicitly non-zero!), and perform a one-shot trailing-ACK flush (`TCP_QUICKACK = 1` immediately followed by `0`) once per completed received frame/control message.
   - Response: `{ "streams": [{ "type": 110, "dataPort": <u16>, "streamConnectionID": <i64> }] }`.
3. **Audio Stream `SETUP` (`streams` array containing `{ "type": 100|101|102, "streamConnectionID": <i64>, "audioFormat": <u64>, "audioType": "<str>", "audioLatencyMs": <u64>, "input": <bool>, "spf": <u32>, "dataPort"?: <u16>, "controlPort"?: <u16> }`):**
   - `audioType` strings: `"default"`, `"alert"`, `"media"`, `"telephony"`, `"speechRecognition"`, `"compatibility"`.
   - Bind UDP RTP data socket, plus a dual-stack UDP RTCP `controlPort` socket whenever `type == 102` (`MainHighAudio`) or the peer supplies `controlPort` (multiplexed in the same `cprx-aud-rx-{type}` thread via `poll(2)` to drain RTCP AudioSync `0xD4` and decode encapsulated Retransmit Response `0xD6` packets without ICMP `ECONNREFUSED`). For duplex input (`input == true`), record iPhone's `dataPort` to transmit uplink mic RTP packets, set `SO_SNDBUF = 32768` (`CPRX_MIC_TX_SNDBUF`), and set `IP_TOS`/`IPV6_TCLASS = 0x00` (**WMM `AC_BE`**, matching the default Reverse Event TCP queue and strictly below Screen `AC_VI` and RTSP Control / TimeSync `AC_VO` so uplink mic traffic never starves video or control!).
   - Response: `{ "streams": [{ "type": <type>, "dataPort": <u16>, "controlPort"?: <u16>, "streamConnectionID": <i64> }] }` (always includes `"controlPort"` for `MainHighAudio 102` or whenever the peer sent `"controlPort"`).

### 8.4 `POST /command` Wire Schema (Bidirectional)

Both RTSP Control (`iPhone -> Accessory`) and Reverse Events (`Accessory -> iPhone`) send `POST /command` with binary plist body:
```text
{ "type": "<commandName>", "params": { ... } }
```
and expect `200 OK` with binary plist `{ "status": 0 }` (or `{ "status": 0, "params": { ... } }` for `changeModes`).

| `"type"` | Direction | `"params"` Keys | Semantics |
|---|---|---|---|
| `changeModes` | Both | `appStates[]`, `resources[]`, `reasonStr`, `initialPermanentEntity[]` | Request resource/app-state mode transfer (§8.5) |
| `modesChanged` | Both | `appStates[]`, `resources[]` | Authoritative current mode snapshot (§8.5) |
| `requestUI` | Both | `url` (`Option<String>`: `""`, `"maps:"`, `"nowplaying:"`, `"mobilephone:"`, `"sms:"`) | Acc → iOS: launch CarPlay app/surface. **iOS → Acc**: driver tapped the OEM Return Icon inside CarPlay! |
| `setNightMode` | Acc → iOS | `nightMode` (`bool`) | Switch CarPlay light/dark appearance |
| `setLimitedUI` | Acc → iOS | `limitedUI` (`bool`) | Toggle driving keyboard/list restrictions |
| `hidSendReport` | Acc → iOS | **Flattened top-level (NO `"params"` wrapper!)**: `"uuid"` (`String`), `"hidReport"` (`Data`) | Transmit raw USB HID input report (§9; sole AirPlay `/command` without `"params"` sub-dictionary) |
| `hidSetInputMode` | iOS → Acc | `uuid` (`String`), `hidInputMode` (`u8`: `0`=Default, `1`=Character, `2`=Scrolling, `3`=ScrollingWithCharacters, `4`=DialPad) | Forwarded as `ContinuityEvent::HidSetInputMode` |
| `duckAudio` | iOS → Acc | `durationMs` (`f64`, or `durationSecs`, default `500 ms`), `volume` (`f64`, dB attenuation in `-144.0..=0.0 dB`, default `-14.0 dB`, converted via `db_to_linear`) | Ramp media gain down to `db_to_linear(volume)` over `durationMs`; also signals Nav/Alert ducking (§11.2) |
| `unduckAudio` | iOS → Acc | `durationMs` (`f64`, or `durationSecs`, default `500 ms`), optional `volume` (`f64`, dB, default `0.0 dB`) | Ramp media gain back to `db_to_linear(volume)` (`1.0` at `0 dB`) over `durationMs` |
| `flushAudio` | iOS → Acc | *(empty)* | Flush buffered audio playback ring |
| `forceKeyFrame` | Acc → iOS | `uuid` (`Option<String>`, display UUID) | Request immediate H.264 IDR frame |
| `requestSiri` | Acc → iOS | `siriAction` (`u8`: `1`=Prewarm, `2`=ButtonDown, `3`=ButtonUp) | Trigger Siri push-to-talk |
| `disableBluetooth` | iOS → Acc | `deviceID` (`String`, iPhone BT MAC) | Disconnect Bluetooth ACL + emit `ContinuityEvent::DisableBluetooth` |
| `iAPSendMessage` | Both | `data` (`Data`, raw iAP2 Link Packet `0xFF 0x5A ...`) | Tunnel in-session Wi-Fi iAP2 packets (Location, RouteGuidance, CallState) |

### 8.5 CarPlay Modes Enum Values & Hot-Screen Return Icon Rule

| Enum | Numeric Wire Values |
|---|---|
| `resourceID` | `1` = `MainScreen`, `2` = `MainAudio` |
| `transferType` | `1` = `Take`, `2` = `Untake`, `3` = `Borrow`, `4` = `Unborrow` |
| `transferPriority` | `100` = `NiceToHave`, `500` = `UserInitiated` |
| `takeConstraint` / `borrowConstraint` / `unborrowConstraint` | `100` = `Anytime`, `500` = `UserInitiated`, `1000` = `Never` |
| `entity` / `permanentEntity` | `0` = `None`, `1` = `Controller` (iPhone), `2` = `Accessory` (Head Unit) |
| `appStateID` | `1` = `Speech`, `2` = `PhoneCall`, `3` = `TurnByTurn` |
| `speechMode` | `-1` = `None`, `1` = `Speaking`, `2` = `RecognizingSpeech` |

**Per-`transferType` Resource Wire Keys & iOS `Borrow` / `Untake` Semantics (Live-Silicon Verified):**
- **`Take` (`transferType = 1`):** Emit `resourceID`, `transferType = 1`, `transferPriority`, `takeConstraint`, and `borrowConstraint` (never `unborrowConstraint`).
- **`Borrow` (`transferType = 3`):** Emit `resourceID`, `transferType = 3`, `transferPriority`, and **`unborrowConstraint`** — **never** `takeConstraint` or `borrowConstraint`! Real iOS immediately rejects `Borrow` carrying `takeConstraint`/`borrowConstraint` with **`HTTP 400 Bad Request`** (empty body).
- **`Untake` (`transferType = 2`) & `Unborrow` (`transferType = 4`):** Emit bare `{ resourceID, transferType }` with no priority or constraint keys.
- **iOS `Untake` vs. `Borrow`/`Unborrow` on `MainAudio`:** Accessory `Untake` (`transferType = 2`) on `MainAudio` returns `200 OK` (`status = 0`, `{ entity: 2, permanentEntity: 2 }`) and **only** permits future user-initiated `Take`; it does **not** transfer `MainAudio` back to `Controller` (`entity = 1`). To temporarily withhold `MainAudio` (e.g. while `!audio_output_ready`) and later restore active CarPlay playback automatically without manual Pause/Play, use `Borrow(unborrowConstraint = 1000)` with `initialPermanentEntity = 1` and release via bare `Unborrow` (`transferType = 4`).
- **Reference-Counted `Borrow`:** iOS reference-counts AirPlay `Borrow` holds (`GET /info` initial `Borrow` starts at count `1`; every subsequent reverse `changeModes` `Borrow` increments by `+1`; each bare `Unborrow` decrements by `-1`, restoring `permanentEntity` only when the count reaches `0`, while extra `Unborrow`s at count `0` are benign `200 OK` no-ops). Never send a redundant `Borrow` at `RECORD` or on clamped host `changeModes` when a hold is already active, and drain the exact borrow depth on release.

**Hot-Screen OEM Return Icon Behavior (`CPRX_OEM_RETURN_TAKE_SCREEN`, default `0`):**
- When iOS sends `POST /command` with `type = "requestUI"` (user tapped the in-CarPlay OEM Return Icon):
  - Reply `200 OK` `{ "status": 0 }` immediately.
  - When `CPRX_OEM_RETURN_TAKE_SCREEN == 0` (**default**): emit `ContinuityEvent::ModesChanged` overriding `screen_owner = Accessory`, `screen_permanent_owner = Accessory`, and `screen_borrowed = false` to the host UI **WITHOUT** sending AirPlay `changeModes(Take MainScreen)` to iOS! Keeping iOS's Screen stream warm eliminates the ~5.6 s teardown/re-setup penalty on return to CarPlay (<16 ms instant switch).
  - When `CPRX_OEM_RETURN_TAKE_SCREEN == 1`: additionally send AirPlay `changeModes(Take MainScreen, UserInitiated)` to iOS.

### 8.6 Reverse Event Channel Transport Rules (CRITICAL for 60 Hz Touch & Zero Stalls)

The Reverse Event Channel (iPhone connects to `eventPort`, upgraded to HAP ChaCha20-Poly1305 with `Events-Salt` keys) carries all Accessory → iPhone commands (`hidSendReport`, `changeModes`, `setNightMode`, `requestUI`, `forceKeyFrame`, `iAPSendMessage`).

1. **Bounded Pipelined HTTP/RTSP Serialization:**
   - Because HAP TCP write (`server_write_key`, `write_counter`) and read (`server_read_key`, `read_counter`) directions are cryptographically independent, `cprxd` uses full-duplex **bounded pipelining** (`max_inflight = 6`, strict single-writer FIFO `CSeq` TCP byte order) for edges, buttons, control commands, and iAP2 frames while pacing coalesceable mid-drag touch moves (`CPRX_TOUCH_DRAG_INFLIGHT=1`) and pure rotary knob turns (`max_inflight = 1`, in-place signed relative `[-127, +127]` wheel delta coalescing) so rapid scrolling never builds a 6-deep serial queue behind the peer's HTTP handler.
   - Outbound requests preserve strict priority ordering (`HidOther > Knob > Touch > Control > iAP2`), lossless in-place touch drag and rotary wheel coalescing, and immediate FIFO unlock whenever a touch edge (`Up` / `pre_up_move`) or knob button/D-pad edge queues behind a paced move/turn.
   - Enforce a per-request response timeout (`10 s` while `>= 1` request is in flight) so a stalled peer tears down cleanly rather than deadlocking the event loop, while idle periods (`0` in-flight) never trigger false read timeouts.
2. **WMM Access Categories (`CPRX_EV_AC_VO=0` default `AC_BE`, opt-in `AC_VO` via `CPRX_EV_AC_VO=1`):**
   - Keep Reverse Event TCP in `AC_BE` (`0x00`, matching peer Event response TOS) by default to avoid `AC_VO` contention against TimeSync/audio and avoid starving `AC_VI` video bursts on shared 802.11 EDCA queues (`CPRX_EV_AC_VO=1` opts into `IP_TOS = 0xC0` / `IPV6_TCLASS = 0xC0` / Linux `SO_PRIORITY = 6`). Keep RTSP Control and TimeSync at `AC_VO` (`0xC0`, `SO_PRIORITY = 6`), Screen TCP at `AC_VI` (`0x80`, `SO_PRIORITY = 5`), and Mic UDP at `AC_BE` (`0x00`); run `cprx-events`, `cprx-hid-dgram`, `cprx-screen`, and `cprx-timesync` at `nice -10`, `cprx-aud-rx-*` at `nice -12`, and `cprx-alsa-mix` at `SCHED_FIFO` prio `50` with `nice -15` fallback.
3. **`TCP_QUICKACK` Discipline:**
   - Immediately after receiving an Event or RTSP Control response (`200 OK`), re-arm `setsockopt(fd, IPPROTO_TCP, TCP_QUICKACK, &1)` so Linux never enters 40 ms pingpong delayed-ACK stalls (`TCP_DELACK_MIN`) on small control/HID exchanges.
   - Once per completed Screen TCP video frame / config / keepalive, perform a one-shot trailing-ACK flush (`TCP_QUICKACK = 1` immediately followed by `TCP_QUICKACK = 0`) so pending odd-segment delayed ACKs flush immediately at end-of-frame while kernel `pingpong = 1` restores 1:2 ACK decimation for multi-segment bulk video frames.

---

## 9. USB HID Report Descriptors & Input Report Layouts

Advertise **5 separate HID devices** inside `GET /info` → `hidDevices[]`, each with:
```text
{
  "uuid": "<stable device UUID>",
  "displayUUID": "e5f7a68d-7b0f-4305-984b-974f677a150b",   // include on ALL 5 HID devices
  "hidCountryCode": 0,                                    // include on ALL 5 HID devices
  "hidDescriptor": <raw USB HID 1.11 report descriptor bytes>,
  "hidProductID": <u16>,
  "hidVendorID": <u16>,
  "name": "<device name>"
}
```
All descriptors below are **100% byte-aligned, single-report USB HID 1.11 descriptors** (no Report ID prefix byte).

### 9.1 Multi-Touch Screen (4-Contact Capacitive Digitizer, 24-Byte Input Report)

- **UUID:** `9a2b3c4d-1111-4222-8333-000000000001` (`displayUUID` = main display UUID)
- **Logical range:** `X: 0..=800` (`0x20, 0x03` LE), `Y: 0..=480` (`0xE0, 0x01` LE)
- **Verbatim Descriptor Hex (275 bytes = 6 B header + 4 × 67 B Finger Logical Collection + 1 B End Collection):**

```hex
# Application Collection header (6 B):
05 0D 09 04 A1 01

# Repeat the following 67-byte Finger Logical Collection EXACTLY 4 TIMES (for slots 0..3):
05 0D 09 22 A1 02
  05 0D 09 38 15 00 25 7F 75 08 95 01 81 02
  09 33 15 00 25 01 75 01 95 01 81 02
  75 07 95 01 81 01
  05 01 09 30 15 00 26 20 03 75 10 95 01 81 02
  09 31 15 00 26 E0 01 75 10 95 01 81 02
C0

# Application Collection terminator (1 B):
C0
```

- **24-Byte Input Report Layout (4 × 6-byte finger records):**
  For each slot `i ∈ 0..4` at byte offset `i * 6`:
  - `byte[0]`: `TransducerIndex` = `i` (`0..=3`, or `1..=4` consistently; must stay stable while finger is down)
  - `byte[1]`: `Touch` = `0x01` if finger `i` is touching, `0x00` if lifted/inactive
  - `byte[2..4]`: `X` = `u16 LE` clamped to `0..=800`
  - `byte[4..6]`: `Y` = `u16 LE` clamped to `0..=480`

*(Single-touch fallback when `CPRX_HID_MT=0`: 5-byte report `[buttons: u8 (bit 0 = touch), X: u16 LE, Y: u16 LE]` using a 1-finger Digitizer descriptor.)*

### 9.2 Rotary Knob (4-Byte Input Report)

- **UUID:** `9a2b3c4d-1111-4222-8333-000000000002` (`displayUUID` = main display UUID)
- Exact 72-byte byte-aligned USB HID 1.11 descriptor (`X/Y` Logical Min `-127` (`0x81`), Max `+127` (`0x7F`), Rotary Usage = `Wheel` (`0x38`)):

```hex
05 01 09 08 A1 01
  05 09 09 01 15 00 25 01 75 01 95 01 81 02
  05 0C 0A 23 02 0A 24 02 95 02 81 02
  75 05 95 01 81 01
  05 01 09 01 A1 00
    09 30 09 31 15 81 25 7F 75 08 95 02 81 02
  C0
  09 38 15 81 25 7F 75 08 95 01 81 06
C0
```

- **4-Byte Input Report Layout:**
  - `byte[0]`: `bit 0` = Select (Button 1), `bit 1` = AC Home (`0x0223`), `bit 2` = AC Back (`0x0224`), `bits 3..7` = `0`
  - `byte[1]`: `X` nudge (`i8`: `-127..=+127` signed `dpad_x` forwarded directly)
  - `byte[2]`: `Y` nudge (`i8`: `-127..=+127` signed `dpad_y` forwarded directly)
  - `byte[3]`: `Wheel` relative detents (`i8`: `-127..=+127`; positive = clockwise / next item)

### 9.3 Dedicated AC Home / Menu Consumer Control (1-Byte Input Report)

- **UUID:** `9a2b3c4d-1111-4222-8333-000000000005`
- **Verbatim Descriptor Hex (28 bytes):**

```hex
05 0C 09 01 A1 01
  15 00 25 01 75 01 95 02
  0A 23 02 09 40 81 02
  75 06 95 01 81 01
C0
```

- **1-Byte Input Report Layout:** `bit 0` (`0x01`) = `AC Home` (`0x0223`), `bit 1` (`0x02`) = `Menu` (`0x0040`), `bits 2..7` = `0`. Release = `[0x00]`.
- **Minimum Pulse Width:** Hold press report for **`>= 100 ms`** before sending release `[0x00]` so iOS `backboardd` never coalesces a press+release arriving in the same Wi-Fi ACK burst.

### 9.4 Steering-Wheel Media Controls (Consumer Array, 1-Byte Input Report)

- **UUID:** `9a2b3c4d-1111-4222-8333-000000000003`
- **Verbatim Descriptor Hex (40 bytes):**

```hex
05 0C 09 01 A1 01
  15 00 25 06 05 0C
  0A 00 00 0A B0 00 0A B1 00 0A CD 00 0A B5 00 0A B6 00 0A 9E 02
  75 08 95 01 81 00
C0
```

- **1-Byte Input Report Values (Array index):** `0x00` = None (Release), `0x01` = Play (`0x00B0`), `0x02` = Pause (`0x00B1`), `0x03` = Play/Pause (`0x00CD`), `0x04` = Scan Next Track (`0x00B5`), `0x05` = Scan Previous Track (`0x00B6`), `0x06` = AC Navigation Guidance (`0x029E`). Always follow press with `[0x00]` release after `50–100 ms`.

### 9.5 Steering-Wheel Telephony Keypad (Telephony Array, 1-Byte Input Report)

- **UUID:** `9a2b3c4d-1111-4222-8333-000000000004`
- **Verbatim Descriptor Hex (57 bytes):**

```hex
05 0B 09 07 A1 01
  15 00 25 11 05 0B
  09 00 09 20 09 21 09 26 09 2F
  09 B0 09 B1 09 B2 09 B3 09 B4 09 B5 09 B6 09 B7 09 B8 09 B9 09 BA 09 BB
  05 07 09 2A
  75 08 95 01 81 00
C0
```

- **1-Byte Input Report Values (Array index):** `0x00` = Release, `0x01` = Hook Switch / Answer (`0x20`), `0x02` = Flash (`0x21`), `0x03` = Drop / Hangup (`0x26`), `0x04` = Phone Mute (`0x2F`), `0x05..0x0E` = Digits `0..9`, `0x0F` = `*`, `0x10` = `#`, `0x11` = Delete (`0x07/0x2A`). Always follow press with `[0x00]` release.

*(Note: Siri Voice Command can be triggered either via AirPlay `/command requestSiri` `ButtonDown (2)` -> `ButtonUp (3)` (preferred on CarPlay) or via Consumer Usage `0x00CF`.)*

---

## 10. Screen Video TCP Stream (H.264 AVCC → Annex-B)

iPhone connects as TCP client to the receiver's `dataPort` returned by Screen `SETUP` (`type = 110`).

### 10.1 128-Byte Binary Frame Header (Little-Endian)

Every Screen TCP message starts with an **unencrypted 128-byte header**:

| Offset | Size | Field | Type | Description |
|---:|---:|---|---|---|
| `0..4` | 4 | `bodySize` | `u32 LE` | Payload byte length immediately following the 128-byte header (hard cap: reject `> 4 MiB` = `4,194,304` B). **For ChaCha20-Poly1305 encrypted `VideoFrame` (`opcode == 0`), `bodySize` ALREADY INCLUDES the trailing 16-byte Poly1305 tag: read exactly `bodySize` bytes (`>= 16`), where ciphertext is `[0 .. bodySize - 16]` and tag is `[bodySize - 16 .. bodySize]`!** |
| `4` | 1 | `opcode` | `u8` | `0` = `VideoFrame` (H.264 AVCC slice/IDR), `1` = `VideoConfig` (AVCC `AVCDecoderConfigurationRecord` SPS+PPS), `2` = `KeepAlive`, `3` = `ForceKeyFrame`, `4` = `Ignore`, `5` = `KeepAliveWithBody` |
| `5..8` | 3 | `smallParam` | `[u8; 3]` | `smallParam[0]` = flags (`bit 0` ShowHUD, `bit 1` RespectTimestamps, `bit 2` Encrypted, `bit 3` UseFormatDescription, `bit 5` Suspended, `bit 6` ClearScreen, `bit 7` InterestingFrame); `[1..3]` reserved |
| `8..16` | 8 | `params[0]` | `u64 LE` | For `opcode == 0` (`VideoFrame`): presentation timestamp (`NTP u64`, 32.32 fixed-point) |
| `16..24` | 8 | `params[1]` | `2 × f32 LE` | For `opcode == 1` (`VideoConfig`): `(width, height)` in pixels as two IEEE-754 `f32 LE` |
| `24..128` | 104 | `params[2..15]` | `[u64; 13]` | Additional/reserved 64-bit parameter slots |

### 10.2 Stream Decryption (ChaCha20-Poly1305)

After Pair-Verify, **only `opcode == 0` (`VideoFrame`) payloads are encrypted** (headers and `opcode == 1` `VideoConfig` AVCC records are transmitted in plaintext!).
- **Key:** `DataStream-Output-Encryption-Key` derived with salt `"DataStream-Salt<streamConnectionID>"` (§7.4).
- **AAD:** The exact raw 128-byte header `[0..128]`.
- **Ciphertext + Tag:** Read `bodySize` bytes (`>= 16`): `[128 .. 128 + bodySize - 16]` (ciphertext) followed immediately by `[128 + bodySize - 16 .. 128 + bodySize]` (16-byte Poly1305 tag).
- **Nonce:** `[0, 0, 0, 0] || frame_counter.to_le_bytes()`, where `frame_counter: u64` starts at `0` on the Screen TCP connection and increments by `1` for each decrypted `VideoFrame` (`opcode == 0`).

### 10.3 AVCC → H.264 Annex-B Conversion & VPU Delivery

1. **On `opcode == 1` (`VideoConfig`):**
   Parse the standard ISO/IEC 14496-15 `AVCDecoderConfigurationRecord`:
   - `byte[0]` = `configurationVersion` (`1`)
   - `byte[1..4]` = `AVCProfileIndication`, `profile_compatibility`, `AVCLevelIndication`
   - `byte[4] & 0x03` = `lengthSizeMinusOne` → `nal_size_len = (byte[4] & 0x03) + 1` (typically `4`)
   - `byte[5] & 0x1F` = `numOfSequenceParameterSets`, followed by each `[sps_len: u16 BE][sps_bytes]`
   - Next byte = `numOfPictureParameterSets`, followed by each `[pps_len: u16 BE][pps_bytes]`
   - Cache all SPS and PPS NAL units in Annex-B form (`00 00 00 01 <SPS> 00 00 00 01 <PPS>`).
2. **On `opcode == 0` (`VideoFrame`):**
   - Decrypt payload in-place using ChaCha20-Poly1305.
   - Walk length-prefixed AVCC NAL units (`nal_len = read_be_uint(nal_size_len)` followed by `nal_len` bytes) and replace each length prefix with the 4-byte Annex-B start code `00 00 00 01`.
   - Whenever any NAL in the frame is an IDR slice (`(nal_hdr & 0x1F) == 5`), OR on the very first frame after opening/reconnecting the VPU stream socket, **prepend the cached Annex-B `SPS + PPS` bytes** before the frame's NAL units.
   - Write `[frame_len: u32 LE][Annex-B bytes]` directly to `--vpu-sock` (see `IPC_V1.md §2`; touch input uses 0 ms direct passthrough with zero video-frame PLL).
3. **Socket Tuning:**
   - Set `IP_TOS = 0x80` (`IPV6_TCLASS = 0x80`, **WMM `AC_VI`**).
   - Leave `SO_RCVBUF` **unlocked** by default so Linux TCP Dynamic Right-Sizing scales smoothly under 2.4 GHz burstiness (`CPRX_SCREEN_RCVBUF` overrides only when explicitly set `> 0`).
   - Perform a one-shot trailing-ACK flush (`TCP_QUICKACK = 1` immediately followed by `TCP_QUICKACK = 0`) once per completed video frame (plus config/keepalive messages): `val = 1` flushes any pending odd-segment delayed ACK at end-of-frame (preventing 40 ms `TCP_DELACK_MIN` stalls against peer TLP), while `val = 0` immediately restores kernel `pingpong = 1` so multi-segment bulk video frames keep 1:2 ACK decimation instead of flooding half-duplex wireless links with 1:1 standalone ACKs.

---

## 11. RTP Audio Streams, GPL-3.0 Codecs, Spoken Nav Classification, L/R Split & ALSA Mixer

### 11.1 RTP Packet Format, Payload Types & ChaCha20-Poly1305 Encryption

All CarPlay audio streams (`MainAudio 100`, `AltAudio 101`, `MainHighAudio 102`, plus duplex uplink mic on `MainAudio 100`) run over **UDP**.

```text
+-----------------------+--------------------------+------------------+--------------------+
| RTP Header (12 B, BE) | Ciphertext (N bytes)     | Poly1305 Tag(16B)| Nonce Counter(8B LE)|
+-----------------------+--------------------------+------------------+--------------------+
```

**12-Byte RTP Header (RFC 3550, Big-Endian):**
- `byte[0]`: `V=2` (bits 7..6), `P` (bit 5), `X` (bit 4), `CC` (bits 3..0) → `0x80`
- `byte[1]`: `M` marker (bit 7), `PT` payload type (bits 6..0) = **AirPlay `StreamType`**:
  - `96` (`0x60`) = `GeneralAudio`
  - `100` (`0x64`) = `MainAudio` (also used on uplink microphone TX packets!)
  - `101` (`0x65`) = `AltAudio`
  - `102` (`0x66`) = `MainHighAudio`
- `byte[2..4]`: `sequence_number` (`u16 BE`, increments by `1` per packet)
- `byte[4..8]`: `timestamp` (`u32 BE`, monotonic sample count per channel at stream sample rate)
- `byte[8..12]`: `ssrc` (`u32 BE`; `0` on uplink mic TX)

**ChaCha20-Poly1305 Wire Rules (HAP Encrypted Audio):**
- **Minimum packet length:** `12 + 16 + 8 = 36` bytes.
- **AAD (8 bytes):** Bytes **`[4..12]`** of the RTP header (`timestamp || ssrc`, **NOT** bytes `0..4`!).
- **Nonce (12 bytes):** `[0x00, 0x00, 0x00, 0x00] || packet[len-8 .. len]` (the trailing 8-byte little-endian nonce transmitted explicitly inside every UDP datagram so packet loss/reordering never desynchronizes decryption!).
- **Tag (16 bytes):** `packet[len-24 .. len-8]`.
- **Key:**
  - Downlink (iOS → Head Unit): `DataStream-Output-Encryption-Key` (salt `"DataStream-Salt<streamConnectionID>"`).
  - Uplink Mic (Head Unit → iOS): `DataStream-Input-Encryption-Key` (salt `"DataStream-Salt<streamConnectionID>"`), appending the 16-byte tag and monotonic 8-byte LE nonce counter.

**Exact RTP Payload Packetization per GPL-3.0 Codec:**

| Codec | RTP Payload Framing (Post-Decryption) | Frame Size & Timestamp Step | Notes |
|---|---|---|---|
| **L16 PCM** (RFC 3551) | Raw interleaved signed **16-bit BIG-ENDIAN** PCM samples (`L_be, R_be, ...` or mono `S_be, ...`). Zero framing header. | Downlink: `payload_bytes / (2 * channels)` frames. Uplink TX: pack up to **`352` frames/packet** (`704` B mono). | **CRITICAL:** Byte-swap (`swap_bytes()` / ARMv7 NEON `vrev16q_u8`) between wire BE and ARMv7 LE ALSA `S16_LE`! |
| **Opus** (RFC 6716, Pure-Rust BSD-3-Clause `opus-pure`) | **1 raw Opus packet per RTP datagram** (direct TOC byte + payload; no extra wrapper header). | `20 ms` (`spf = 320` @ 16 kHz, `480` @ 24 kHz, `960` @ 48 kHz; downlink always decodes natively at `48,000 Hz` via Opus's built-in SILK/CELT resampler). | Supports native 48 kHz PLC on lost packets (`decode(None, ...)`). Preferred by iOS 15–26 for `AltAudio`, Siri duplex, Telephony, Alerts! |
| **AAC-LC** (ISO 14496-3, MPL-2.0 `symphonia-codec-aac`) | **Raw AAC-LC Access Unit (`Transport::Raw`)** OR **RFC 3640 `AAC-hbr` AU-header framed** RTP payload (**NO ADTS header**) | `1024` frames/packet (`44.1 kHz` or `48 kHz` stereo). | Configure decoder out-of-band with 2-byte ISO 14496-3 `AudioSpecificConfig`: **`[0x11, 0x90]`** for 48 kHz stereo, **`[0x12, 0x10]`** for 44.1 kHz stereo. `MainHighAudio (102)` binds UDP `controlPort`, runs a bounded `16`-slot / `100 ms` sequence reorder buffer, sends AirPlay RTCP Retransmit Requests (`PT = 0xD5`: `[0x80, 0xD5, 0x00, 0x01, first_seq_be, count_be]`) to `peer_control_port` (or peer-IP-verified `controlPort` sender learned from `0xD4`/`0xD6` when `SETUP` omits `controlPort`) with 1 bounded `30 ms` retry, recovers RTCP Retransmit Responses (`PT = 0xD6`: 4-byte outer header `[0x80, 0xD6, len_words_be]` + encapsulated encrypted RTP packet `[0x00, 0x00, seq_be, ts_be, ssrc_be, ciphertext, tag16, nonce8_le]`; iOS zeroes `inner[0..2]` while preserving `AAD = inner[4..12]` and standard `[0x80, <PT>]` inner headers are also accepted), and conceals `1..=3` unrecovered packets with a `64`-sample smooth fade-out so RF loss never drains the ring. |

**Uplink Microphone (`MainAudio 100` with `input == true`):**
- Capture from ALSA `hw:0,0` (`48 kHz` stereo → mono downsample to negotiated `16 kHz` or `24 kHz`), encode to **Opus** (preferred) or **L16 BE PCM**, encrypt with `DataStream-Input-Encryption-Key`, set RTP `PT = 100` (`0x64`), and transmit over UDP to iPhone's `dataPort`.
- **Bounded Mic TX Buffer:** Set `SO_SNDBUF = 32768` (`32 KiB`, overridable via `CPRX_MIC_TX_SNDBUF`) and `IP_TOS`/`IPV6_TCLASS = 0x00` (**WMM `AC_BE`**).
- **Real-Time Stale-Packet Drop:** Drop any queued uplink mic PCM/encoded packet older than **`160 ms`** rather than letting stale speech accumulate during temporary Wi-Fi retries.

### 11.2 Spoken Navigation / Alert `AltAudioState` Classification (CRITICAL!)

On real iOS CarPlay (iOS 17–26, Apple Maps / Google Maps / Waze), spoken turn-by-turn navigation prompts do **NOT** always use `StreamType::AltAudio (101)`. Depending on whether music is playing and which navigation app is active, iOS delivers spoken prompts in any of **three** wire patterns:

1. **`StreamType::AltAudio` (`101`):** Used primarily when `MainHighAudio` (`102`) music is concurrently playing; iOS also sends `duckAudio` before and `unduckAudio` after.
2. **`StreamType::MainAudio` (`100`) with `audioType == "alert"`:** Used for alert chimes and some map apps.
3. **`StreamType::MainAudio` (`100`) with `audioType == "default"` and `input == false` (output-only):** Used by Apple Maps when music is paused/stopped! (Siri uses `speechRecognition` with `input == true`; Phone calls use `telephony` with `input == true`.)

Therefore, the receiver MUST compute `is_spoken_nav_prompt` as follows:
- Classify an open audio stream as `is_alt_prompt = true` if and only if:
  - `stream_type == 101` (`AltAudio`), **OR**
  - `stream_type == 100` (`MainAudio`) AND `input == false` AND `audio_type ∈ { "alert", "default" }`.
- Track two boolean sources:
  1. `live_alt_stream`: true while any `is_alt_prompt` stream is open AND actively receiving PCM frames (cleared on `TEARDOWN`, `PAUSE`, or **`2.5 s`** of zero incoming RTP audio frames).
  2. `duck_active`: set true on incoming AirPlay `duckAudio` (when `db_to_linear(volume_db) < 0.99`), cleared on `unduckAudio`, session disconnect, OR a **`25.0 s`** safety watchdog if iOS drops an `unduckAudio`.
- **Preemption Rule (CRITICAL):** If a **Siri (`speechRecognition`)** or **Phone Call (`telephony`)** stream is active (or `modes.speech` / `modes.phone_call` is active), suppress `AltAudioState` to `false`, purge buffered `Media` PCM (and drop stale ALSA DMA when `AltPrompt` is empty), and drop trailing pre-`TEARDOWN` `Media` RTP packets so the vehicle audio path switches cleanly to `Siri` or `PhoneCall` instead of `Navigation` or trailing music!
- **Edge Emission:** Compute `effective_alt = !siri_or_call_active && (live_alt_stream || duck_active)`. Whenever `effective_alt` changes, immediately emit `ContinuityEvent::AltAudioState { active: effective_alt }` on `control.sock` so the host UI / vehicle amplifier can switch to independent Navigation volume.

### 11.3 Shared 48 kHz Stereo ALSA Mixer & External-Amplifier L/R Navigation Channel Split

All active downlink CarPlay streams (`MainHighAudio`, `MainAudio`, `AltAudio`) resample to **48,000 Hz, 16-bit signed LE (`S16_LE`), 2-channel stereo** (with Opus streams decoded natively at `48,000 Hz` to eliminate linear upsampling aliasing) and mix inside a single real-time ALSA playback thread writing to `hw:0,0` (`10 ms` / `480`-frame periods, `6` periods = `60 ms` hardware DMA ring with `20 ms` `start_threshold`, `SCHED_FIFO` prio `50` with `nice -15` fallback, opening `hw:0,0` lazily when audio is live and releasing cleanly on silence/disconnect if shared). The `Media` lane uses a **`2,000 ms` (`96,000`-frame)** ring buffer to absorb `MainHighAudio (102)` `JBL = 1000 ms` `420–450 ms` burst/quiet sawtooths with `1,000 ms` headroom and zero trims, prefilling **`550 ms` (`26,400` frames)** (`600 ms` steady target, wide `±250 ms` bit-exact deadband `350..850 ms`) for `stream_type = 102` and **`70 ms` (`3,360` frames)** (`100 ms` steady target, `±40 ms` deadband `60..140 ms`) for `stream_type = 100`, with slow EMA-smoothed (`tau ≈ 5 s`) proportional clock-drift tracking capped at inaudible `±1,000 ppm` (`±0.10%`) so `420 ms` bursts stay bit-exact `1.0000×` (`drift_ppm = 0`) while genuine multi-minute crystal drift corrects smoothly. `AltPrompt` (navigation/alerts) bypasses drift control, stays bounded at **`400 ms` (`19,200` frames)**, and applies an **`80 ms` (`3,840`-frame)** jitter prefill (matching iOS negotiated `80 ms` `latency_ms` so `50–80 ms` 2.4 GHz Wi-Fi jitter bursts produce `alt_underruns = 0`), force-priming short `< 80 ms` chimes immediately on stream close or after `80 ms` quiet while tracking mid-stream `alt_underruns`. `Voice` (Siri/telephony) stays at **`0 ms`** prefill for snappy full-duplex latency. Resolved ALSA parameters and scheduler policy are logged once per open (`ALSA_PLAYBACK_OPEN`), `Media`/`AltPrompt` ring depth/drift/underruns/alt_underruns/trims/`alt_max_ms` emit rate-limited `AUDIO_RING_STATS` (plus `CARPLAY_CLOSE_AUDIO` with `rtp_ooo`/`rtp_lost`/`rtp_rtx_tx`/`rtp_rtx_ok` and `alt_underruns` for `AltPrompt`, and `SESSION_DISCONNECTED` summary), `CARPLAY_AUDIO_DUCK` records `hw_split_bypass=<bool>`, and `EPIPE`/`ESTRPIPE` XRUN recoveries are counted atomically (`alsa_xruns`) with rate-limited `ALSA_PLAYBACK_XRUN` error reporting.

**Media Ducking, Head-Unit Media Mute & Software Nav Gain:**
- Apply smooth linear gain ramp (over `duckAudio.durationMs`, clamped `10..2000 ms`) to `media` streams on `duckAudio`/`unduckAudio`. Emit `CARPLAY_AUDIO_DUCK` (`volume_db`, `duration_ms`, `hw_split_bypass`, `media_muted`), `CARPLAY_AUDIO_UNDUCK` (wire `volume_db`/`duration_ms`/`media_muted` plus `reason=alt_grace|watchdog` on automatic post-prompt/watchdog unducks), and `CARPLAY_ALT_AUDIO_STATE` (`active`, `wait_ms` on `true`).
- Apply smooth `20 ms` (`960` frames @ 48 kHz) head-unit entertainment mute ramp (`ContinuityCommand::SetMediaMuted { muted }`) strictly to the `Media` lane (settling immediately when `Media` is idle and persisting across session disconnects) while keeping `AltPrompt` and `Voice` completely untouched so muted music never enters `hw:0,0` during navigation prompts on either external-amp split or shared-DAC vehicles.
- Apply independent `nav_gain_db` (`-24.0..=+12.0 dB`, from `ContinuityCommand::SetNavGain`) strictly to `is_alt_prompt` streams (`gain_linear = 10^(nav_gain_db / 20)`).
- **Single-Duck External-Amplifier Hardware Split:** When external L/R channel split is active (`nav_split == true && !siri_or_call && (want_split || split_alpha > 0.0)`), the external amplifier applies its own hardware duck to Ch 1 (Right, Media). `cprxd` therefore still tracks `duck_active` / `duck_target` for `AltAudioState` / `want_split` edge detection and still honors deep/full-mute ducks (`duck_target <= 0.01`, i.e. `<= -40 dB` such as `-144 dB`) as well as head-unit `SetMediaMuted`, while bypassing polite software ducks (`> -40 dB`, e.g. `-14 dB`) so unmuted Ch 1 Right plays at unity `1.0` with zero double-ducking and zero post-unduck gain dip. When `nav_split == false`, software ducking remains 100% unchanged.

**Optional External-Amplifier Driver-Side L/R Channel Split (`--nav-split` / `CPRX_NAV_SPLIT`, default `false`, dynamically overridable via IPC `set_nav_split { enabled, hold }`):**
- On vehicles whose external amplifier boosts Ch 0 (Left) to navigation prompt gain and routes Ch 1 (Right) at media gain during `AltAudioState(true)`:
  - Drive `want_split = enabled && !siri_or_call && (effective_alt_raw || hold)` (where `effective_alt_raw = live_alt_stream || duck_active`).
  - **Zero-Surge 20 ms Pre-Split + ALSA DMA Drain Gate:** On rising `effective_alt_raw` (`false -> true`), `cprxd` first clears `Media` off Ch 0 Left over **`20 ms`** (`split_alpha: 0.0 -> 1.0`, holding any immediately prefilled `AltPrompt` behind the ramp, or snapping `split_alpha = 1.0` immediately when `Media` is idle or settled muted at `0.0`), and then waits for any previously written unsplit/unmuted `Media` periods still queued inside ALSA's kernel DMA ring (~`60 ms` nominal `hw:0,0` buffer, measured from `SNDRV_PCM_IOCTL_DELAY` and bounded `<= 100 ms`; `0 ms` when idle or muted longer than the DMA buffer) to finish draining out the analog DAC pin **before** emitting `AltAudioState { active: true }`. `cprxd` tracks `AltPrompt` frames in the same ALSA DMA FIFO so `live_alt_stream` remains active until the final `AltPrompt` frame exits the DAC (preventing short `<= dma_drain_ms` chimes without `duckAudio` from aborting `DrainingDma` or dropping `AltAudioState` prematurely; cleared immediately on ALSA `DROP`/close/XRUN/preemption/session reset). Because `AltPrompt` streams behind pre-split `Media` in the exact same DMA FIFO, this eliminates pre-split music bursts (both muted and unmuted) while clipping `0 ms` of the navigation voice. On non-split vehicles while `SetMediaMuted { muted: true }` is active, the same mute-ramp + pre-mute DMA drain gate prevents unmuting the shared DAC while freshly pre-mute music is still draining.
  - **Post-Prompt Hold (`hold = true`):** Keeps `split_alpha == 1.0` after `AltPrompt` / `duckAudio` ends so the host can keep the external amplifier's Nav interrupt open during a Volume HUD hold without Music bleeding onto Ch 0 Left; releasing `hold = false` smoothly ramps `split_alpha: 1.0 -> 0.0` over `20 ms` back to pure stereo.
  - At `split_alpha == 0.0` (normal unmuted music playback, or when `enabled == false` while unmuted or already muted longer than the ALSA DMA buffer): **100% pure stereo** (`out_L = media_L`, `out_R = media_R`) with immediate `AltAudioState(true)` emission.
  - At `split_alpha == 1.0` (active split): route spoken navigation strictly to **Ch 0 Left** and sum media mono strictly to **Ch 1 Right**:
    - `media_mono = 0.5 * (media_L + media_R)`
    - `out_L = media_L * (1 - split_alpha) + nav_mono` (`== nav_mono` at `split_alpha = 1.0`)
    - `out_R = 0.5 * split_alpha * media_L + (1 - 0.5 * split_alpha) * media_R` (`== media_mono` at `split_alpha = 1.0`)
  - Clamp outputs cleanly to `[-32768, 32767]` (`i16`).

---

## 12. Timing Synchronization (Apple RTCP TimeSync / NTP)

After Initial `SETUP` returns `timingPort`, the receiver runs an NTP-style UDP timing client against `<iphone_ip>:<iphone_timingPort>` bound on the receiver's local `timingPort`.

### 12.1 32-Byte Binary Packet Layout (Big-Endian)

| Offset | Size | Field | Type | Value |
|---:|---:|---|---|---|
| `0` | 1 | `V_P_M` | `u8` | `0x80` (`V=2`, `P=0`, `M=0`) |
| `1` | 1 | `PT` | `u8` | `0xD2` (`210`) = TimeSync Request; `0xD3` (`211`) = TimeSync Response |
| `2..4` | 2 | `Length` | `u16 BE` | `0x0007` (`(32 / 4) - 1 = 7`) |
| `4..8` | 4 | `RTP_TS` | `u32 BE` | `0x00000000` (ignored by Apple) |
| `8..16` | 8 | `ntp_orig` | `u64 BE` | `0` in `0xD2` request; echoed client `t1` (copied from request `24..32`) in `0xD3` response |
| `16..24` | 8 | `ntp_recv` | `u64 BE` | `0` in `0xD2` request; server receive timestamp `t2` in `0xD3` response |
| `24..32` | 8 | `ntp_xmit` | `u64 BE` | Client transmit timestamp `t1` in `0xD2` request; server transmit timestamp `t3` in `0xD3` response |

**32.32 Fixed-Point NTP Conversion (`CLOCK_MONOTONIC`):**
- `secs = nanos / 1_000_000_000`, `frac = ((nanos % 1_000_000_000) << 32) / 1_000_000_000`
- `ntp_u64 = ((secs as u64) << 32) | (frac as u64)`

### 12.2 Sync Cadence, RTT Outlier Rejection & Watchdog

- **Lock Burst:** Send `5` probes spaced `40 ms` apart (`TIMESYNC_DEFAULT_LOCK_BURST_PROBES = 5`, `TIMESYNC_DEFAULT_LOCK_BURST_MS = 40`) to achieve fast initial clock lock.
- **Startup & Transition Boosts:** Probe every `80 ms` during the `4 s` startup window (`CPRX_TIMESYNC_STARTUP_MS = 80`) and during `3 s` keep-awake boosts triggered on Screen open, interactive touch/knob input, or speech activation (`CPRX_TIMESYNC_BOOST_MS = 80`).
- **Active Screen & Duplex Speech:** Probe every `120 ms` while `MainScreen` is owned by the Controller (`CPRX_TIMESYNC_SCREEN_MS = 120`) or while duplex speech/telephony is active (`TIMESYNC_DEFAULT_SPEECH_MS = 120`).
- **Idle Steady State:** Probe every `500 ms` (`CPRX_TIMESYNC_STEADY_MS = 500`) when neither screen nor speech is active and no boost is armed.
- **Unacknowledged Probe Backoff:** Automatically back off to `250 ms` when `1` consecutive `0xD2` probe is unacknowledged and `500 ms` when `>= 2` consecutive probes are unacknowledged, resuming full cadence immediately on receipt of a valid `0xD3` reply.
- **Offset & RTT Calculation:** Upon receiving `0xD3` at local monotonic time `t4`:
  - `rtt_ns = (t4 - t1) - (t3 - t2)`
  - `offset_ns = ((t2 - t1) + (t3 - t4)) / 2`
- **Outlier Rejection:** Reject samples whose `rtt_ns` exceeds `max(2 × min_rtt_ns, 4 ms)` or `> 25 ms` once locked so 2.4 GHz Wi-Fi contention spikes never pull the media clock off phase; smooth accepted offsets with a `1/8` (`0.125`) EWMA filter (`offset += (sample.offset - offset) / 8`).
- **Keepalive & Stall Policy:** If no `0xD3` response arrives for **`12,000 ms`**, log a diagnostic stall notice and relax probe cadence to **`2,000 ms`** (`TIMESYNC_DEFAULT_STALLED_MS = 2_000`) without tearing down the session while RTSP Control, `keepAlivePort`, Screen TCP, or Reverse Event channels remain active. Only declare `timesync_timeout` teardown if **both** TimeSync has been silent for **`>= 30,000 ms`** AND no other session channel observed peer activity within the preceding **`25,000 ms`**.

---

## 13. Wire Test Vectors

All test vectors below are deterministic and SHOULD be codified as unit tests in `cprxd`.

### Vector 1: 802.11 Apple Wireless CarPlay Vendor IE (`00:A0:40`)
- **Input:** `name="CarPlay"`, `manufacturer="cprxd"`, `model="cprxd"`, `bt_mac=02:11:22:33:44:55`, `wifi_mac=02:11:22:33:44:56`, `oui=02:11:22`.
- **Expected Header (first 10 bytes):** `DD 37 00 A0 40 00 00 02 00 22`
- **Expected Tail (last 16 bytes):** `06 06 02 11 22 33 44 55 07 06 02 11 22 33 44 56`
- **Total length:** `57` bytes (`0x37 + 2`).

### Vector 2: iAP2 Link Packet Header & Two's-Complement Checksum
- **Input Header (bytes 0..8):** `FF 5A 00 1A 80 2B 00 00` (`len=26`, `ctrl=SYN`, `seq=0x2B`, `ack=0`, `session_id=0`)
- **Sum mod 256:** `(0xFF + 0x5A + 0x00 + 0x1A + 0x80 + 0x2B + 0x00 + 0x00) & 0xFF = 0x1E`
- **Expected Byte 8 (`HeaderChecksum`):** `(0x00 - 0x1E) & 0xFF = 0xE2`
- **Full 9-byte Header:** `FF 5A 00 1A 80 2B 00 00 E2` (sum of all 9 bytes mod 256 = `0x00`).

### Vector 3: iAP2 Control Session `LocationInformation` (`0xFFFB`) Framing
- **Input NMEA:** `"$GPHDT,180.5,T*39\r\n"` (19 ASCII bytes + NUL terminator = 20 bytes; XOR over `"GPHDT,180.5,T"` = `0x39`)
- **TLV Param (`ParamID=0x0000`):** `ParamLength = 4 + 20 = 24 (0x0018)` → `00 18 00 00 <19 ASCII bytes> 00`
- **CSM Header (`MessageID=0xFFFB`):** `MessageLength = 6 + 24 = 30 (0x001E)` → `40 40 00 1E FF FB`
- **Total CSM payload:** 30 bytes starting with `40 40 00 1E FF FB 00 18 00 00 24 47 50 48 44 54 ... 2A 33 39 0D 0A 00`.

### Vector 4: HAP TLV8 Multi-Chunk Fragmentation
- **Input:** Tag `0x03` (`PublicKey`), Value = 384 bytes (`[0xAB; 384]`).
- **Expected Wire Bytes (388 bytes total):**
  - Chunk 1 (257 bytes): `[0x03, 0xFF, 0xAB × 255]`
  - Chunk 2 (131 bytes): `[0x03, 0x81, 0xAB × 129]`
- Decoding concatenates consecutive `0x03` items back into the exact 384-byte buffer.

### Vector 5: HAP Pair-Verify & Stream HKDF-SHA-512 Key Derivation
- **Parameters:** `shared_secret = [0x42; 32]`, `streamConnectionID = 12345`.
- **Control Server Read Key (decrypting iPhone → Acc):**
  - `HKDF-SHA-512(ikm=[0x42; 32], salt=b"Control-Salt", info=b"Control-Write-Encryption-Key", len=32)`
  - Expected Hex: `f8ecb70d25a656211a68a7988f2681b819d4e0577ce9963c6639a1bb33184354`
- **Control Server Write Key (encrypting Acc → iPhone):**
  - `HKDF-SHA-512(ikm=[0x42; 32], salt=b"Control-Salt", info=b"Control-Read-Encryption-Key", len=32)`
  - Expected Hex: `6e179f6289903e7e8cfa9e2361e10c69995fa26aae217d9427c916a6b3a1d216`
- **DataStream Decrypt Key (Screen / Audio RX):**
  - `HKDF-SHA-512(ikm=[0x42; 32], salt=b"DataStream-Salt12345", info=b"DataStream-Output-Encryption-Key", len=32)`
  - Expected Hex: `3cf81908b0f131f9e19254d99db0599dff2d77dd6b4b2e492d96b4041a48083c`
- **DataStream Encrypt Key (Mic TX):**
  - `HKDF-SHA-512(ikm=[0x42; 32], salt=b"DataStream-Salt12345", info=b"DataStream-Input-Encryption-Key", len=32)`
  - Expected Hex: `c814abe62e02d92adf4719ea7d61cdfa1f0a13f3d41f37ad894c7c0ef983db70`
- **HAP TCP Record Frame (`len = 5`, plaintext = `b"hello"`, counter = `0`):**
  - `AAD = [0x05, 0x00]`
  - `Nonce = [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]`
  - Wire bytes = `[0x05, 0x00] || ChaCha20Poly1305.seal(key, nonce, aad, b"hello")` (23 bytes total).

### Vector 6: Screen TCP 128-Byte Header + AVCC → Annex-B
- **Header:** `bodySize = 26` (`1A 00 00 00`, 10 B ciphertext + 16 B Poly1305 tag inclusive), `opcode = 0x00` (`VideoFrame`), `smallParam = [0x04, 0x00, 0x00]` (`Encrypted`), `params[0] = NTP u64 LE`, remaining 112 bytes zeroed.
- **Encrypted Wire Bytes:** `128 B header + 26 B body (10 B ciphertext + 16 B Poly1305 tag) = 154 B`.
- **Decrypted AVCC (`nal_size_len = 4`):** `00 00 00 06 65 88 84 01 02 03` (IDR NAL type `0x65 & 0x1F == 5`).
- **Expected VPU Output Frame:**
  `[u32_le total_len] [00 00 00 01 <cached SPS>] [00 00 00 01 <cached PPS>] [00 00 00 01 65 88 84 01 02 03]`.

### Vector 7: RTP ChaCha20-Poly1305 Header AAD & Nonce Layout
- **RTP Header (12 B, `MainAudio 100`):** `80 E4 00 01 00 00 03 C0 12 34 56 78` (`V=2, M=1, PT=100=0x64, seq=1, ts=960, ssrc=0x12345678`).
- **AAD (8 B = `hdr[4..12]`):** `00 00 03 C0 12 34 56 78`.
- **Counter `0` Trailing Nonce (8 B LE):** `00 00 00 00 00 00 00 00` → 12-byte RFC 8439 nonce = `[0x00; 12]`.
- **Wire Packet Layout:** `hdr[0..12] || ciphertext[0..N] || tag[0..16] || nonce_le[0..8]` (`N + 36` bytes total).
- **L16 PCM Sample Endianness Check:** Stereo frame `L = +0x1234, R = -1 (0xFFFF)` encodes on wire as `12 34 FF FF` (Big-Endian).

### Vector 8: RTCP TimeSync Request (`0xD2`)
- **Input:** `t1 = 0x0000000A_80000000` (`10.5 s` monotonic, placed in `ntp_xmit` bytes `24..32`).
- **Exact 32-Byte UDP Datagram:**
  `80 D2 00 07 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 0A 80 00 00 00`
