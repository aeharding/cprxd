// SPDX-License-Identifier: GPL-3.0-or-later
//! Head-unit-agnostic `v=1` Control & Metadata NDJSON IPC server (`docs/IPC_V1.md` §3).
//!
//! `cprxd` binds Unix `SOCK_STREAM` at `/run/cprxd/control.sock` (`0660`, symlink-safe unlink,
//! parent run directory `0750`) and serves up to 4 concurrent clients (e.g. primary head-unit UI
//! + one-shot diagnostic/management CLI tools).

use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const CONTINUITY_API_VERSION: u16 = 1;
pub const MAX_IPC_LINE_BYTES: usize = 16 * 1024;
pub const MAX_REQUEST_UI_URL_BYTES: usize = 256;
pub const MAX_OEM_ICON_LABEL_BYTES: usize = 64;
pub const MAX_OEM_ICONS_PER_CMD: usize = 8;
pub const MAX_CONTROL_CLIENTS: usize = 4;
pub const MIN_NAV_GAIN_DB: f32 = -24.0;
pub const MAX_NAV_GAIN_DB: f32 = 12.0;

#[derive(Debug, Clone, PartialEq)]
pub struct ContinuityEnvelope {
    pub v: u16,
    pub ts_ms: u64,
    pub body: ContinuityMessage,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ContinuityMessage {
    Command(ContinuityCommand),
    Event(ContinuityEvent),
}

#[derive(Serialize)]
struct OutboundEventWire<'a> {
    v: u16,
    ts_ms: u64,
    event: &'a ContinuityEvent,
}

#[derive(Deserialize)]
struct InboundCommandWire {
    v: u16,
    ts_ms: u64,
    cmd: ContinuityCommand,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Entity {
    Controller,
    Accessory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ModeTransferType {
    Take,
    Borrow,
    Unborrow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ResourceConstraint {
    Anytime,
    UserInitiated,
    Never,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum BorrowReason {
    ReverseCamera,
    PhoneCall,
    Speech,
    NavPrompt,
    TransientUi,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum SpeechMode {
    Speaking,
    Recognizing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SpeechState {
    pub entity: Entity,
    pub mode: SpeechMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub struct ResourceTransfer {
    pub transfer: ModeTransferType,
    pub entity: Entity,
    pub reason: Option<BorrowReason>,
    pub take_constraint: Option<ResourceConstraint>,
    pub borrow_constraint: Option<ResourceConstraint>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct ModeChangeRequest {
    pub screen: Option<ResourceTransfer>,
    pub main_audio: Option<ResourceTransfer>,
    pub turn_by_turn: Option<Option<Entity>>,
    pub phone_call: Option<Option<Entity>>,
    pub speech: Option<Option<SpeechState>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ModeStateSnapshot {
    pub carplay_connected: bool,
    pub screen_owner: Entity,
    pub screen_permanent_owner: Entity,
    pub screen_borrowed: bool,
    pub main_audio_owner: Entity,
    pub main_audio_permanent_owner: Entity,
    pub main_audio_borrowed: bool,
    pub turn_by_turn: Option<Entity>,
    pub phone_call: Option<Entity>,
    pub speech: Option<SpeechState>,
    pub reverse_active: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum CarPlayHidAction {
    AcHomePulse,
    AcBack { pressed: bool },
    SiriVoicePulse,
    PlayPausePulse,
    NextTrackPulse,
    PrevTrackPulse,
    CallAnswerPulse,
    CallHangupPulse,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct OemIconDescriptor {
    pub width_px: u16,
    pub height_px: u16,
    pub prerendered: bool,
    pub byte_len: usize,
    pub path: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum GnssFixQuality {
    Invalid,
    GpsFix,
    DgpsFix,
    DeadReckoning,
}

#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
pub struct GnssFix {
    pub timestamp_utc_ms: u64,
    pub latitude_deg: f64,
    pub longitude_deg: f64,
    pub altitude_m: f32,
    pub geoid_separation_m: f32,
    pub speed_kph: f32,
    pub heading_deg: f32,
    pub satellites: u8,
    pub hdop: f32,
    pub fix_quality: GnssFixQuality,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct NmeaSentenceMask {
    pub gpgga: bool,
    pub gprmc: bool,
    pub gpvtg: bool,
    pub gphdt: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(Deserialize))]
#[serde(rename_all = "snake_case")]
pub enum CarPlayRouteState {
    NotSet,
    Active,
    Rerouting,
    Arrived,
    #[allow(dead_code)]
    Paused,
    #[allow(dead_code)]
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(Deserialize))]
#[serde(rename_all = "snake_case")]
pub enum DistanceUnits {
    Kilometers,
    Miles,
    Meters,
    Yards,
    Feet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(Deserialize))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CarPlayManeuverType {
    NoTurn,
    Straight,
    SlightLeft,
    Left,
    SharpLeft,
    SlightRight,
    Right,
    SharpRight,
    UTurnLeft,
    UTurnRight,
    RoundaboutExit {
        exit_number: u8,
    },
    #[allow(dead_code)]
    MergeLeft,
    MergeRight,
    KeepLeft,
    KeepRight,
    OffRampLeft,
    OffRampRight,
    Arrive,
    ArriveLeft,
    ArriveRight,
    #[allow(dead_code)]
    OffRoute,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(Deserialize))]
pub struct CarPlayRouteGuidance {
    pub route_state: CarPlayRouteState,
    pub maneuver: CarPlayManeuverType,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distance_to_maneuver_m: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distance_units: Option<DistanceUnits>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub road_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_road_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speed_limit_kph: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eta_seconds: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distance_display: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maneuver_state: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub driving_side_left: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub junction_type: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub junction_exit_angle_deg: Option<i16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maneuver_raw_code: Option<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CallStatus {
    #[default]
    Idle,
    Dialing,
    Incoming,
    Active,
    Holding,
    Disconnecting,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CallDirection {
    Incoming,
    Outgoing,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CarPlayCallState {
    pub status: CallStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub call_uuid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub started_mono_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direction: Option<CallDirection>,
    pub muted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum HidInputMode {
    #[default]
    Default = 0,
    Character = 1,
    Scrolling = 2,
    ScrollingWithCharacters = 3,
    DialPad = 4,
}

/// Originating protocol source of a normalized phone-time observation (`docs/IPC_V1.md` §3.4).
/// Each transport is reported independently — `cprxd` never silently picks a winner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
#[allow(dead_code)]
pub enum TimeObservationSource {
    Iap2DeviceTime,
    AirplayTimesync,
}

/// Valid normalized phone-time sample cached per source until updated or invalidated on teardown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub struct PhoneTimeSample {
    pub source: TimeObservationSource,
    /// `CLOCK_MONOTONIC` milliseconds at wire RX (immune to `CLOCK_REALTIME` steps).
    pub observed_mono_ms: u64,
    /// Signed Unix epoch milliseconds (`1970-01-01T00:00:00Z`; no opinionated date bounds).
    pub utc_ms: i64,
    /// Total effective local-minus-UTC offset in minutes (including DST when active).
    pub utc_offset_min: Option<i16>,
    /// Optional DST component in minutes (e.g. `0` or `60`).
    pub dst_offset_min: Option<i16>,
    /// Optional estimated half-width uncertainty in milliseconds.
    pub uncertainty_ms: Option<u32>,
}

impl PhoneTimeSample {
    pub fn to_event(self) -> ContinuityEvent {
        ContinuityEvent::TimeObservation {
            source: self.source,
            valid: true,
            observed_mono_ms: self.observed_mono_ms,
            utc_ms: Some(self.utc_ms),
            utc_offset_min: self.utc_offset_min,
            dst_offset_min: self.dst_offset_min,
            uncertainty_ms: self.uncertainty_ms,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ContinuityCommand {
    SetNightMode {
        enabled: bool,
    },
    ChangeModes {
        request: ModeChangeRequest,
    },
    RequestUi {
        url: String,
    },
    RequestKeyframe,
    SendHid {
        action: CarPlayHidAction,
    },
    SetOemIcons {
        label: String,
        icons: Vec<OemIconDescriptor>,
    },
    SendLocation {
        #[serde(default)]
        fix: Option<GnssFix>,
        nmea_sentences: Vec<String>,
    },
    SetNavGain {
        gain_db: f32,
    },
    /// Dynamically enables/disables external-amp L/R navigation channel split (`enabled`) and
    /// post-prompt hold (`hold`, keeping Ch 0 Left clear of Media until released).
    SetNavSplit {
        enabled: bool,
        #[serde(default)]
        hold: bool,
    },
    DisconnectSession {
        #[serde(default)]
        clear_bt_last: bool,
        #[serde(default)]
        bt_mac: Option<String>,
    },
    /// Explicitly clears user-disconnect / pairing-mode suppression and resumes CarPlay discovery
    /// & Bluetooth paging (optionally prioritizing `bt_mac`).
    ConnectSession {
        #[serde(default)]
        bt_mac: Option<String>,
    },
    SetPairingMode {
        active: bool,
    },
    ForgetDevice {
        #[serde(default)]
        bt_mac: Option<String>,
        #[serde(default)]
        controller_id: Option<String>,
    },
    ClearPairings,
    DumpDiag,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ContinuityEvent {
    Hello {
        rx_version: String,
        capabilities: Vec<String>,
    },
    SessionState {
        connected: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        device_name: Option<String>,
        wireless: bool,
        /// Normalized peer IP address of the active CarPlay Wi-Fi session (omitted when disconnected).
        #[serde(skip_serializing_if = "Option::is_none")]
        peer_ip: Option<String>,
        /// Mapped Bluetooth peer MAC of the active CarPlay session if known (omitted when unknown/disconnected).
        #[serde(skip_serializing_if = "Option::is_none")]
        bt_mac: Option<String>,
    },
    ModesChanged {
        snapshot: ModeStateSnapshot,
    },
    RouteGuidance {
        guidance: CarPlayRouteGuidance,
    },
    CallState {
        call: CarPlayCallState,
    },
    #[allow(dead_code)]
    OemIconRequested {
        sizes_px: Vec<u16>,
    },
    LocationControl {
        active: bool,
        mask: NmeaSentenceMask,
    },
    NightModeAck {
        enabled: bool,
    },
    HidSetInputMode {
        uuid: String,
        mode: HidInputMode,
    },
    DisableBluetooth {
        device_id: String,
    },
    AltAudioState {
        active: bool,
    },
    RadioPriority {
        wifi_priority: bool,
    },
    DiagDump {
        uptime_ms: u64,
        errors: u32,
        audio_trims: u32,
        #[serde(default, skip_serializing_if = "is_zero_u32")]
        alsa_xruns: u32,
        coex_watchdogs: u32,
        sessions_connected: u32,
        ring_bytes: u32,
        truncated: bool,
        lines: Vec<String>,
    },
    /// Normalized phone-time observation (`docs/IPC_V1.md` §3.4).
    /// `valid: true` carries `utc_ms` and optional offsets/uncertainty; `valid: false` signals
    /// source loss/teardown with payload fields omitted.
    TimeObservation {
        source: TimeObservationSource,
        valid: bool,
        observed_mono_ms: u64,
        #[serde(skip_serializing_if = "Option::is_none")]
        utc_ms: Option<i64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        utc_offset_min: Option<i16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        dst_offset_min: Option<i16>,
        #[serde(skip_serializing_if = "Option::is_none")]
        uncertainty_ms: Option<u32>,
    },
}

fn is_zero_u32(v: &u32) -> bool {
    *v == 0
}

impl ContinuityEvent {
    pub fn time_observation_invalid(source: TimeObservationSource, observed_mono_ms: u64) -> Self {
        Self::TimeObservation {
            source,
            valid: false,
            observed_mono_ms,
            utc_ms: None,
            utc_offset_min: None,
            dst_offset_min: None,
            uncertainty_ms: None,
        }
    }
}

pub fn hello_event() -> ContinuityEvent {
    ContinuityEvent::Hello {
        rx_version: format!("cprxd-{}", env!("CARGO_PKG_VERSION")),
        capabilities: vec![
            "modes".into(),
            "night_mode".into(),
            "hid".into(),
            "hud".into(),
            "call_state".into(),
            "location".into(),
            "alt_audio".into(),
            "oem_icons".into(),
            "radio_priority".into(),
            "pairing_control".into(),
            "diag".into(),
        ],
    }
}

impl ContinuityEnvelope {
    pub fn event(ts_ms: u64, evt: ContinuityEvent) -> Self {
        Self {
            v: CONTINUITY_API_VERSION,
            ts_ms,
            body: ContinuityMessage::Event(evt),
        }
    }

    pub fn to_ndjson_line(&self) -> io::Result<String> {
        let ContinuityMessage::Event(ref evt) = self.body else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot serialize inbound command envelope",
            ));
        };
        let wire = OutboundEventWire {
            v: self.v,
            ts_ms: self.ts_ms,
            event: evt,
        };
        let mut s = serde_json::to_string(&wire)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        s.push('\n');
        if s.len() > MAX_IPC_LINE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "control event exceeds 16 KiB limit",
            ));
        }
        Ok(s)
    }

    pub fn from_ndjson_line(line: &str) -> io::Result<Self> {
        if line.len() > MAX_IPC_LINE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "control line exceeds 16 KiB",
            ));
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "empty line"));
        }
        let wire: InboundCommandWire = serde_json::from_str(trimmed)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if wire.v != CONTINUITY_API_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported control protocol version {}", wire.v),
            ));
        }
        let env = Self {
            v: wire.v,
            ts_ms: wire.ts_ms,
            body: ContinuityMessage::Command(wire.cmd),
        };
        env.validate()?;
        Ok(env)
    }

    fn validate(&self) -> io::Result<()> {
        if let ContinuityMessage::Command(cmd) = &self.body {
            match cmd {
                ContinuityCommand::RequestUi { url }
                    if url.len() > MAX_REQUEST_UI_URL_BYTES
                        || url.chars().any(char::is_control) =>
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid request_ui url",
                    ));
                }
                ContinuityCommand::SetOemIcons { label, icons } => {
                    if label.len() > MAX_OEM_ICON_LABEL_BYTES
                        || label.chars().any(char::is_control)
                        || icons.len() > MAX_OEM_ICONS_PER_CMD
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid set_oem_icons metadata",
                        ));
                    }
                    for ic in icons {
                        if let Some(p) = ic.path.as_deref() {
                            crate::oem_icons::validate_path(p)
                                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                        }
                    }
                }
                ContinuityCommand::SendLocation { nmea_sentences, .. }
                    if nmea_sentences.len() > cprx_iap2::nmea::MAX_SENTENCES_PER_BATCH =>
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "too many nmea_sentences in send_location",
                    ));
                }
                ContinuityCommand::SetNavGain { gain_db }
                    if !gain_db.is_finite()
                        || !(MIN_NAV_GAIN_DB..=MAX_NAV_GAIN_DB).contains(gain_db) =>
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "nav gain_db out of range",
                    ));
                }
                ContinuityCommand::DisconnectSession {
                    bt_mac: Some(mac), ..
                } if mac.is_empty() || mac.len() > 32 || mac.chars().any(char::is_control) => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid disconnect bt_mac",
                    ));
                }
                ContinuityCommand::ConnectSession { bt_mac: Some(mac) }
                    if mac.is_empty() || mac.len() > 32 || mac.chars().any(char::is_control) =>
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid connect bt_mac",
                    ));
                }
                ContinuityCommand::ForgetDevice {
                    bt_mac,
                    controller_id,
                } => {
                    if let Some(mac) = bt_mac
                        && (mac.is_empty() || mac.len() > 32 || mac.chars().any(char::is_control))
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid forget_device bt_mac",
                        ));
                    }
                    if let Some(cid) = controller_id
                        && (cid.is_empty() || cid.len() > 128 || cid.chars().any(char::is_control))
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid forget_device controller_id",
                        ));
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
}

/// Creates or validates the runtime directory (`0750`), failing closed if it is a symlink or file.
pub fn ensure_run_dir(dir: &Path) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if !meta.file_type().is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("run_dir is not a real directory: {}", dir.display()),
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
        }
        Err(e) => return Err(e),
    }
    if !matches!(dir.to_str(), Some("/" | "/tmp" | "/var/tmp" | "/run")) {
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o750));
    }
    Ok(())
}

/// Binds a Unix `SOCK_STREAM` listener at `path` (`0660`), refusing to unlink symlinks or
/// non-socket files (symlink-safe unlink).
pub fn bind_unix_stream_safe(path: &Path) -> io::Result<UnixListener> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_run_dir(parent)?;
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "refusing to unlink non-socket control path: {}",
                        path.display()
                    ),
                ));
            }
            fs::remove_file(path)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

/// Binds a Unix `SOCK_DGRAM` socket at `path` (`0660`), refusing to unlink symlinks or
/// non-socket files (symlink-safe unlink, mirroring `bind_unix_stream_safe`).
pub fn bind_unix_dgram_safe(path: &Path) -> io::Result<UnixDatagram> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_run_dir(parent)?;
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "refusing to unlink non-socket datagram path: {}",
                        path.display()
                    ),
                ));
            }
            fs::remove_file(path)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let sock = UnixDatagram::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
    sock.set_nonblocking(true)?;
    Ok(sock)
}

struct ControlPeer {
    stream: UnixStream,
    read_buf: Vec<u8>,
}

enum PeerReadOutcome {
    Command(ContinuityCommand),
    InvalidLine,
    WouldBlock,
    Disconnect,
}

impl ControlPeer {
    fn new(stream: UnixStream) -> io::Result<Self> {
        stream.set_read_timeout(Some(Duration::from_millis(50)))?;
        stream.set_write_timeout(Some(Duration::from_millis(250)))?;
        stream.set_nonblocking(true)?;
        Ok(Self {
            stream,
            read_buf: Vec::with_capacity(1024),
        })
    }

    fn write_line(&mut self, line: &str) -> io::Result<()> {
        self.stream.write_all(line.as_bytes())?;
        self.stream.flush()
    }

    fn poll_next(&mut self) -> PeerReadOutcome {
        loop {
            if let Some(nl) = self.read_buf.iter().position(|&b| b == b'\n') {
                let len = nl + 1;
                if len > MAX_IPC_LINE_BYTES {
                    self.read_buf.clear();
                    return PeerReadOutcome::Disconnect;
                }
                let raw: Vec<u8> = self.read_buf.drain(..len).collect();
                let Ok(s) = std::str::from_utf8(&raw) else {
                    return PeerReadOutcome::Disconnect;
                };
                match ContinuityEnvelope::from_ndjson_line(s) {
                    Ok(env) => {
                        if let ContinuityMessage::Command(cmd) = env.body {
                            return PeerReadOutcome::Command(cmd);
                        }
                        continue;
                    }
                    Err(_) => return PeerReadOutcome::InvalidLine,
                }
            }
            if self.read_buf.len() >= MAX_IPC_LINE_BYTES {
                self.read_buf.clear();
                return PeerReadOutcome::Disconnect;
            }
            let mut tmp = [0u8; 4096];
            match self.stream.read(&mut tmp) {
                Ok(0) => return PeerReadOutcome::Disconnect,
                Ok(n) => {
                    if self.read_buf.len() + n > MAX_IPC_LINE_BYTES && !tmp[..n].contains(&b'\n') {
                        self.read_buf.clear();
                        return PeerReadOutcome::Disconnect;
                    }
                    self.read_buf.extend_from_slice(&tmp[..n]);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    return PeerReadOutcome::WouldBlock;
                }
                Err(_) => return PeerReadOutcome::Disconnect,
            }
        }
    }
}

/// Bounded streaming Unix NDJSON Control server bound by `cprxd` at `/run/cprxd/control.sock`.
pub struct ControlServer {
    path: PathBuf,
    listener: UnixListener,
    clients: Vec<ControlPeer>,
}

impl ControlServer {
    pub fn bind(path: &Path) -> io::Result<Self> {
        let listener = bind_unix_stream_safe(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            listener,
            clients: Vec::with_capacity(MAX_CONTROL_CLIENTS),
        })
    }

    pub fn client_count(&self) -> usize {
        self.clients.len()
    }

    /// Appends the listener fd and all connected peer fds into `out` for event-driven `poll(2)`.
    pub fn collect_poll_fds(&self, out: &mut Vec<libc::pollfd>) {
        out.push(libc::pollfd {
            fd: self.listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
        for peer in &self.clients {
            out.push(libc::pollfd {
                fd: peer.stream.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }
    }

    /// Accepts pending non-blocking connections up to `MAX_CONTROL_CLIENTS`, invoking
    /// `initial_events_fn` lazily ONLY after a connection is accepted with a free slot, and
    /// immediately sending `Hello` plus those initial events.
    pub fn accept_pending(
        &mut self,
        ts_ms: u64,
        mut initial_events_fn: impl FnMut() -> Vec<ContinuityEvent>,
    ) -> usize {
        let mut accepted = 0usize;
        loop {
            match self.listener.accept() {
                Ok((stream, _)) => {
                    if self.clients.len() >= MAX_CONTROL_CLIENTS {
                        drop(stream);
                        continue;
                    }
                    let Ok(mut peer) = ControlPeer::new(stream) else {
                        continue;
                    };
                    let mut ok = ContinuityEnvelope::event(ts_ms, hello_event())
                        .to_ndjson_line()
                        .and_then(|line| peer.write_line(&line))
                        .is_ok();
                    if ok {
                        for ev in initial_events_fn() {
                            if ContinuityEnvelope::event(ts_ms, ev)
                                .to_ndjson_line()
                                .and_then(|line| peer.write_line(&line))
                                .is_err()
                            {
                                ok = false;
                                break;
                            }
                        }
                    }
                    if ok {
                        self.clients.push(peer);
                        accepted += 1;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        accepted
    }

    /// Serializes `evt` once and broadcasts it to every connected client, dropping dead peers.
    pub fn broadcast_event(&mut self, ts_ms: u64, evt: &ContinuityEvent) {
        if self.clients.is_empty() {
            return;
        }
        let Ok(line) = ContinuityEnvelope::event(ts_ms, evt.clone()).to_ndjson_line() else {
            return;
        };
        self.clients
            .retain_mut(|peer| peer.write_line(&line).is_ok());
    }

    /// Drains all queued valid commands from connected clients, rejecting invalid lines fail-closed
    /// and removing disconnected or misbehaving (>16 KiB) peers.
    pub fn poll_commands(&mut self) -> Vec<ContinuityCommand> {
        let mut out = Vec::new();
        self.clients.retain_mut(|peer| {
            loop {
                match peer.poll_next() {
                    PeerReadOutcome::Command(cmd) => out.push(cmd),
                    PeerReadOutcome::InvalidLine => continue,
                    PeerReadOutcome::WouldBlock => return true,
                    PeerReadOutcome::Disconnect => return false,
                }
            }
        });
        out
    }
}

impl Drop for ControlServer {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path).is_ok_and(|m| m.file_type().is_socket()) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Head-unit-agnostic Unix `SOCK_DGRAM` ingress socket bound by `cprxd` at `/run/cprxd/gps.sock`
/// (`0660`, symlink-safe unlink) for raw NMEA-0183 datagrams. Polled directly inside `cprx-control`
/// with zero extra threads and zero idle CPU wakeups.
pub struct GpsDgramServer {
    path: PathBuf,
    sock: UnixDatagram,
}

impl GpsDgramServer {
    pub fn bind(path: &Path) -> io::Result<Self> {
        let sock = bind_unix_dgram_safe(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            sock,
        })
    }

    pub fn raw_fd(&self) -> RawFd {
        self.sock.as_raw_fd()
    }

    /// Drains up to `max_batch` pending NMEA datagrams without blocking.
    /// Reads into a `MAX_GPS_DATAGRAM_BYTES + 1` buffer so any oversized (`> 1,024 B`) datagram
    /// preserves its oversized length and fails closed cleanly instead of being silently truncated.
    pub fn drain_datagrams(&self, max_batch: usize) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut buf = [0u8; cprx_iap2::nmea::MAX_GPS_DATAGRAM_BYTES + 1];
        while out.len() < max_batch {
            match self.sock.recv(&mut buf) {
                Ok(0) => continue,
                Ok(n) => out.push(buf[..n].to_vec()),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
        out
    }
}

impl Drop for GpsDgramServer {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path).is_ok_and(|m| m.file_type().is_socket()) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_json_matches_ipc_v1_schema() {
        let env = ContinuityEnvelope::event(100, ContinuityEvent::AltAudioState { active: true });
        let line = env.to_ndjson_line().unwrap();
        assert_eq!(
            line.trim(),
            r#"{"v":1,"ts_ms":100,"event":{"type":"alt_audio_state","active":true}}"#
        );

        let rp = ContinuityEnvelope::event(
            101,
            ContinuityEvent::RadioPriority {
                wifi_priority: true,
            },
        )
        .to_ndjson_line()
        .unwrap();
        assert_eq!(
            rp.trim(),
            r#"{"v":1,"ts_ms":101,"event":{"type":"radio_priority","wifi_priority":true}}"#
        );

        let cmd_json =
            r#"{"v":1,"ts_ms":2200,"cmd":{"type":"send_hid","action":{"kind":"acHomePulse"}}}"#;
        let parsed = ContinuityEnvelope::from_ndjson_line(cmd_json).unwrap();
        assert_eq!(
            parsed.body,
            ContinuityMessage::Command(ContinuityCommand::SendHid {
                action: CarPlayHidAction::AcHomePulse
            })
        );

        // New Fork B commands parse cleanly (strict canonical `active` field only; `enabled` rejected)
        assert_eq!(
            ContinuityEnvelope::from_ndjson_line(
                r#"{"v":1,"ts_ms":2300,"cmd":{"type":"set_pairing_mode","active":true}}"#
            )
            .unwrap()
            .body,
            ContinuityMessage::Command(ContinuityCommand::SetPairingMode { active: true })
        );
        assert!(
            ContinuityEnvelope::from_ndjson_line(
                r#"{"v":1,"ts_ms":2300,"cmd":{"type":"set_pairing_mode","enabled":true}}"#
            )
            .is_err()
        );
        assert_eq!(
            ContinuityEnvelope::from_ndjson_line(
                r#"{"v":1,"ts_ms":2301,"cmd":{"type":"forget_device","bt_mac":"AA:BB:CC:DD:EE:FF"}}"#
            )
            .unwrap()
            .body,
            ContinuityMessage::Command(ContinuityCommand::ForgetDevice {
                bt_mac: Some("AA:BB:CC:DD:EE:FF".into()),
                controller_id: None,
            })
        );
        assert_eq!(
            ContinuityEnvelope::from_ndjson_line(
                r#"{"v":1,"ts_ms":2302,"cmd":{"type":"clear_pairings"}}"#
            )
            .unwrap()
            .body,
            ContinuityMessage::Command(ContinuityCommand::ClearPairings)
        );
        assert_eq!(
            ContinuityEnvelope::from_ndjson_line(
                r#"{"v":1,"ts_ms":2303,"cmd":{"type":"dump_diag"}}"#
            )
            .unwrap()
            .body,
            ContinuityMessage::Command(ContinuityCommand::DumpDiag)
        );

        // Version 2 must fail closed
        assert!(
            ContinuityEnvelope::from_ndjson_line(
                r#"{"v":2,"ts_ms":1,"cmd":{"type":"request_keyframe"}}"#
            )
            .is_err()
        );

        // Control chars and out-of-range nav gain must fail closed
        assert!(
            ContinuityEnvelope::from_ndjson_line(
                r#"{"v":1,"ts_ms":1,"cmd":{"type":"set_nav_gain","gain_db":25.0}}"#
            )
            .is_err()
        );
    }

    #[test]
    fn control_server_binds_symlink_safe_0660_sends_hello_and_roundtrips_commands() {
        let dir = std::env::temp_dir().join(format!("cprx-ctrl-srv-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Refuse to unlink regular file or symlink
        let reg = dir.join("important.txt");
        fs::write(&reg, b"do-not-delete").unwrap();
        assert!(ControlServer::bind(&reg).is_err());
        assert_eq!(fs::read(&reg).unwrap(), b"do-not-delete");

        let link = dir.join("evil-link.sock");
        std::os::unix::fs::symlink(&reg, &link).unwrap();
        assert!(ControlServer::bind(&link).is_err());
        assert_eq!(fs::read(&reg).unwrap(), b"do-not-delete");

        // Refuse to follow symlinked parent directory
        let real_target = dir.join("real_target");
        fs::create_dir_all(&real_target).unwrap();
        let sym_dir = dir.join("sym_dir");
        std::os::unix::fs::symlink(&real_target, &sym_dir).unwrap();
        assert!(ControlServer::bind(&sym_dir.join("control.sock")).is_err());
        assert!(!real_target.join("control.sock").exists());

        // Bind real control.sock with 0660 perms
        let sock_path = dir.join("control.sock");
        let mut srv = ControlServer::bind(&sock_path).unwrap();
        let mode = fs::symlink_metadata(&sock_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o660);

        // Idle accept_pending must NOT invoke initial_events_fn (zero idle allocs/locks)
        let mut init_calls = 0usize;
        assert_eq!(
            srv.accept_pending(9, || {
                init_calls += 1;
                Vec::new()
            }),
            0
        );
        assert_eq!(init_calls, 0);

        let mut client = UnixStream::connect(&sock_path).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        assert_eq!(
            srv.accept_pending(10, || {
                init_calls += 1;
                vec![ContinuityEvent::RadioPriority {
                    wifi_priority: false,
                }]
            }),
            1
        );
        assert_eq!(init_calls, 1);
        assert_eq!(srv.client_count(), 1);

        // Client receives Hello + initial RadioPriority
        let mut buf = [0u8; 2048];
        let n = client.read(&mut buf).unwrap();
        let rx = std::str::from_utf8(&buf[..n]).unwrap();
        let lines: Vec<&str> = rx.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains(r#""type":"hello""#));
        assert!(lines[0].contains(r#""radio_priority""#));
        assert!(lines[1].contains(r#""type":"radio_priority","wifi_priority":false"#));

        // Client sends an invalid line followed by a valid command -> invalid fails closed, valid succeeds!
        client
            .write_all(
                b"{\"v\":1,\"ts_ms\":11,\"cmd\":{\"type\":\"set_nav_gain\",\"gain_db\":99.0}}\n\
                  {\"v\":1,\"ts_ms\":12,\"cmd\":{\"type\":\"set_pairing_mode\",\"active\":true}}\n",
            )
            .unwrap();
        let cmds = srv.poll_commands();
        assert_eq!(
            cmds,
            vec![ContinuityCommand::SetPairingMode { active: true }]
        );

        // Server broadcasts RadioPriority event
        srv.broadcast_event(
            20,
            &ContinuityEvent::RadioPriority {
                wifi_priority: true,
            },
        );
        let n2 = client.read(&mut buf).unwrap();
        assert_eq!(
            std::str::from_utf8(&buf[..n2]).unwrap().trim(),
            r#"{"v":1,"ts_ms":20,"event":{"type":"radio_priority","wifi_priority":true}}"#
        );

        drop(srv);
        assert!(!sock_path.exists(), "Drop must clean up bound control.sock");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn golden_ipc_v1_commands_fixture_parses_all_15_variants() {
        let fixture = include_str!("../../../fixtures/ipc_v1_commands.ndjson");
        let mut seen = [false; 15];
        let mut count = 0usize;
        for (idx, line) in fixture.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let env = ContinuityEnvelope::from_ndjson_line(line)
                .unwrap_or_else(|e| panic!("fixture line {} failed to parse: {e}", idx + 1));
            assert_eq!(env.v, CONTINUITY_API_VERSION);
            let ContinuityMessage::Command(cmd) = env.body else {
                panic!("expected command on line {}", idx + 1);
            };
            let slot = match cmd {
                ContinuityCommand::SetNightMode { .. } => 0,
                ContinuityCommand::ChangeModes { .. } => 1,
                ContinuityCommand::RequestUi { .. } => 2,
                ContinuityCommand::RequestKeyframe => 3,
                ContinuityCommand::SendHid { .. } => 4,
                ContinuityCommand::SetOemIcons { .. } => 5,
                ContinuityCommand::SendLocation { .. } => 6,
                ContinuityCommand::SetNavGain { .. } => 7,
                ContinuityCommand::DisconnectSession { .. } => 8,
                ContinuityCommand::SetPairingMode { .. } => 9,
                ContinuityCommand::ForgetDevice { .. } => 10,
                ContinuityCommand::ClearPairings => 11,
                ContinuityCommand::DumpDiag => 12,
                ContinuityCommand::ConnectSession { .. } => 13,
                ContinuityCommand::SetNavSplit { .. } => 14,
            };
            seen[slot] = true;
            count += 1;
        }
        assert_eq!(count, 26);
        assert!(
            seen.iter().all(|&b| b),
            "every one of the 15 v1 command variants must be covered in golden fixture: {seen:?}"
        );

        // Verify optional `hold` defaults cleanly to `false` for backward-compatible senders.
        let omitted = ContinuityEnvelope::from_ndjson_line(
            r#"{"v":1,"ts_ms":1027,"cmd":{"type":"set_nav_split","enabled":true}}"#,
        )
        .expect("set_nav_split without hold must parse");
        assert_eq!(
            omitted.body,
            ContinuityMessage::Command(ContinuityCommand::SetNavSplit {
                enabled: true,
                hold: false,
            })
        );
    }

    #[test]
    fn golden_ipc_v1_events_fixture_matches_exact_wire_json() {
        let fixture = include_str!("../../../fixtures/ipc_v1_events.ndjson");
        let golden_lines: Vec<&str> = fixture
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .collect();

        let expected: Vec<(u64, ContinuityEvent)> = vec![
            (100, hello_event()),
            (
                200,
                ContinuityEvent::SessionState {
                    connected: true,
                    device_name: Some("Test Phone".into()),
                    wireless: true,
                    peer_ip: None,
                    bt_mac: None,
                },
            ),
            (
                201,
                ContinuityEvent::SessionState {
                    connected: false,
                    device_name: None,
                    wireless: true,
                    peer_ip: None,
                    bt_mac: None,
                },
            ),
            (
                300,
                ContinuityEvent::ModesChanged {
                    snapshot: ModeStateSnapshot {
                        carplay_connected: true,
                        screen_owner: Entity::Controller,
                        screen_permanent_owner: Entity::Controller,
                        screen_borrowed: false,
                        main_audio_owner: Entity::Controller,
                        main_audio_permanent_owner: Entity::Controller,
                        main_audio_borrowed: false,
                        turn_by_turn: None,
                        phone_call: None,
                        speech: None,
                        reverse_active: false,
                    },
                },
            ),
            (
                400,
                ContinuityEvent::RouteGuidance {
                    guidance: CarPlayRouteGuidance {
                        route_state: CarPlayRouteState::Active,
                        maneuver: CarPlayManeuverType::RoundaboutExit { exit_number: 2 },
                        distance_to_maneuver_m: Some(250),
                        distance_units: Some(DistanceUnits::Meters),
                        road_name: Some("Main St".into()),
                        current_road_name: Some("Oak Ave".into()),
                        destination_name: Some("Downtown".into()),
                        speed_limit_kph: Some(50),
                        eta_seconds: Some(420),
                        distance_display: None,
                        maneuver_state: None,
                        driving_side_left: None,
                        junction_type: None,
                        junction_exit_angle_deg: None,
                        maneuver_raw_code: None,
                    },
                },
            ),
            (
                500,
                ContinuityEvent::CallState {
                    call: CarPlayCallState {
                        status: CallStatus::Active,
                        call_uuid: Some("00000000-0000-4000-8000-000000000001".into()),
                        display_name: Some("Caller".into()),
                        started_mono_ms: Some(500),
                        direction: Some(CallDirection::Incoming),
                        muted: false,
                    },
                },
            ),
            (
                600,
                ContinuityEvent::OemIconRequested {
                    sizes_px: vec![120, 180, 256],
                },
            ),
            (
                700,
                ContinuityEvent::LocationControl {
                    active: true,
                    mask: NmeaSentenceMask {
                        gpgga: true,
                        gprmc: true,
                        gpvtg: false,
                        gphdt: true,
                    },
                },
            ),
            (800, ContinuityEvent::NightModeAck { enabled: true }),
            (
                900,
                ContinuityEvent::HidSetInputMode {
                    uuid: "9a2b3c4d-1111-4222-8333-000000000002".into(),
                    mode: HidInputMode::Scrolling,
                },
            ),
            (
                1000,
                ContinuityEvent::DisableBluetooth {
                    device_id: "02:00:00:00:00:01".into(),
                },
            ),
            (1100, ContinuityEvent::AltAudioState { active: true }),
            (
                1200,
                ContinuityEvent::RadioPriority {
                    wifi_priority: true,
                },
            ),
            (
                1201,
                ContinuityEvent::RadioPriority {
                    wifi_priority: false,
                },
            ),
            (
                1300,
                ContinuityEvent::DiagDump {
                    uptime_ms: 1300,
                    errors: 0,
                    audio_trims: 1,
                    alsa_xruns: 0,
                    coex_watchdogs: 0,
                    sessions_connected: 1,
                    ring_bytes: 128,
                    truncated: false,
                    lines: vec![
                        "BOOT_STAGE stage=mdns_announced ts_us=50000 detail=_airplay._tcp".into(),
                    ],
                },
            ),
            (
                1400,
                PhoneTimeSample {
                    source: TimeObservationSource::Iap2DeviceTime,
                    observed_mono_ms: 1395,
                    utc_ms: 1_765_315_200_000,
                    utc_offset_min: Some(-360),
                    dst_offset_min: Some(0),
                    uncertainty_ms: Some(1000),
                }
                .to_event(),
            ),
            (
                1401,
                PhoneTimeSample {
                    source: TimeObservationSource::AirplayTimesync,
                    observed_mono_ms: 1400,
                    utc_ms: 1_765_315_200_123,
                    utc_offset_min: None,
                    dst_offset_min: None,
                    uncertainty_ms: Some(4),
                }
                .to_event(),
            ),
            (
                1402,
                ContinuityEvent::time_observation_invalid(
                    TimeObservationSource::Iap2DeviceTime,
                    1402,
                ),
            ),
        ];

        assert_eq!(golden_lines.len(), expected.len());
        for (idx, ((ts_ms, evt), golden)) in expected.into_iter().zip(golden_lines).enumerate() {
            let actual = ContinuityEnvelope::event(ts_ms, evt)
                .to_ndjson_line()
                .unwrap();
            assert_eq!(
                actual.trim(),
                golden,
                "golden event fixture mismatch on line {}",
                idx + 1
            );
        }
    }

    #[test]
    fn time_observation_allows_unusual_unix_epochs_and_omits_optional_fields_when_invalid() {
        // 1975-01-01T00:00:00Z and pre-1970 negative UNIX ms must serialize faithfully (no taste bounds)
        let y1975 = PhoneTimeSample {
            source: TimeObservationSource::Iap2DeviceTime,
            observed_mono_ms: 50,
            utc_ms: 157_766_400_000,
            utc_offset_min: Some(330),
            dst_offset_min: Some(0),
            uncertainty_ms: Some(1000),
        }
        .to_event();
        let line_1975 = ContinuityEnvelope::event(51, y1975)
            .to_ndjson_line()
            .unwrap();
        assert!(line_1975.contains("\"utc_ms\":157766400000"));
        assert!(line_1975.contains("\"utc_offset_min\":330"));

        let pre_epoch = PhoneTimeSample {
            source: TimeObservationSource::AirplayTimesync,
            observed_mono_ms: 60,
            utc_ms: -86_400_000,
            utc_offset_min: None,
            dst_offset_min: None,
            uncertainty_ms: None,
        }
        .to_event();
        let line_neg = ContinuityEnvelope::event(61, pre_epoch)
            .to_ndjson_line()
            .unwrap();
        assert!(line_neg.contains("\"utc_ms\":-86400000"));
        assert!(!line_neg.contains("utc_offset_min"));
        assert!(!line_neg.contains("dst_offset_min"));
        assert!(!line_neg.contains("uncertainty_ms"));

        let inv =
            ContinuityEvent::time_observation_invalid(TimeObservationSource::AirplayTimesync, 70);
        let line_inv = ContinuityEnvelope::event(71, inv).to_ndjson_line().unwrap();
        assert!(line_inv.contains("\"valid\":false"));
        assert!(!line_inv.contains("utc_ms"));
        assert!(!line_inv.contains("utc_offset_min"));
        assert!(!line_inv.contains("dst_offset_min"));
        assert!(!line_inv.contains("uncertainty_ms"));
    }

    #[test]
    fn golden_ipc_v1_invalid_fixture_fails_closed() {
        let fixture = include_str!("../../../fixtures/ipc_v1_invalid.ndjson");
        let mut count = 0usize;
        for (idx, line) in fixture.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            assert!(
                ContinuityEnvelope::from_ndjson_line(line).is_err(),
                "invalid fixture line {} MUST fail closed: {line}",
                idx + 1
            );
            count += 1;
        }
        assert!(count >= 10);
    }

    #[test]
    fn send_location_accepts_optional_fix_and_bounds_batch_size() {
        let with_fix = r#"{"v":1,"ts_ms":1,"cmd":{"type":"send_location","fix":{"timestamp_utc_ms":1700000000000,"latitude_deg":37.3349,"longitude_deg":-122.0090,"altitude_m":20.0,"geoid_separation_m":-32.0,"speed_kph":48.0,"heading_deg":90.0,"satellites":9,"hdop":0.9,"fix_quality":"GpsFix"},"nmea_sentences":["$GPGGA,120000.00,3720.0940,N,12200.5400,W,1,09,0.9,20.0,M,-32.0,M,,*64\r\n"]}}"#;
        let parsed_with = ContinuityEnvelope::from_ndjson_line(with_fix).unwrap();
        assert!(matches!(
            parsed_with.body,
            ContinuityMessage::Command(ContinuityCommand::SendLocation {
                fix: Some(_),
                ref nmea_sentences
            }) if nmea_sentences.len() == 1
        ));

        let without_fix = r#"{"v":1,"ts_ms":2,"cmd":{"type":"send_location","nmea_sentences":["$GNGGA,120000.00,3720.0940,N,12200.5400,W,1,09,0.9,20.0,M,-32.0,M,,*7A\r\n"]}}"#;
        let parsed_without = ContinuityEnvelope::from_ndjson_line(without_fix).unwrap();
        assert!(matches!(
            parsed_without.body,
            ContinuityMessage::Command(ContinuityCommand::SendLocation {
                fix: None,
                ref nmea_sentences
            }) if nmea_sentences.len() == 1
        ));

        let too_many: Vec<String> = (0..17).map(|_| "$GPHDT,180.5,T*39".into()).collect();
        let over_json = format!(
            r#"{{"v":1,"ts_ms":3,"cmd":{{"type":"send_location","nmea_sentences":{}}}}}"#,
            serde_json::to_string(&too_many).unwrap()
        );
        assert!(ContinuityEnvelope::from_ndjson_line(&over_json).is_err());
    }

    #[test]
    fn diag_dump_omits_zero_alsa_xruns_and_emits_nonzero() {
        let zero = ContinuityEnvelope::event(
            10,
            ContinuityEvent::DiagDump {
                uptime_ms: 10,
                errors: 0,
                audio_trims: 0,
                alsa_xruns: 0,
                coex_watchdogs: 0,
                sessions_connected: 1,
                ring_bytes: 0,
                truncated: false,
                lines: Vec::new(),
            },
        )
        .to_ndjson_line()
        .unwrap();
        assert!(!zero.contains("alsa_xruns"));

        let nonzero = ContinuityEnvelope::event(
            11,
            ContinuityEvent::DiagDump {
                uptime_ms: 11,
                errors: 1,
                audio_trims: 2,
                alsa_xruns: 7,
                coex_watchdogs: 0,
                sessions_connected: 1,
                ring_bytes: 0,
                truncated: false,
                lines: Vec::new(),
            },
        )
        .to_ndjson_line()
        .unwrap();
        assert!(nonzero.contains(r#""alsa_xruns":7"#));
    }

    #[test]
    fn gps_dgram_server_symlink_safe_bind_recv_oversized_and_drop_cleanup() {
        use std::os::unix::fs::symlink;

        let dir = std::env::temp_dir().join(format!("cprxd-gps-dgram-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Refuse to unlink regular file or symlink
        let reg = dir.join("regular.sock");
        fs::write(&reg, b"keep-me").unwrap();
        assert!(GpsDgramServer::bind(&reg).is_err());
        assert_eq!(fs::read(&reg).unwrap(), b"keep-me");

        let link = dir.join("link.sock");
        symlink(&reg, &link).unwrap();
        assert!(GpsDgramServer::bind(&link).is_err());
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );

        // Bind real gps.sock (`0660`), receive normal + oversized (>1024 B) datagrams
        let gps_path = dir.join("gps.sock");
        let srv = GpsDgramServer::bind(&gps_path).unwrap();
        let mode = fs::metadata(&gps_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o660);

        let tx = UnixDatagram::unbound().unwrap();
        tx.send_to(b"$GPHDT,180.5,T*39\r\n", &gps_path).unwrap();
        let oversized = vec![b'A'; cprx_iap2::nmea::MAX_GPS_DATAGRAM_BYTES + 128];
        tx.send_to(&oversized, &gps_path).unwrap();

        let drained = srv.drain_datagrams(8);
        assert_eq!(drained.len(), 2);
        assert_eq!(drained[0], b"$GPHDT,180.5,T*39\r\n");
        assert_eq!(
            drained[1].len(),
            cprx_iap2::nmea::MAX_GPS_DATAGRAM_BYTES + 1,
            "oversized datagram must remain > MAX_GPS_DATAGRAM_BYTES so parser rejects fail-closed"
        );

        drop(srv);
        assert!(!gps_path.exists(), "Drop must clean up bound gps.sock");
        let _ = fs::remove_dir_all(&dir);
    }
}
