// SPDX-License-Identifier: GPL-3.0-or-later
//! Continuity Control & Metadata NDJSON IPC client (`docs/GREENLIGHT_IPC_ABI.md` §3).
//!
//! Wire-compatible with `greenlight_carplay::ipc` (`CONTINUITY_API_VERSION = 1`).

use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

pub const CONTINUITY_API_VERSION: u16 = 1;
pub const MAX_IPC_LINE_BYTES: usize = 16 * 1024;
pub const MAX_REQUEST_UI_URL_BYTES: usize = 256;
pub const MAX_OEM_ICON_LABEL_BYTES: usize = 64;
pub const MAX_OEM_ICONS_PER_CMD: usize = 8;
pub const MIN_NAV_GAIN_DB: f32 = -24.0;
pub const MAX_NAV_GAIN_DB: f32 = 12.0;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ContinuityEnvelope {
    pub v: u16,
    pub ts_ms: u64,
    #[serde(flatten)]
    pub body: ContinuityMessage,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum ContinuityMessage {
    #[serde(rename = "cmd")]
    Command(ContinuityCommand),
    #[serde(rename = "event")]
    Event(ContinuityEvent),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Entity {
    Controller,
    Accessory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ModeTransferType {
    Take,
    Borrow,
    Unborrow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ResourceConstraint {
    Anytime,
    UserInitiated,
    Never,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceTransfer {
    pub transfer: ModeTransferType,
    pub entity: Entity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<BorrowReason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub take_constraint: Option<ResourceConstraint>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub borrow_constraint: Option<ResourceConstraint>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModeChangeRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub screen: Option<ResourceTransfer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub main_audio: Option<ResourceTransfer>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub turn_by_turn: Option<Option<Entity>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phone_call: Option<Option<Entity>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub speech: Option<Option<SpeechState>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OemIconDescriptor {
    pub width_px: u16,
    pub height_px: u16,
    pub prerendered: bool,
    pub byte_len: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GnssFixQuality {
    Invalid,
    GpsFix,
    DgpsFix,
    DeadReckoning,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NmeaSentenceMask {
    pub gpgga: bool,
    pub gprmc: bool,
    pub gpvtg: bool,
    #[serde(default)]
    pub gphdt: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CarPlayRouteState {
    NotSet,
    Active,
    Rerouting,
    Arrived,
    Paused,
    Cancelled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DistanceUnits {
    Kilometers,
    Miles,
    Meters,
    Yards,
    Feet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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
    RoundaboutExit { exit_number: u8 },
    MergeLeft,
    MergeRight,
    KeepLeft,
    KeepRight,
    OffRampLeft,
    OffRampRight,
    Arrive,
    ArriveLeft,
    ArriveRight,
    OffRoute,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CarPlayRouteGuidance {
    pub route_state: CarPlayRouteState,
    pub maneuver: CarPlayManeuverType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub distance_to_maneuver_m: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub distance_units: Option<DistanceUnits>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub road_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_road_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub speed_limit_kph: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub eta_seconds: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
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

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallDirection {
    Incoming,
    Outgoing,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    #[serde(default)]
    pub muted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum HidInputMode {
    #[default]
    Default = 0,
    Character = 1,
    Scrolling = 2,
    ScrollingWithCharacters = 3,
    DialPad = 4,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ContinuityCommand {
    SetNightMode { enabled: bool },
    ChangeModes { request: ModeChangeRequest },
    RequestUi { url: String },
    RequestKeyframe,
    SendHid { action: CarPlayHidAction },
    SetOemIcons { label: String, icons: Vec<OemIconDescriptor> },
    SendLocation { fix: GnssFix, nmea_sentences: Vec<String> },
    SetNavGain { gain_db: f32 },
    DisconnectSession {
        #[serde(default)]
        clear_bt_last: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bt_mac: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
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
        let mut s = serde_json::to_string(self)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        s.push('\n');
        if s.len() > MAX_IPC_LINE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "continuity event exceeds 16 KiB limit",
            ));
        }
        Ok(s)
    }

    pub fn from_ndjson_line(line: &str) -> io::Result<Self> {
        if line.len() > MAX_IPC_LINE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "continuity line exceeds 16 KiB",
            ));
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "empty line"));
        }
        #[derive(Deserialize)]
        struct Probe {
            v: u16,
        }
        let probe: Probe = serde_json::from_str(trimmed)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if probe.v != CONTINUITY_API_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported continuity version {}", probe.v),
            ));
        }
        let env: Self = serde_json::from_str(trimmed)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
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
                _ => {}
            }
        }
        Ok(())
    }
}

/// Bounded streaming Unix NDJSON connection to `greenlightd`.
pub struct ContinuityClient {
    stream: UnixStream,
    read_buf: Vec<u8>,
}

impl ContinuityClient {
    pub fn connect(path: &Path) -> io::Result<Self> {
        let stream = UnixStream::connect(path)?;
        stream.set_read_timeout(Some(Duration::from_millis(50)))?;
        stream.set_write_timeout(Some(Duration::from_millis(250)))?;
        Ok(Self {
            stream,
            read_buf: Vec::with_capacity(1024),
        })
    }

    pub fn set_nonblocking(&self, nb: bool) -> io::Result<()> {
        self.stream.set_nonblocking(nb)
    }

    pub fn send_event(&mut self, ts_ms: u64, evt: ContinuityEvent) -> io::Result<()> {
        let line = ContinuityEnvelope::event(ts_ms, evt).to_ndjson_line()?;
        self.stream.write_all(line.as_bytes())?;
        self.stream.flush()
    }

    pub fn send_hello(&mut self, ts_ms: u64) -> io::Result<()> {
        self.send_event(
            ts_ms,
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
                ],
            },
        )
    }

    /// Reads the next bounded NDJSON command, returning `Ok(None)` on clean EOF.
    pub fn recv_command(&mut self) -> io::Result<Option<ContinuityCommand>> {
        loop {
            if let Some(nl) = self.read_buf.iter().position(|&b| b == b'\n') {
                let len = nl + 1;
                if len > MAX_IPC_LINE_BYTES {
                    self.read_buf.clear();
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "continuity line exceeds 16 KiB",
                    ));
                }
                let raw: Vec<u8> = self.read_buf.drain(..len).collect();
                let s = std::str::from_utf8(&raw)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                let env = ContinuityEnvelope::from_ndjson_line(s)?;
                if let ContinuityMessage::Command(cmd) = env.body {
                    return Ok(Some(cmd));
                }
                continue;
            }
            if self.read_buf.len() >= MAX_IPC_LINE_BYTES {
                self.read_buf.clear();
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "continuity buffer overflow",
                ));
            }
            let mut tmp = [0u8; 4096];
            match self.stream.read(&mut tmp) {
                Ok(0) => return Ok(None),
                Ok(n) => {
                    if self.read_buf.len() + n > MAX_IPC_LINE_BYTES
                        && !tmp[..n].contains(&b'\n')
                    {
                        self.read_buf.clear();
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "continuity line exceeds 16 KiB",
                        ));
                    }
                    self.read_buf.extend_from_slice(&tmp[..n]);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_json_matches_greenlight_abi_schema() {
        let env = ContinuityEnvelope::event(
            100,
            ContinuityEvent::AltAudioState { active: true },
        );
        let line = env.to_ndjson_line().unwrap();
        assert_eq!(
            line.trim(),
            r#"{"v":1,"ts_ms":100,"event":{"type":"alt_audio_state","active":true}}"#
        );

        let cmd_json = r#"{"v":1,"ts_ms":2200,"cmd":{"type":"send_hid","action":{"kind":"acHomePulse"}}}"#;
        let parsed = ContinuityEnvelope::from_ndjson_line(cmd_json).unwrap();
        assert_eq!(
            parsed.body,
            ContinuityMessage::Command(ContinuityCommand::SendHid {
                action: CarPlayHidAction::AcHomePulse
            })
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
}
