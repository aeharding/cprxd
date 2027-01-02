// SPDX-License-Identifier: GPL-3.0-or-later
//! NDJSON wire framing, command/event envelopes, and fail-closed command validation.

use super::schema::{
    CarPlayCallState, CarPlayHidAction, CarPlayRouteGuidance, GnssFix, HidInputMode,
    ModeChangeRequest, ModeStateSnapshot, NmeaSentenceMask, OemIconDescriptor,
    TimeObservationSource,
};
use serde::{Deserialize, Serialize};
use std::io;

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

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[cfg_attr(test, derive(Serialize))]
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
    /// Synchronizes head-unit entertainment mute state into `cprxd`'s `Media` mixer lane
    /// (`muted = true` smoothly ramps `Media` to `0.0` over `20 ms` while leaving `AltPrompt`
    /// and `Voice` untouched; `muted = false` smoothly restores `Media` over `20 ms`).
    SetMediaMuted {
        muted: bool,
    },
    /// Informs `cprxd` whether vehicle speakers / audio output are currently powered and ready
    /// (`ready = true` by default for backward compatibility; `ready = false` defers CarPlay
    /// handoff while an active Bluetooth phone call is detected via iAP2 `0x4154`/`0x4155`).
    SetAudioOutputReady {
        ready: bool,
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
#[cfg_attr(test, derive(Deserialize))]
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
        /// Monotonic per-process RTSP session identifier (`0` strictly when idle before any
        /// session; `>= 1` across every live connect, identity refresh, attach replay, and
        /// matching disconnect).
        session_id: u64,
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
    #[cfg_attr(not(any(feature = "sim", test)), allow(dead_code))]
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

#[cfg(test)]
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
        let ContinuityMessage::Command(cmd) = &self.body else {
            return Ok(());
        };
        validate_command(cmd)
    }
}

fn invalid_data(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn validate_optional_token(value: Option<&str>, max_len: usize, err_msg: &str) -> io::Result<()> {
    if let Some(s) = value
        && (s.is_empty() || s.len() > max_len || s.chars().any(char::is_control))
    {
        return Err(invalid_data(err_msg));
    }
    Ok(())
}

fn validate_oem_icons(label: &str, icons: &[OemIconDescriptor]) -> io::Result<()> {
    if label.len() > MAX_OEM_ICON_LABEL_BYTES
        || label.chars().any(char::is_control)
        || icons.len() > MAX_OEM_ICONS_PER_CMD
    {
        return Err(invalid_data("invalid set_oem_icons metadata"));
    }
    for ic in icons {
        if let Some(p) = ic.path.as_deref() {
            crate::oem_icons::validate_path(p)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        }
    }
    Ok(())
}

fn validate_command(cmd: &ContinuityCommand) -> io::Result<()> {
    match cmd {
        ContinuityCommand::RequestUi { url } => {
            if url.len() > MAX_REQUEST_UI_URL_BYTES || url.chars().any(char::is_control) {
                return Err(invalid_data("invalid request_ui url"));
            }
            Ok(())
        }
        ContinuityCommand::SetOemIcons { label, icons } => validate_oem_icons(label, icons),
        ContinuityCommand::SendLocation { nmea_sentences, .. } => {
            if nmea_sentences.len() > cprx_iap2::nmea::MAX_SENTENCES_PER_BATCH {
                return Err(invalid_data("too many nmea_sentences in send_location"));
            }
            Ok(())
        }
        ContinuityCommand::SetNavGain { gain_db } => {
            if !gain_db.is_finite() || !(MIN_NAV_GAIN_DB..=MAX_NAV_GAIN_DB).contains(gain_db) {
                return Err(invalid_data("nav gain_db out of range"));
            }
            Ok(())
        }
        ContinuityCommand::DisconnectSession { bt_mac, .. } => {
            validate_optional_token(bt_mac.as_deref(), 32, "invalid disconnect bt_mac")
        }
        ContinuityCommand::ConnectSession { bt_mac } => {
            validate_optional_token(bt_mac.as_deref(), 32, "invalid connect bt_mac")
        }
        ContinuityCommand::ForgetDevice {
            bt_mac,
            controller_id,
        } => {
            validate_optional_token(bt_mac.as_deref(), 32, "invalid forget_device bt_mac")?;
            validate_optional_token(
                controller_id.as_deref(),
                128,
                "invalid forget_device controller_id",
            )
        }
        ContinuityCommand::SetNightMode { .. }
        | ContinuityCommand::ChangeModes { .. }
        | ContinuityCommand::RequestKeyframe
        | ContinuityCommand::SendHid { .. }
        | ContinuityCommand::SetNavSplit { .. }
        | ContinuityCommand::SetMediaMuted { .. }
        | ContinuityCommand::SetAudioOutputReady { .. }
        | ContinuityCommand::SetPairingMode { .. }
        | ContinuityCommand::ClearPairings
        | ContinuityCommand::DumpDiag => Ok(()),
    }
}
