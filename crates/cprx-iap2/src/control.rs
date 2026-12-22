// SPDX-License-Identifier: GPL-3.0-or-later
//! Clean-room Apple iAP2 Control Session (`0x40 0x40`) codec & state machine
//! (`docs/WIRE_SPEC.md` §5.3).

use cprx_mfi::MfiProvider;
use std::time::{Duration, Instant};

pub const CSM_START: [u8; 2] = [0x40, 0x40];

// Authentication
pub const MSG_REQUEST_AUTH_CERT: u16 = 0xAA00;
pub const MSG_AUTH_CERT: u16 = 0xAA01;
pub const MSG_REQUEST_AUTH_CHALLENGE: u16 = 0xAA02;
pub const MSG_AUTH_RESPONSE: u16 = 0xAA03;
pub const MSG_AUTH_FAILED: u16 = 0xAA04;
pub const MSG_AUTH_SUCCEEDED: u16 = 0xAA05;

// Identification
pub const MSG_START_IDENTIFICATION: u16 = 0x1D00;
pub const MSG_IDENTIFICATION_INFO: u16 = 0x1D01;
pub const MSG_IDENTIFICATION_ACCEPTED: u16 = 0x1D02;
pub const MSG_IDENTIFICATION_REJECTED: u16 = 0x1D03;

// Wireless CarPlay Wi-Fi credential handoff
pub const MSG_REQUEST_WIFI_CONFIG: u16 = 0x5702;
pub const MSG_WIFI_CONFIG_INFO: u16 = 0x5703;

// Bluetooth connection updates
pub const MSG_START_BT_UPDATES: u16 = 0x4E03;
pub const MSG_BT_CONNECTION_UPDATE: u16 = 0x4E04;

// Location
pub const MSG_START_LOCATION: u16 = 0xFFFA;
pub const MSG_LOCATION_INFO: u16 = 0xFFFB;
pub const MSG_STOP_LOCATION: u16 = 0xFFFC;

// Route Guidance (HUD)
pub const MSG_START_ROUTE_GUIDANCE: u16 = 0x5200;
pub const MSG_ROUTE_GUIDANCE_UPDATE: u16 = 0x5201;
pub const MSG_ROUTE_GUIDANCE_MANEUVER: u16 = 0x5202;
pub const MSG_STOP_ROUTE_GUIDANCE: u16 = 0x5203;
/// ComponentID declared in `0x001E RouteGuidanceDisplayComponent` and sent in `0x5200`/`0x5203`.
pub const ROUTE_GUIDANCE_COMPONENT_ID: u16 = 5001;
/// Hard cap on cached `0x5202 RouteGuidanceManeuverUpdate` entries per active route.
pub const MAX_ROUTE_GUIDANCE_MANEUVER_CACHE: usize = 64;
/// Maximum number of `(param_id, byte_len)` entries included in wire diagnostic summaries.
pub const MAX_RAW_PARAM_SUMMARY: usize = 20;

// Telephony Call State
pub const MSG_START_CALL_STATE: u16 = 0x4154;
pub const MSG_CALL_STATE_UPDATE: u16 = 0x4155;
pub const MSG_STOP_CALL_STATE: u16 = 0x4156;
/// Maximum probe window when `0x5702 RequestWiFiConfig` arrives before the peer's initial
/// `0x4155 CallStateUpdate` snapshot while audio output is not yet ready (bounds non-call pre-wake).
pub const BT_CALL_PROBE_TIMEOUT: Duration = Duration::from_millis(250);
/// Hard cap on simultaneously tracked active `0x4155` `CallUUID`s during Bluetooth bootstrap.
pub const MAX_TRACKED_BT_CALLS: usize = 8;

/// Returns `true` when an iAP2 `CallStateUpdate` (`0x4155`) status represents an active/in-progress
/// phone call (`1=Sending/Dialing`, `2=Ringing`, `3=Connecting`, `4=Active`, `5=Held`).
/// `0=Disconnected` and `6=Disconnecting` return `false`.
pub const fn is_call_state_active(status: u8) -> bool {
    matches!(status, 1..=5)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsmMessage {
    pub msg_id: u16,
    pub params: Vec<(u16, Vec<u8>)>,
}

impl CsmMessage {
    pub fn new(msg_id: u16) -> Self {
        Self {
            msg_id,
            params: Vec::new(),
        }
    }

    pub fn push_raw(&mut self, param_id: u16, data: &[u8]) {
        self.params.push((param_id, data.to_vec()));
    }

    pub fn push_flag(&mut self, param_id: u16) {
        self.params.push((param_id, Vec::new()));
    }

    pub fn push_u8(&mut self, param_id: u16, v: u8) {
        self.params.push((param_id, vec![v]));
    }

    pub fn push_u16(&mut self, param_id: u16, v: u16) {
        self.params.push((param_id, v.to_be_bytes().to_vec()));
    }

    pub fn push_i16(&mut self, param_id: u16, v: i16) {
        self.params.push((param_id, v.to_be_bytes().to_vec()));
    }

    pub fn push_u32(&mut self, param_id: u16, v: u32) {
        self.params.push((param_id, v.to_be_bytes().to_vec()));
    }

    pub fn push_u64(&mut self, param_id: u16, v: u64) {
        self.params.push((param_id, v.to_be_bytes().to_vec()));
    }

    pub fn push_u16_list(&mut self, param_id: u16, ids: &[u16]) {
        let mut buf = Vec::with_capacity(ids.len() * 2);
        for &id in ids {
            buf.extend_from_slice(&id.to_be_bytes());
        }
        self.params.push((param_id, buf));
    }

    pub fn push_cstr(&mut self, param_id: u16, s: &str) {
        let raw = s.as_bytes();
        let trimmed = raw.strip_suffix(&[0]).unwrap_or(raw);
        let mut buf = Vec::with_capacity(trimmed.len() + 1);
        buf.extend_from_slice(trimmed);
        buf.push(0);
        self.params.push((param_id, buf));
    }

    pub fn push_group(&mut self, param_id: u16, sub_params: &[(u16, Vec<u8>)]) {
        let mut buf = Vec::new();
        for (pid, val) in sub_params {
            let plen = (4 + val.len()) as u16;
            buf.extend_from_slice(&plen.to_be_bytes());
            buf.extend_from_slice(&pid.to_be_bytes());
            buf.extend_from_slice(val);
        }
        self.params.push((param_id, buf));
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::new();
        for (pid, val) in &self.params {
            let plen = (4 + val.len()) as u16;
            body.extend_from_slice(&plen.to_be_bytes());
            body.extend_from_slice(&pid.to_be_bytes());
            body.extend_from_slice(val);
        }
        let total = (6 + body.len()) as u16;
        let mut out = Vec::with_capacity(usize::from(total));
        out.extend_from_slice(&CSM_START);
        out.extend_from_slice(&total.to_be_bytes());
        out.extend_from_slice(&self.msg_id.to_be_bytes());
        out.extend_from_slice(&body);
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < 6 || raw[0..2] != CSM_START {
            return None;
        }
        let total = usize::from(u16::from_be_bytes([raw[2], raw[3]]));
        if total < 6 || total > raw.len() {
            return None;
        }
        let msg_id = u16::from_be_bytes([raw[4], raw[5]]);
        let mut params = Vec::new();
        let mut off = 6usize;
        while off < total {
            if off + 4 > total {
                return None;
            }
            let plen = usize::from(u16::from_be_bytes([raw[off], raw[off + 1]]));
            if plen < 4 || off + plen > total {
                return None;
            }
            let pid = u16::from_be_bytes([raw[off + 2], raw[off + 3]]);
            params.push((pid, raw[off + 4..off + plen].to_vec()));
            off += plen;
        }
        Some(Self { msg_id, params })
    }

    pub fn find(&self, param_id: u16) -> Option<&[u8]> {
        self.params
            .iter()
            .find(|(id, _)| *id == param_id)
            .map(|(_, v)| v.as_slice())
    }

    pub fn find_str(&self, param_id: u16) -> Option<String> {
        let b = self.find(param_id)?;
        let trimmed = b.strip_suffix(&[0]).unwrap_or(b);
        std::str::from_utf8(trimmed).ok().map(String::from)
    }

    pub fn find_u8(&self, param_id: u16) -> Option<u8> {
        let b = self.find(param_id)?;
        if b.len() == 1 { Some(b[0]) } else { None }
    }

    pub fn find_u16(&self, param_id: u16) -> Option<u16> {
        let b = self.find(param_id)?;
        if b.len() == 2 {
            Some(u16::from_be_bytes([b[0], b[1]]))
        } else {
            None
        }
    }

    pub fn find_u32(&self, param_id: u16) -> Option<u32> {
        let b = self.find(param_id)?;
        if b.len() == 4 {
            Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
        } else {
            None
        }
    }

    /// Reads an unsigned big-endian integer encoded as 1, 2, 4, or 8 bytes.
    pub fn find_u64_flex(&self, param_id: u16) -> Option<u64> {
        let b = self.find(param_id)?;
        match b.len() {
            8 => Some(u64::from_be_bytes([
                b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
            ])),
            4 => Some(u64::from(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))),
            2 => Some(u64::from(u16::from_be_bytes([b[0], b[1]]))),
            1 => Some(u64::from(b[0])),
            _ => None,
        }
    }

    /// Reads a `u16` encoded as either 2 bytes (big-endian) or 1 byte.
    pub fn find_u16_flex(&self, param_id: u16) -> Option<u16> {
        let b = self.find(param_id)?;
        match b.len() {
            2 => Some(u16::from_be_bytes([b[0], b[1]])),
            1 => Some(u16::from(b[0])),
            _ => None,
        }
    }

    /// Reads a signed `i16` encoded as either 2 bytes (big-endian) or 1 signed byte.
    pub fn find_i16_flex(&self, param_id: u16) -> Option<i16> {
        let b = self.find(param_id)?;
        match b.len() {
            2 => Some(i16::from_be_bytes([b[0], b[1]])),
            1 => Some(i16::from(b[0] as i8)),
            _ => None,
        }
    }

    /// Extracts all big-endian `u16` values across repeated `param_id` entries AND/OR packed
    /// multi-`u16` parameter payloads (`len >= 2 && len % 2 == 0`).
    pub fn find_all_u16_list(&self, param_id: u16) -> Vec<u16> {
        let mut out = Vec::new();
        for (id, v) in &self.params {
            if *id == param_id && v.len() >= 2 && v.len().is_multiple_of(2) {
                for chunk in v.as_chunks::<2>().0 {
                    out.push(u16::from_be_bytes(*chunk));
                }
            }
        }
        out
    }

    /// Returns up to [`MAX_RAW_PARAM_SUMMARY`] `(param_id, byte_len)` pairs for wire diagnostics.
    pub fn param_summary(&self) -> Vec<(u16, usize)> {
        self.params
            .iter()
            .take(MAX_RAW_PARAM_SUMMARY)
            .map(|(id, v)| (*id, v.len()))
            .collect()
    }
}

fn non_empty_str(s: String) -> Option<String> {
    if s.is_empty() { None } else { Some(s) }
}

/// Best-effort extraction of a positive integer exit number from `0x000C ExitInfo`
/// (e.g. `"2"`, `"Exit 3"`, `"3rd exit"` -> `Some(2|3)`), returning `None` for non-numeric names.
fn parse_exit_number_from_info(info: &str) -> Option<u8> {
    let bytes = info.as_bytes();
    let start = bytes.iter().position(|b| b.is_ascii_digit())?;
    let end = bytes[start..]
        .iter()
        .position(|b| !b.is_ascii_digit())
        .map_or(bytes.len(), |rel| start + rel);
    let parsed = info[start..end].parse::<u8>().ok()?;
    (parsed >= 1).then_some(parsed)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Iap2TransportMode {
    BluetoothBootstrap,
    WifiInSession,
}

#[derive(Debug, Clone)]
pub struct Iap2SessionConfig {
    pub mode: Iap2TransportMode,
    pub name: String,
    pub model: String,
    pub manufacturer: String,
    pub serial: String,
    pub firmware_version: String,
    pub hardware_version: String,
    pub bt_mac: [u8; 6],
    pub wifi_bssid: [u8; 6],
    pub wifi_ssid: String,
    pub wifi_passphrase: String,
    pub wifi_channel: u8,
    pub enable_location: bool,
    pub enable_route_guidance: bool,
    pub enable_call_state: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LocationMask {
    pub gpgga: bool,
    pub gprmc: bool,
    pub gphdt: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteGuidanceManeuverEntry {
    pub index: u16,
    pub description: Option<String>,
    pub maneuver_type: Option<u16>,
    pub after_maneuver_road_name: Option<String>,
    pub distance_between_m: Option<u32>,
    pub distance_between_display: Option<String>,
    pub distance_between_units: Option<u8>,
    pub driving_side_left: Option<bool>,
    pub junction_type: Option<u8>,
    pub junction_exit_angle_deg: Option<i16>,
    pub exit_info: Option<String>,
    pub exit_number: Option<u8>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteGuidanceUpdateData {
    pub route_state: u8,
    pub maneuver_state: Option<u8>,
    pub current_road: Option<String>,
    pub destination: Option<String>,
    pub estimated_time_of_arrival: Option<u64>,
    pub eta_seconds: Option<u32>,
    pub distance_remaining_m: Option<u32>,
    pub distance_remaining_display: Option<String>,
    pub distance_remaining_units: Option<u8>,
    pub distance_m: Option<u32>,
    pub distance_display: Option<String>,
    pub distance_units: Option<u8>,
    pub active_maneuver_index: Option<u16>,
    pub maneuver_count: Option<u16>,
    pub source_name: Option<String>,
    pub source_supports_route_guidance: Option<bool>,
    pub maneuver_type: Option<u16>,
    pub maneuver_description: Option<String>,
    pub exit_info: Option<String>,
    pub exit_number: Option<u8>,
    pub road_name: Option<String>,
    pub driving_side_left: Option<bool>,
    pub junction_type: Option<u8>,
    pub junction_exit_angle_deg: Option<i16>,
    pub raw_msg_id: u16,
    pub raw_param_summary: Vec<(u16, usize)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallStateUpdateData {
    pub remote_id: Option<String>,
    pub display_name: Option<String>,
    pub status: u8,
    pub direction: Option<u8>,
    pub call_uuid: Option<String>,
}

#[derive(Clone, PartialEq, Eq)]
pub enum Iap2Event {
    Authenticated,
    AuthFailed,
    Identified,
    IdentificationRejected,
    WifiCredentialsSent,
    /// Emitted when BT bootstrap defers `0x5703 WiFiConfigurationInformation` while audio output
    /// is not ready (`call_active=true`: active phone call; `false`: bounded initial probe window).
    WifiCredentialsDeferred {
        call_active: bool,
    },
    LocationControl {
        active: bool,
        mask: LocationMask,
        raw_param_ids: Vec<u16>,
    },
    RouteGuidance(Box<RouteGuidanceUpdateData>),
    /// Emitted when `0x5202` caches a non-active maneuver index (for bounded wire diagnostics
    /// without pushing a redundant `ContinuityEvent::RouteGuidance` IPC event).
    RouteGuidanceManeuverCached {
        index: u16,
        active_index: Option<u16>,
        maneuver_type: Option<u16>,
        raw_param_summary: Vec<(u16, usize)>,
    },
    CallState(CallStateUpdateData),
    /// Aggregate Bluetooth bootstrap call activity across all tracked `0x4155` `CallUUID`s
    /// (emitted strictly while BT `0x4154` call-state monitoring is active).
    BtCallActivity {
        active: bool,
    },
    /// Emitted when an unrecognized iAP2 Control Session message ID arrives.
    UnhandledMessage {
        msg_id: u16,
        param_summary: Vec<(u16, usize)>,
    },
}

impl std::fmt::Debug for Iap2Event {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Authenticated => f.write_str("Authenticated"),
            Self::AuthFailed => f.write_str("AuthFailed"),
            Self::Identified => f.write_str("Identified"),
            Self::IdentificationRejected => f.write_str("IdentificationRejected"),
            Self::WifiCredentialsSent => f.write_str("WifiCredentialsSent"),
            Self::WifiCredentialsDeferred { call_active } => {
                write!(f, "WifiCredentialsDeferred(call_active={call_active})")
            }
            Self::LocationControl { active, .. } => write!(f, "LocationControl(active={active})"),
            Self::RouteGuidance(rg) => write!(f, "RouteGuidance(state={})", rg.route_state),
            Self::RouteGuidanceManeuverCached { index, .. } => {
                write!(f, "RouteGuidanceManeuverCached(idx={index})")
            }
            Self::CallState(cs) => write!(f, "CallState(status={})", cs.status),
            Self::BtCallActivity { active } => write!(f, "BtCallActivity(active={active})"),
            Self::UnhandledMessage { msg_id, .. } => {
                write!(f, "UnhandledMessage(0x{msg_id:04x})")
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DeferredWifiHandoff {
    AwaitingProbe { since: Instant },
    ActiveCall,
}

/// Stateful iAP2 Control Session handler for both BT bootstrap and Wi-Fi CarPlay sessions.
pub struct Iap2ControlSession {
    cfg: Iap2SessionConfig,
    last_guidance: RouteGuidanceUpdateData,
    maneuver_cache: Vec<RouteGuidanceManeuverEntry>,
    active_maneuver_index: Option<u16>,
    last_wifi_creds_sent: Option<Instant>,
    bt_call_updates_started: bool,
    bt_call_state_seen: bool,
    bt_call_active: bool,
    bt_active_call_uuids: Vec<String>,
    bt_anon_call_active: bool,
    wifi_handoff_deferred: Option<DeferredWifiHandoff>,
}

impl Iap2ControlSession {
    pub fn new(cfg: Iap2SessionConfig) -> Self {
        Self {
            cfg,
            last_guidance: RouteGuidanceUpdateData::default(),
            maneuver_cache: Vec::new(),
            active_maneuver_index: None,
            last_wifi_creds_sent: None,
            bt_call_updates_started: false,
            bt_call_state_seen: false,
            bt_call_active: false,
            bt_active_call_uuids: Vec::new(),
            bt_anon_call_active: false,
            wifi_handoff_deferred: None,
        }
    }

    pub fn has_deferred_wifi_handoff(&self) -> bool {
        self.wifi_handoff_deferred.is_some()
    }

    fn compute_bt_call_active(&self) -> bool {
        !self.bt_active_call_uuids.is_empty() || self.bt_anon_call_active
    }

    fn clear_bt_call_tracker(&mut self) {
        self.bt_active_call_uuids.clear();
        self.bt_anon_call_active = false;
        self.bt_call_active = false;
    }

    fn emit_wifi_handoff(
        &mut self,
        out: &mut Vec<Vec<u8>>,
        events: &mut Vec<Iap2Event>,
        now: Instant,
    ) {
        self.wifi_handoff_deferred = None;
        self.last_wifi_creds_sent = Some(now);
        out.push(self.build_wifi_config_info().encode());
        if self.cfg.mode == Iap2TransportMode::BluetoothBootstrap {
            if self.bt_call_updates_started {
                self.bt_call_updates_started = false;
                out.push(CsmMessage::new(MSG_STOP_CALL_STATE).encode());
            }
            self.clear_bt_call_tracker();
        }
        events.push(Iap2Event::WifiCredentialsSent);
    }

    /// Checks whether a deferred Bluetooth Wi-Fi handoff (`0x5703`) should now be flushed because
    /// `audio_output_ready` transitioned to `true` or the bounded initial `0x4155` probe window
    /// (`BT_CALL_PROBE_TIMEOUT = 250 ms`) elapsed with no active call reported.
    pub fn poll_deferred_handoff(
        &mut self,
        audio_output_ready: bool,
        now: Instant,
    ) -> (Vec<Vec<u8>>, Vec<Iap2Event>) {
        let should_release = match self.wifi_handoff_deferred {
            None => false,
            Some(DeferredWifiHandoff::AwaitingProbe { since }) => {
                audio_output_ready || now.saturating_duration_since(since) >= BT_CALL_PROBE_TIMEOUT
            }
            Some(DeferredWifiHandoff::ActiveCall) => audio_output_ready,
        };
        if !should_release {
            return (Vec::new(), Vec::new());
        }
        let mut out = Vec::new();
        let mut events = Vec::new();
        self.emit_wifi_handoff(&mut out, &mut events, now);
        (out, events)
    }

    /// Builds `StartRouteGuidanceUpdates` (`0x5200`) with required `0x0000 ComponentID`.
    pub fn build_start_route_guidance() -> CsmMessage {
        let mut msg = CsmMessage::new(MSG_START_ROUTE_GUIDANCE);
        msg.push_u16(0x0000, ROUTE_GUIDANCE_COMPONENT_ID);
        msg
    }

    /// Builds `StopRouteGuidanceUpdates` (`0x5203`) with required `0x0000 ComponentID`.
    pub fn build_stop_route_guidance() -> CsmMessage {
        let mut msg = CsmMessage::new(MSG_STOP_ROUTE_GUIDANCE);
        msg.push_u16(0x0000, ROUTE_GUIDANCE_COMPONENT_ID);
        msg
    }

    fn clear_active_maneuver_fields(&mut self) {
        self.last_guidance.maneuver_type = None;
        self.last_guidance.maneuver_description = None;
        self.last_guidance.exit_info = None;
        self.last_guidance.exit_number = None;
        self.last_guidance.road_name = None;
        self.last_guidance.driving_side_left = None;
        self.last_guidance.junction_type = None;
        self.last_guidance.junction_exit_angle_deg = None;
    }

    fn clear_route_guidance_on_no_route(&mut self) {
        self.maneuver_cache.clear();
        self.active_maneuver_index = None;
        self.last_guidance.route_state = 0;
        self.last_guidance.maneuver_state = None;
        self.last_guidance.destination = None;
        self.last_guidance.estimated_time_of_arrival = None;
        self.last_guidance.eta_seconds = None;
        self.last_guidance.distance_remaining_m = None;
        self.last_guidance.distance_remaining_display = None;
        self.last_guidance.distance_remaining_units = None;
        self.last_guidance.distance_m = None;
        self.last_guidance.distance_display = None;
        self.last_guidance.distance_units = None;
        self.last_guidance.active_maneuver_index = None;
        self.last_guidance.maneuver_count = None;
        self.clear_active_maneuver_fields();
    }

    fn apply_maneuver_entry(&mut self, entry: &RouteGuidanceManeuverEntry) {
        self.last_guidance.maneuver_type = entry.maneuver_type;
        self.last_guidance.road_name = entry.after_maneuver_road_name.clone();
        self.last_guidance.maneuver_description = entry.description.clone();
        self.last_guidance.driving_side_left = entry.driving_side_left;
        self.last_guidance.junction_type = entry.junction_type;
        self.last_guidance.junction_exit_angle_deg = entry.junction_exit_angle_deg;
        self.last_guidance.exit_info = entry.exit_info.clone();
        self.last_guidance.exit_number = entry.exit_number;
    }

    /// Processes an incoming Control Session payload assuming audio output is ready (`0 ms` fast path).
    pub fn handle_message(
        &mut self,
        csm_bytes: &[u8],
        mfi: &dyn MfiProvider,
    ) -> Result<(Vec<Vec<u8>>, Vec<Iap2Event>), String> {
        self.handle_message_with_readiness(csm_bytes, mfi, true, Instant::now())
    }

    /// Processes an incoming Control Session payload with explicit host `audio_output_ready`
    /// state and monotonic clock `now`, returning `(outbound_csm_frames, events)`.
    pub fn handle_message_with_readiness(
        &mut self,
        csm_bytes: &[u8],
        mfi: &dyn MfiProvider,
        audio_output_ready: bool,
        now: Instant,
    ) -> Result<(Vec<Vec<u8>>, Vec<Iap2Event>), String> {
        let msg = CsmMessage::decode(csm_bytes).ok_or_else(|| "malformed iAP2 CSM".to_string())?;
        let mut out = Vec::new();
        let mut events = Vec::new();

        match msg.msg_id {
            MSG_REQUEST_AUTH_CERT => {
                let mut reply = CsmMessage::new(MSG_AUTH_CERT);
                reply.push_raw(0x0000, mfi.certificate_der());
                out.push(reply.encode());
            }
            MSG_REQUEST_AUTH_CHALLENGE => {
                let challenge = msg
                    .find(0x0000)
                    .ok_or_else(|| "missing challenge param 0x0000".to_string())?;
                let sig = mfi
                    .sign_challenge(challenge)
                    .map_err(|e| format!("MFi sign failed: {e}"))?;
                let mut reply = CsmMessage::new(MSG_AUTH_RESPONSE);
                reply.push_raw(0x0000, &sig);
                out.push(reply.encode());
            }
            MSG_AUTH_SUCCEEDED => {
                events.push(Iap2Event::Authenticated);
            }
            MSG_AUTH_FAILED => {
                events.push(Iap2Event::AuthFailed);
            }
            MSG_START_IDENTIFICATION => {
                out.push(self.build_identification_info().encode());
            }
            MSG_IDENTIFICATION_ACCEPTED => {
                events.push(Iap2Event::Identified);
                match self.cfg.mode {
                    Iap2TransportMode::WifiInSession => {
                        if self.cfg.enable_route_guidance {
                            out.push(Self::build_start_route_guidance().encode());
                        }
                        if self.cfg.enable_call_state {
                            out.push(CsmMessage::new(MSG_START_CALL_STATE).encode());
                        }
                    }
                    Iap2TransportMode::BluetoothBootstrap => {
                        if self.cfg.enable_call_state && !audio_output_ready {
                            out.push(CsmMessage::new(MSG_START_CALL_STATE).encode());
                            self.bt_call_updates_started = true;
                        }
                    }
                }
            }
            MSG_IDENTIFICATION_REJECTED => {
                events.push(Iap2Event::IdentificationRejected);
            }
            MSG_REQUEST_WIFI_CONFIG => {
                // Debounce duplicate 0x5702 requests within 5 s so we NEVER send a second 0x5703
                // mid-scan (which triggers iOS WiFiDeviceAbortScan / -3925 AssociationFailure).
                let recently_sent = self
                    .last_wifi_creds_sent
                    .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_secs(5));
                if !recently_sent {
                    if audio_output_ready
                        || self.cfg.mode != Iap2TransportMode::BluetoothBootstrap
                        || !self.cfg.enable_call_state
                    {
                        self.emit_wifi_handoff(&mut out, &mut events, now);
                    } else if self.bt_call_active {
                        if !matches!(
                            self.wifi_handoff_deferred,
                            Some(DeferredWifiHandoff::ActiveCall)
                        ) {
                            self.wifi_handoff_deferred = Some(DeferredWifiHandoff::ActiveCall);
                            events.push(Iap2Event::WifiCredentialsDeferred { call_active: true });
                        }
                    } else if !self.bt_call_state_seen && self.bt_call_updates_started {
                        if self.wifi_handoff_deferred.is_none() {
                            self.wifi_handoff_deferred =
                                Some(DeferredWifiHandoff::AwaitingProbe { since: now });
                            events.push(Iap2Event::WifiCredentialsDeferred { call_active: false });
                        }
                    } else {
                        self.emit_wifi_handoff(&mut out, &mut events, now);
                    }
                }
            }
            MSG_START_LOCATION => {
                let raw_param_ids: Vec<u16> =
                    msg.params.iter().take(16).map(|&(pid, _)| pid).collect();
                let mut mask = LocationMask::default();
                for &(pid, _) in &msg.params {
                    match pid {
                        // Bare NMEA flags (0x0001..0x0007) AND min-interval filter params
                        // (0x8001=32769 GGA, 0x8002=32770 RMC, 0x8007=32775 HDT).
                        0x0001 | 0x8001 => mask.gpgga = true,
                        0x0002 | 0x8002 => mask.gprmc = true,
                        0x0007 | 0x8007 => mask.gphdt = true,
                        _ => {}
                    }
                }
                // If iOS sent no recognized NMEA selector params (e.g. empty params or only
                // ComponentID 0x0000), enable all advertised sentence types rather than silently
                // dropping 100% of vehicle GNSS updates!
                if !(mask.gpgga || mask.gprmc || mask.gphdt) {
                    mask = LocationMask {
                        gpgga: true,
                        gprmc: true,
                        gphdt: true,
                    };
                }
                events.push(Iap2Event::LocationControl {
                    active: true,
                    mask,
                    raw_param_ids,
                });
            }
            MSG_STOP_LOCATION => {
                events.push(Iap2Event::LocationControl {
                    active: false,
                    mask: LocationMask::default(),
                    raw_param_ids: Vec::new(),
                });
            }
            MSG_ROUTE_GUIDANCE_UPDATE => {
                let raw_param_summary = msg.param_summary();
                if let Some(st) = msg.find_u8(0x0001) {
                    if st == 0 {
                        self.clear_route_guidance_on_no_route();
                    } else {
                        self.last_guidance.route_state = st;
                    }
                }
                if let Some(ms) = msg.find_u8(0x0002) {
                    self.last_guidance.maneuver_state = Some(ms);
                }
                if let Some(road) = msg.find_str(0x0003) {
                    self.last_guidance.current_road = non_empty_str(road);
                }
                if let Some(dest) = msg.find_str(0x0004) {
                    self.last_guidance.destination = non_empty_str(dest);
                }
                if let Some(eta_ts) = msg.find_u64_flex(0x0005) {
                    self.last_guidance.estimated_time_of_arrival = Some(eta_ts);
                }
                if let Some(eta_rem) = msg.find_u64_flex(0x0006) {
                    self.last_guidance.eta_seconds = Some(eta_rem.min(u64::from(u32::MAX)) as u32);
                }
                if let Some(dist_rem) = msg.find_u64_flex(0x0007) {
                    self.last_guidance.distance_remaining_m =
                        Some(dist_rem.min(u64::from(u32::MAX)) as u32);
                }
                if let Some(dist_rem_str) = msg.find_str(0x0008) {
                    self.last_guidance.distance_remaining_display = non_empty_str(dist_rem_str);
                }
                if let Some(dist_rem_units) = msg.find_u8(0x0009) {
                    self.last_guidance.distance_remaining_units = Some(dist_rem_units);
                }
                if let Some(dist_next) = msg.find_u64_flex(0x000A) {
                    self.last_guidance.distance_m = Some(dist_next.min(u64::from(u32::MAX)) as u32);
                }
                if let Some(dist_str) = msg.find_str(0x000B) {
                    self.last_guidance.distance_display = non_empty_str(dist_str);
                }
                if let Some(units) = msg.find_u8(0x000C) {
                    self.last_guidance.distance_units = Some(units);
                }
                if self.last_guidance.route_state != 0 && msg.find(0x000D).is_some() {
                    let list = msg.find_all_u16_list(0x000D);
                    let prev_active = self.active_maneuver_index;
                    let new_active = list.first().copied();
                    self.active_maneuver_index = new_active;
                    self.last_guidance.active_maneuver_index = new_active;
                    if let Some(idx) = new_active {
                        if let Some(entry) =
                            self.maneuver_cache.iter().find(|e| e.index == idx).cloned()
                        {
                            self.apply_maneuver_entry(&entry);
                        } else if prev_active != Some(idx) {
                            self.clear_active_maneuver_fields();
                        }
                    } else {
                        self.clear_active_maneuver_fields();
                    }
                }
                if let Some(cnt) = msg.find_u16_flex(0x000E) {
                    self.last_guidance.maneuver_count = Some(cnt);
                }
                if let Some(src) = msg.find_str(0x0010) {
                    self.last_guidance.source_name = non_empty_str(src);
                }
                if let Some(sup) = msg.find_u16_flex(0x0011) {
                    self.last_guidance.source_supports_route_guidance = Some(sup != 0);
                }
                self.last_guidance.raw_msg_id = MSG_ROUTE_GUIDANCE_UPDATE;
                self.last_guidance.raw_param_summary = raw_param_summary;
                events.push(Iap2Event::RouteGuidance(Box::new(
                    self.last_guidance.clone(),
                )));
            }
            MSG_ROUTE_GUIDANCE_MANEUVER => {
                let raw_param_summary = msg.param_summary();
                let index = msg.find_u16_flex(0x0001).unwrap_or(0);
                let exit_info = msg.find_str(0x000C).and_then(non_empty_str);
                let exit_number = exit_info.as_deref().and_then(parse_exit_number_from_info);
                let driving_side_left = msg.find_u8(0x0008).and_then(|v| match v {
                    0 => Some(false),
                    1 => Some(true),
                    _ => None,
                });
                let entry = RouteGuidanceManeuverEntry {
                    index,
                    description: msg.find_str(0x0002).and_then(non_empty_str),
                    maneuver_type: msg.find_u16_flex(0x0003),
                    after_maneuver_road_name: msg.find_str(0x0004).and_then(non_empty_str),
                    distance_between_m: msg
                        .find_u64_flex(0x0005)
                        .map(|v| v.min(u64::from(u32::MAX)) as u32),
                    distance_between_display: msg.find_str(0x0006).and_then(non_empty_str),
                    distance_between_units: msg.find_u8(0x0007),
                    driving_side_left,
                    junction_type: msg.find_u8(0x0009),
                    junction_exit_angle_deg: msg.find_i16_flex(0x000B),
                    exit_info,
                    exit_number,
                };
                let is_active = self.active_maneuver_index == Some(index)
                    || (self.active_maneuver_index.is_none() && index == 0);
                let mtype = entry.maneuver_type;
                if let Some(slot) = self.maneuver_cache.iter_mut().find(|e| e.index == index) {
                    *slot = entry.clone();
                } else {
                    if self.maneuver_cache.len() >= MAX_ROUTE_GUIDANCE_MANEUVER_CACHE
                        && let Some(evict_pos) = self
                            .maneuver_cache
                            .iter()
                            .enumerate()
                            .filter(|(_, e)| Some(e.index) != self.active_maneuver_index)
                            .min_by_key(|(_, e)| e.index)
                            .map(|(pos, _)| pos)
                            .or_else(|| (!self.maneuver_cache.is_empty()).then_some(0))
                    {
                        self.maneuver_cache.swap_remove(evict_pos);
                    }
                    self.maneuver_cache.push(entry.clone());
                }
                if is_active {
                    self.apply_maneuver_entry(&entry);
                    self.last_guidance.raw_msg_id = MSG_ROUTE_GUIDANCE_MANEUVER;
                    self.last_guidance.raw_param_summary = raw_param_summary;
                    events.push(Iap2Event::RouteGuidance(Box::new(
                        self.last_guidance.clone(),
                    )));
                } else {
                    events.push(Iap2Event::RouteGuidanceManeuverCached {
                        index,
                        active_index: self.active_maneuver_index,
                        maneuver_type: mtype,
                        raw_param_summary,
                    });
                }
            }
            MSG_CALL_STATE_UPDATE => {
                if self.cfg.mode == Iap2TransportMode::BluetoothBootstrap
                    && !self.bt_call_updates_started
                {
                    // Ignore late in-flight 0x4155 frames arriving after 0x5703 + 0x4156 were
                    // already sent (or unsolicited frames when 0x4154 was never started) so a
                    // closing RFCOMM link can never latch `bt_call_active = true` across handoff.
                    return Ok((out, events));
                }
                let status = msg.find_u8(0x0002).unwrap_or(0);
                let data = CallStateUpdateData {
                    remote_id: msg.find_str(0x0000),
                    display_name: msg.find_str(0x0001),
                    status,
                    direction: msg.find_u8(0x0003),
                    call_uuid: msg.find_str(0x0004),
                };
                if self.cfg.mode == Iap2TransportMode::BluetoothBootstrap {
                    self.bt_call_state_seen = true;
                    let call_is_active = is_call_state_active(status);
                    if let Some(uuid) = data.call_uuid.as_deref().filter(|u| !u.is_empty()) {
                        if call_is_active {
                            if !self.bt_active_call_uuids.iter().any(|u| u == uuid) {
                                if self.bt_active_call_uuids.len() >= MAX_TRACKED_BT_CALLS {
                                    self.bt_active_call_uuids.remove(0);
                                }
                                self.bt_active_call_uuids.push(uuid.to_string());
                            }
                        } else {
                            self.bt_active_call_uuids.retain(|u| u != uuid);
                        }
                    } else {
                        self.bt_anon_call_active = call_is_active;
                    }
                    self.bt_call_active = self.compute_bt_call_active();
                    let any_active = self.bt_call_active;
                    events.push(Iap2Event::CallState(data));
                    if self.wifi_handoff_deferred.is_some() && (!any_active || audio_output_ready) {
                        events.push(Iap2Event::BtCallActivity { active: false });
                        self.emit_wifi_handoff(&mut out, &mut events, now);
                    } else {
                        events.push(Iap2Event::BtCallActivity { active: any_active });
                        if self.wifi_handoff_deferred.is_some()
                            && !matches!(
                                self.wifi_handoff_deferred,
                                Some(DeferredWifiHandoff::ActiveCall)
                            )
                        {
                            self.wifi_handoff_deferred = Some(DeferredWifiHandoff::ActiveCall);
                            events.push(Iap2Event::WifiCredentialsDeferred { call_active: true });
                        }
                    }
                } else {
                    events.push(Iap2Event::CallState(data));
                }
            }
            other_id => {
                events.push(Iap2Event::UnhandledMessage {
                    msg_id: other_id,
                    param_summary: msg.param_summary(),
                });
            }
        }

        Ok((out, events))
    }

    /// Encodes one or more NMEA 0183 sentences into iAP2 `LocationInformation` (`0xFFFB`).
    pub fn encode_location_information(sentences: &[String]) -> Vec<u8> {
        let mut msg = CsmMessage::new(MSG_LOCATION_INFO);
        for s in sentences {
            msg.push_cstr(0x0000, s);
        }
        msg.encode()
    }

    fn build_identification_info(&self) -> CsmMessage {
        let mut msg = CsmMessage::new(MSG_IDENTIFICATION_INFO);
        msg.push_cstr(0x0000, &self.cfg.name);
        msg.push_cstr(0x0001, &self.cfg.model);
        msg.push_cstr(0x0002, &self.cfg.manufacturer);
        msg.push_cstr(0x0003, &self.cfg.serial);
        msg.push_cstr(0x0004, &self.cfg.firmware_version);
        msg.push_cstr(0x0005, &self.cfg.hardware_version);

        match self.cfg.mode {
            Iap2TransportMode::BluetoothBootstrap => {
                if self.cfg.enable_call_state {
                    msg.push_u16_list(
                        0x0006,
                        &[
                            MSG_WIFI_CONFIG_INFO,
                            MSG_START_CALL_STATE,
                            MSG_STOP_CALL_STATE,
                        ],
                    );
                    msg.push_u16_list(0x0007, &[MSG_REQUEST_WIFI_CONFIG, MSG_CALL_STATE_UPDATE]);
                } else {
                    msg.push_u16_list(0x0006, &[MSG_WIFI_CONFIG_INFO]);
                    msg.push_u16_list(0x0007, &[MSG_REQUEST_WIFI_CONFIG]);
                }
            }
            Iap2TransportMode::WifiInSession => {
                // Omit 0x5702/0x5703 on Wi-Fi iAP2 so iOS accessoryd doesn't auto-send
                // spurious Wi-Fi credential requests over the already-active Wi-Fi link!
                let mut sent = Vec::new();
                let mut recv = Vec::new();
                if self.cfg.enable_location {
                    sent.push(MSG_LOCATION_INFO);
                    recv.push(MSG_START_LOCATION);
                    recv.push(MSG_STOP_LOCATION);
                }
                if self.cfg.enable_route_guidance {
                    sent.push(MSG_START_ROUTE_GUIDANCE);
                    sent.push(MSG_STOP_ROUTE_GUIDANCE);
                    recv.push(MSG_ROUTE_GUIDANCE_UPDATE);
                    recv.push(MSG_ROUTE_GUIDANCE_MANEUVER);
                }
                if self.cfg.enable_call_state {
                    sent.push(MSG_START_CALL_STATE);
                    sent.push(MSG_STOP_CALL_STATE);
                    recv.push(MSG_CALL_STATE_UPDATE);
                }
                msg.push_u16_list(0x0006, &sent);
                msg.push_u16_list(0x0007, &recv);
            }
        }

        msg.push_u8(0x0008, 0x02); // PowerProvidingCapability = Advanced
        msg.push_u16(0x0009, 0x0000); // MaxCurrent = 0 mA
        msg.push_cstr(0x000C, "en");
        msg.push_cstr(0x000D, "en");

        // 0x0011 (17) BluetoothTransportComponent
        let bt_group = vec![
            (0x0000, 1u16.to_be_bytes().to_vec()),
            (0x0001, b"IAP2-Bluetooth\0".to_vec()),
            (0x0002, Vec::new()), // TransportSupportsiAP2Connection
            (0x0003, self.cfg.bt_mac.to_vec()),
        ];
        msg.push_group(0x0011, &bt_group);

        // 0x0014 (20) VehicleInformationComponent
        let mut display_cstr = self.cfg.name.as_bytes().to_vec();
        if !display_cstr.ends_with(&[0]) {
            display_cstr.push(0);
        }
        let veh_group = vec![
            (0x0000, 1u16.to_be_bytes().to_vec()),
            (0x0001, b"VEH_INFO_USE\0".to_vec()),
            (0x0002, vec![0x00]), // EngineType = Gasoline
            (0x0006, display_cstr),
        ];
        msg.push_group(0x0014, &veh_group);

        // 0x0018 (24) WirelessCarPlayTransportComponent (sub-param 0x0004 = SupportsCarPlay!)
        let cp_group = vec![
            (0x0000, 2u16.to_be_bytes().to_vec()),
            (0x0001, b"IAP2-Wireless\0".to_vec()),
            (0x0002, Vec::new()), // TransportSupportsiAP2Connection
            (0x0004, Vec::new()), // TransportSupportsCarPlay
        ];
        msg.push_group(0x0018, &cp_group);

        if self.cfg.mode == Iap2TransportMode::WifiInSession {
            if self.cfg.enable_location {
                // 0x0016 (22) LocationInformationComponent (sub-params 17..23!)
                let loc_group = vec![
                    (0x0000, 4001u16.to_be_bytes().to_vec()),
                    (0x0001, b"LOC_USE\0".to_vec()),
                    (0x0011, Vec::new()), // $GPGGA (17)
                    (0x0012, Vec::new()), // $GPRMC (18)
                    (0x0017, Vec::new()), // $GPHDT (23)
                ];
                msg.push_group(0x0016, &loc_group);
            }
            if self.cfg.enable_route_guidance {
                // 0x001E (30) RouteGuidanceDisplayComponent
                let rg_group = vec![
                    (0x0000, ROUTE_GUIDANCE_COMPONENT_ID.to_be_bytes().to_vec()),
                    (0x0001, b"HUD\0".to_vec()),
                    (0x0002, 48u16.to_be_bytes().to_vec()),
                    (0x0003, 48u16.to_be_bytes().to_vec()),
                    (0x0004, 48u16.to_be_bytes().to_vec()),
                    (0x0005, 64u16.to_be_bytes().to_vec()),
                    (0x0006, 32u16.to_be_bytes().to_vec()),
                    (0x0007, 64u16.to_be_bytes().to_vec()),
                    (0x0008, 16u16.to_be_bytes().to_vec()),
                ];
                msg.push_group(0x001E, &rg_group);
            }
        }

        msg
    }

    fn build_wifi_config_info(&self) -> CsmMessage {
        let mut msg = CsmMessage::new(MSG_WIFI_CONFIG_INFO);
        msg.push_raw(0x0000, &self.cfg.wifi_bssid);
        msg.push_cstr(0x0001, &self.cfg.wifi_ssid);
        msg.push_cstr(0x0002, &self.cfg.wifi_passphrase);
        msg.push_u8(0x0003, 0x02); // WPA/WPA2 Personal
        msg.push_u8(0x0004, self.cfg.wifi_channel);
        msg
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cprx_mfi::MockMfiProvider;

    #[test]
    fn vector_3_location_information_exact_bytes() {
        let frame =
            Iap2ControlSession::encode_location_information(&["$GPHDT,180.5,T*39\r\n".to_string()]);
        assert_eq!(frame.len(), 30);
        assert_eq!(
            &frame[0..10],
            &[0x40, 0x40, 0x00, 0x1E, 0xFF, 0xFB, 0x00, 0x18, 0x00, 0x00]
        );
        assert_eq!(&frame[10..29], b"$GPHDT,180.5,T*39\r\n");
        assert_eq!(frame[29], 0x00);
    }

    #[test]
    fn full_bt_bootstrap_auth_identify_and_wifi_handoff() {
        let mfi = MockMfiProvider::new(vec![0x30; 128], vec![0xAA; 128]);
        let cfg = Iap2SessionConfig {
            mode: Iap2TransportMode::BluetoothBootstrap,
            name: "CarPlay".into(),
            model: "cprxd-1".into(),
            manufacturer: "cprxd".into(),
            serial: "GL00112233".into(),
            firmware_version: "0.1.0".into(),
            hardware_version: "1.0".into(),
            bt_mac: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            wifi_bssid: [0x02, 0x11, 0x22, 0x33, 0x44, 0x56],
            wifi_ssid: "CarPlay-AP".into(),
            wifi_passphrase: "test-passphrase-123".into(),
            wifi_channel: 6,
            enable_location: true,
            enable_route_guidance: true,
            enable_call_state: true,
        };
        let mut sess = Iap2ControlSession::new(cfg);

        // 1. Cert request
        let (out, _) = sess
            .handle_message(&CsmMessage::new(MSG_REQUEST_AUTH_CERT).encode(), &mfi)
            .unwrap();
        let cert_msg = CsmMessage::decode(&out[0]).unwrap();
        assert_eq!(cert_msg.msg_id, MSG_AUTH_CERT);
        assert_eq!(cert_msg.find(0x0000).unwrap().len(), 128);

        // 2. Challenge sign
        let mut ch_req = CsmMessage::new(MSG_REQUEST_AUTH_CHALLENGE);
        ch_req.push_raw(0x0000, &[0x55; 20]);
        let (out, _) = sess.handle_message(&ch_req.encode(), &mfi).unwrap();
        let resp = CsmMessage::decode(&out[0]).unwrap();
        assert_eq!(resp.msg_id, MSG_AUTH_RESPONSE);
        assert_eq!(resp.find(0x0000).unwrap(), &[0xAA; 128]);

        // 3. StartIdentification -> IdentificationInformation with 0x0018 WirelessCarPlay + 0x0014 VehicleInfo
        let (out, _) = sess
            .handle_message(&CsmMessage::new(MSG_START_IDENTIFICATION).encode(), &mfi)
            .unwrap();
        let id_msg = CsmMessage::decode(&out[0]).unwrap();
        assert_eq!(id_msg.msg_id, MSG_IDENTIFICATION_INFO);
        assert!(id_msg.find(0x0011).is_some());
        assert!(id_msg.find(0x0014).is_some());
        assert!(id_msg.find(0x0018).is_some());
        assert!(id_msg.find(0x001B).is_none());
        assert!(
            id_msg.find(0x0016).is_none(),
            "BT bootstrap must not declare Wi-Fi Location"
        );

        // 4. RequestAccessoryWiFiConfigurationInformation -> 0x5703
        let (out, evs) = sess
            .handle_message(&CsmMessage::new(MSG_REQUEST_WIFI_CONFIG).encode(), &mfi)
            .unwrap();
        assert_eq!(evs, vec![Iap2Event::WifiCredentialsSent]);
        let wifi = CsmMessage::decode(&out[0]).unwrap();
        assert_eq!(wifi.msg_id, MSG_WIFI_CONFIG_INFO);
        assert_eq!(
            wifi.find(0x0000).unwrap(),
            &[0x02, 0x11, 0x22, 0x33, 0x44, 0x56]
        );
        assert_eq!(wifi.find_str(0x0001).as_deref(), Some("CarPlay-AP"));
        assert_eq!(wifi.find_u8(0x0003), Some(0x02));
        assert_eq!(wifi.find_u8(0x0004), Some(6));

        // 5. Duplicate 0x5702 within 5 s must be debounced (zero 2nd 0x5703 -> zero iOS scan abort!)
        let (out2, evs2) = sess
            .handle_message(&CsmMessage::new(MSG_REQUEST_WIFI_CONFIG).encode(), &mfi)
            .unwrap();
        assert!(out2.is_empty());
        assert!(evs2.is_empty());
    }

    #[test]
    fn start_location_information_handles_min_interval_filter_params_and_component_id_fallback() {
        let mfi = MockMfiProvider::new(vec![0x30; 128], vec![0xAA; 128]);
        let cfg = Iap2SessionConfig {
            mode: Iap2TransportMode::WifiInSession,
            name: "CarPlay".into(),
            model: "cprxd-1".into(),
            manufacturer: "cprxd".into(),
            serial: "GL00112233".into(),
            firmware_version: "0.1.0".into(),
            hardware_version: "1.0".into(),
            bt_mac: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            wifi_bssid: [0x02, 0x11, 0x22, 0x33, 0x44, 0x56],
            wifi_ssid: "CarPlay-AP".into(),
            wifi_passphrase: "test-passphrase-123".into(),
            wifi_channel: 11,
            enable_location: true,
            enable_route_guidance: true,
            enable_call_state: true,
        };
        let mut sess = Iap2ControlSession::new(cfg);

        // 1) iOS sends 0xFFFA with ComponentID (0x0000) + min-interval filter params (0x8001/0x8002/0x8007)
        let mut req1 = CsmMessage::new(MSG_START_LOCATION);
        req1.push_u16(0x0000, 4001);
        req1.push_u16(0x8001, 1000); // GPGGA min interval ms
        req1.push_u16(0x8002, 1000); // GPRMC min interval ms
        req1.push_u16(0x8007, 1000); // GPHDT min interval ms
        let (_, evs1) = sess.handle_message(&req1.encode(), &mfi).unwrap();
        assert_eq!(
            evs1,
            vec![Iap2Event::LocationControl {
                active: true,
                mask: LocationMask {
                    gpgga: true,
                    gprmc: true,
                    gphdt: true,
                },
                raw_param_ids: vec![0x0000, 0x8001, 0x8002, 0x8007],
            }]
        );

        // 2) Selective filter params (0x8001 + 0x8002 only) keeps gphdt=false
        let mut req2 = CsmMessage::new(MSG_START_LOCATION);
        req2.push_u16(0x0000, 4001);
        req2.push_u16(0x8001, 1000);
        req2.push_u16(0x8002, 1000);
        let (_, evs2) = sess.handle_message(&req2.encode(), &mfi).unwrap();
        assert_eq!(
            evs2,
            vec![Iap2Event::LocationControl {
                active: true,
                mask: LocationMask {
                    gpgga: true,
                    gprmc: true,
                    gphdt: false,
                },
                raw_param_ids: vec![0x0000, 0x8001, 0x8002],
            }]
        );

        // 3) ComponentID-only 0xFFFA falls back to all advertised sentences (never all-false!)
        let mut req3 = CsmMessage::new(MSG_START_LOCATION);
        req3.push_u16(0x0000, 4001);
        let (_, evs3) = sess.handle_message(&req3.encode(), &mfi).unwrap();
        assert_eq!(
            evs3,
            vec![Iap2Event::LocationControl {
                active: true,
                mask: LocationMask {
                    gpgga: true,
                    gprmc: true,
                    gphdt: true,
                },
                raw_param_ids: vec![0x0000],
            }]
        );

        // 4) StopLocationInformation (0xFFFC) clears mask and deactivates
        let (_, evs4) = sess
            .handle_message(&CsmMessage::new(MSG_STOP_LOCATION).encode(), &mfi)
            .unwrap();
        assert_eq!(
            evs4,
            vec![Iap2Event::LocationControl {
                active: false,
                mask: LocationMask::default(),
                raw_param_ids: Vec::new(),
            }]
        );
    }

    #[test]
    fn start_route_guidance_includes_component_id_5001_after_identification_accepted() {
        let mfi = MockMfiProvider::new(vec![0x30; 128], vec![0xAA; 128]);
        let cfg = Iap2SessionConfig {
            mode: Iap2TransportMode::WifiInSession,
            name: "CarPlay".into(),
            model: "cprxd-1".into(),
            manufacturer: "cprxd".into(),
            serial: "CP00112233".into(),
            firmware_version: "0.1.0".into(),
            hardware_version: "1.0".into(),
            bt_mac: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            wifi_bssid: [0x02, 0x11, 0x22, 0x33, 0x44, 0x56],
            wifi_ssid: "CarPlay-AP".into(),
            wifi_passphrase: "test-passphrase-123".into(),
            wifi_channel: 11,
            enable_location: true,
            enable_route_guidance: true,
            enable_call_state: true,
        };
        let mut sess = Iap2ControlSession::new(cfg);

        // 1) IdentificationInformation declares 0x001E RouteGuidanceDisplayComponent with ID 5001
        let (id_out, _) = sess
            .handle_message(&CsmMessage::new(MSG_START_IDENTIFICATION).encode(), &mfi)
            .unwrap();
        let id_msg = CsmMessage::decode(&id_out[0]).unwrap();
        let rg_group = id_msg
            .find(0x001E)
            .expect("0x001E RouteGuidanceDisplayComponent must be declared");
        // First sub-param inside 0x001E group: [len=0x0006][id=0x0000][val=5001u16 BE]
        assert_eq!(&rg_group[0..6], &[0x00, 0x06, 0x00, 0x00, 0x13, 0x89]);

        // 2) IdentificationAccepted sends 0x5200 WITH required ComponentID 0x0000 = 5001u16
        let (acc_out, evs) = sess
            .handle_message(&CsmMessage::new(MSG_IDENTIFICATION_ACCEPTED).encode(), &mfi)
            .unwrap();
        assert_eq!(evs, vec![Iap2Event::Identified]);
        assert_eq!(acc_out.len(), 2);
        let start_rg = CsmMessage::decode(&acc_out[0]).unwrap();
        assert_eq!(start_rg.msg_id, MSG_START_ROUTE_GUIDANCE);
        assert_eq!(start_rg.find_u16(0x0000), Some(ROUTE_GUIDANCE_COMPONENT_ID));
        let start_call = CsmMessage::decode(&acc_out[1]).unwrap();
        assert_eq!(start_call.msg_id, MSG_START_CALL_STATE);

        // 3) Helper build_stop_route_guidance encodes 0x5203 with ComponentID 0x0000 = 5001u16
        let stop_rg =
            CsmMessage::decode(&Iap2ControlSession::build_stop_route_guidance().encode()).unwrap();
        assert_eq!(stop_rg.msg_id, MSG_STOP_ROUTE_GUIDANCE);
        assert_eq!(stop_rg.find_u16(0x0000), Some(ROUTE_GUIDANCE_COMPONENT_ID));
    }

    #[test]
    fn route_guidance_0x5201_and_indexed_0x5202_cache_roundtrip_and_no_route_clear() {
        let mfi = MockMfiProvider::new(vec![0x30; 128], vec![0xAA; 128]);
        let cfg = Iap2SessionConfig {
            mode: Iap2TransportMode::WifiInSession,
            name: "CarPlay".into(),
            model: "cprxd-1".into(),
            manufacturer: "cprxd".into(),
            serial: "CP00112233".into(),
            firmware_version: "0.1.0".into(),
            hardware_version: "1.0".into(),
            bt_mac: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            wifi_bssid: [0x02, 0x11, 0x22, 0x33, 0x44, 0x56],
            wifi_ssid: "CarPlay-AP".into(),
            wifi_passphrase: "test-passphrase-123".into(),
            wifi_channel: 11,
            enable_location: true,
            enable_route_guidance: true,
            enable_call_state: false,
        };
        let mut sess = Iap2ControlSession::new(cfg);

        // 1) Initial 0x5201 with u64 ETA/distance, repeated 0x000D selecting maneuver index 0
        let mut upd0 = CsmMessage::new(MSG_ROUTE_GUIDANCE_UPDATE);
        upd0.push_u16(0x0000, ROUTE_GUIDANCE_COMPONENT_ID);
        upd0.push_u8(0x0001, 1); // RouteSet
        upd0.push_u8(0x0002, 2); // Prepare
        upd0.push_cstr(0x0003, "Oak Ave");
        upd0.push_cstr(0x0004, "Airport");
        upd0.push_u64(0x0005, 1_765_318_800);
        upd0.push_u64(0x0006, 900); // TimeRemainingToDestination (u64)
        upd0.push_u64(0x0007, 12_400); // DistanceRemaining (u64)
        upd0.push_cstr(0x0008, "12.4 km");
        upd0.push_u8(0x0009, 0);
        upd0.push_u64(0x000A, 350); // DistanceRemainingToNextManeuver (u64)
        upd0.push_cstr(0x000B, "350 m");
        upd0.push_u8(0x000C, 2); // Meters
        upd0.push_u16(0x000D, 0); // repeated 0x000D: first active index = 0
        upd0.push_u16(0x000D, 1);
        upd0.push_u16(0x000E, 2);
        upd0.push_cstr(0x0010, "Maps");
        upd0.push_u8(0x0011, 1);

        let (_, evs0) = sess.handle_message(&upd0.encode(), &mfi).unwrap();
        assert_eq!(evs0.len(), 1);
        let Iap2Event::RouteGuidance(rg0) = &evs0[0] else {
            panic!("expected RouteGuidance");
        };
        assert_eq!(rg0.route_state, 1);
        assert_eq!(rg0.maneuver_state, Some(2));
        assert_eq!(rg0.current_road.as_deref(), Some("Oak Ave"));
        assert_eq!(rg0.destination.as_deref(), Some("Airport"));
        assert_eq!(rg0.estimated_time_of_arrival, Some(1_765_318_800));
        assert_eq!(rg0.eta_seconds, Some(900));
        assert_eq!(rg0.distance_remaining_m, Some(12_400));
        assert_eq!(rg0.distance_remaining_display.as_deref(), Some("12.4 km"));
        assert_eq!(rg0.distance_remaining_units, Some(0));
        assert_eq!(rg0.distance_m, Some(350));
        assert_eq!(rg0.distance_display.as_deref(), Some("350 m"));
        assert_eq!(rg0.distance_units, Some(2));
        assert_eq!(rg0.active_maneuver_index, Some(0));
        assert_eq!(rg0.maneuver_count, Some(2));
        assert_eq!(rg0.source_name.as_deref(), Some("Maps"));
        assert_eq!(rg0.source_supports_route_guidance, Some(true));
        assert_eq!(rg0.raw_msg_id, MSG_ROUTE_GUIDANCE_UPDATE);
        assert!(!rg0.raw_param_summary.is_empty());

        // 2) 0x5202 for active index 0 -> updates live guidance and emits RouteGuidance!
        //    Verify 0x0007 (DistanceBetweenManeuverDisplayUnits=4) is NOT misread as exit_number!
        let mut man0 = CsmMessage::new(MSG_ROUTE_GUIDANCE_MANEUVER);
        man0.push_u16(0x0000, ROUTE_GUIDANCE_COMPONENT_ID);
        man0.push_u16(0x0001, 0);
        man0.push_cstr(0x0002, "Turn left onto Main St");
        man0.push_u8(0x0003, 1); // Left
        man0.push_cstr(0x0004, "Main St");
        man0.push_u32(0x0005, 500);
        man0.push_cstr(0x0006, "500 ft");
        man0.push_u8(0x0007, 4); // Feet — MUST NOT become exit_number!
        man0.push_u8(0x0008, 0); // Right-hand driving -> driving_side_left=false
        man0.push_u8(0x0009, 0); // Intersection

        let (_, evs_m0) = sess.handle_message(&man0.encode(), &mfi).unwrap();
        let Iap2Event::RouteGuidance(rg_m0) = &evs_m0[0] else {
            panic!("expected RouteGuidance on active index 0");
        };
        assert_eq!(rg_m0.maneuver_type, Some(1));
        assert_eq!(rg_m0.road_name.as_deref(), Some("Main St"));
        assert_eq!(
            rg_m0.maneuver_description.as_deref(),
            Some("Turn left onto Main St")
        );
        assert_eq!(rg_m0.driving_side_left, Some(false));
        assert_eq!(rg_m0.junction_type, Some(0));
        assert_eq!(rg_m0.exit_number, None);
        assert_eq!(rg_m0.distance_m, Some(350)); // live countdown preserved

        // 3) 0x5202 for future non-active index 1 (roundabout, LHD, negative signed i16 angle -90,
        //    ExitInfo="Exit 2") -> cached quietly without clobbering active index 0!
        let mut man1 = CsmMessage::new(MSG_ROUTE_GUIDANCE_MANEUVER);
        man1.push_u16(0x0000, ROUTE_GUIDANCE_COMPONENT_ID);
        man1.push_u16(0x0001, 1);
        man1.push_cstr(0x0002, "Take the 2nd exit onto Elm St");
        man1.push_u16(0x0003, 29); // RoundaboutExit2
        man1.push_cstr(0x0004, "Elm St");
        man1.push_u8(0x0008, 1); // Left-hand driving -> driving_side_left=true
        man1.push_u8(0x0009, 1); // Roundabout
        man1.push_i16(0x000B, -90); // negative signed i16 angle
        man1.push_cstr(0x000C, "Exit 2");

        let (_, evs_m1) = sess.handle_message(&man1.encode(), &mfi).unwrap();
        assert!(matches!(
            &evs_m1[0],
            Iap2Event::RouteGuidanceManeuverCached {
                index: 1,
                active_index: Some(0),
                maneuver_type: Some(29),
                ..
            }
        ));

        // 4) 0x5201 with packed 4-byte 0x000D selecting [1, 2] + u32 distance activates cached index 1!
        let mut upd1 = CsmMessage::new(MSG_ROUTE_GUIDANCE_UPDATE);
        upd1.push_u16(0x0000, ROUTE_GUIDANCE_COMPONENT_ID);
        upd1.push_u8(0x0001, 1);
        upd1.push_u8(0x0002, 3); // Execute
        upd1.push_u32(0x000A, 120); // u32 width
        upd1.push_cstr(0x000B, "120 m");
        upd1.push_u8(0x000C, 2);
        upd1.push_u16_list(0x000D, &[1, 2]); // single packed multi-u16 param

        let (_, evs1) = sess.handle_message(&upd1.encode(), &mfi).unwrap();
        let Iap2Event::RouteGuidance(rg1) = &evs1[0] else {
            panic!("expected RouteGuidance selecting index 1");
        };
        assert_eq!(rg1.active_maneuver_index, Some(1));
        assert_eq!(rg1.maneuver_state, Some(3));
        assert_eq!(rg1.distance_m, Some(120));
        assert_eq!(rg1.distance_display.as_deref(), Some("120 m"));
        assert_eq!(rg1.maneuver_type, Some(29));
        assert_eq!(rg1.road_name.as_deref(), Some("Elm St"));
        assert_eq!(rg1.driving_side_left, Some(true));
        assert_eq!(rg1.junction_type, Some(1));
        assert_eq!(rg1.junction_exit_angle_deg, Some(-90));
        assert_eq!(rg1.exit_info.as_deref(), Some("Exit 2"));
        assert_eq!(rg1.exit_number, Some(2));

        // 5) 1-byte signed angle (-45i8) also decodes cleanly via find_i16_flex
        let mut man1_i8 = CsmMessage::new(MSG_ROUTE_GUIDANCE_MANEUVER);
        man1_i8.push_u16(0x0001, 1);
        man1_i8.push_u8(0x0003, 6);
        man1_i8.push_u8(0x000B, (-45i8) as u8);
        man1_i8.push_cstr(0x000C, "North"); // non-numeric ExitInfo -> exit_number=None
        let (_, evs_i8) = sess.handle_message(&man1_i8.encode(), &mfi).unwrap();
        let Iap2Event::RouteGuidance(rg_i8) = &evs_i8[0] else {
            panic!("expected RouteGuidance");
        };
        assert_eq!(rg_i8.junction_exit_angle_deg, Some(-45));
        assert_eq!(rg_i8.exit_info.as_deref(), Some("North"));
        assert_eq!(rg_i8.exit_number, None);

        // 6) NoRouteSet (0x0001 = 0) clears maneuver cache and all stale route/maneuver fields!
        let mut clear_upd = CsmMessage::new(MSG_ROUTE_GUIDANCE_UPDATE);
        clear_upd.push_u16(0x0000, ROUTE_GUIDANCE_COMPONENT_ID);
        clear_upd.push_u8(0x0001, 0); // NoRouteSet
        let (_, evs_clr) = sess.handle_message(&clear_upd.encode(), &mfi).unwrap();
        let Iap2Event::RouteGuidance(rg_clr) = &evs_clr[0] else {
            panic!("expected RouteGuidance on NoRouteSet");
        };
        assert_eq!(rg_clr.route_state, 0);
        assert_eq!(rg_clr.active_maneuver_index, None);
        assert_eq!(rg_clr.distance_m, None);
        assert_eq!(rg_clr.distance_display, None);
        assert_eq!(rg_clr.maneuver_type, None);
        assert_eq!(rg_clr.road_name, None);
        assert_eq!(rg_clr.exit_number, None);
        assert_eq!(rg_clr.junction_type, None);
        assert_eq!(rg_clr.junction_exit_angle_deg, None);
        assert_eq!(rg_clr.driving_side_left, None);
        assert_eq!(rg_clr.maneuver_description, None);

        // Selecting index 0 on a brand-new route MUST NOT resurrect cleared prior-trip index 0!
        let mut new_trip = CsmMessage::new(MSG_ROUTE_GUIDANCE_UPDATE);
        new_trip.push_u8(0x0001, 1);
        new_trip.push_u16(0x000D, 0);
        let (_, evs_new) = sess.handle_message(&new_trip.encode(), &mfi).unwrap();
        let Iap2Event::RouteGuidance(rg_new) = &evs_new[0] else {
            panic!("expected RouteGuidance");
        };
        assert_eq!(rg_new.maneuver_type, None);
        assert_eq!(rg_new.road_name, None);

        // 7) 0x5201 param 0x0011 (SourceSupportsRouteGuidance) accepts both 2-byte u16 (iOS 15.8)
        //    and 1-byte u8 encodings cleanly via find_u16_flex.
        let mut sup_u16_true = CsmMessage::new(MSG_ROUTE_GUIDANCE_UPDATE);
        sup_u16_true.push_u16(0x0011, 1);
        let (_, evs_sup1) = sess.handle_message(&sup_u16_true.encode(), &mfi).unwrap();
        let Iap2Event::RouteGuidance(rg_sup1) = &evs_sup1[0] else {
            panic!("expected RouteGuidance");
        };
        assert_eq!(rg_sup1.source_supports_route_guidance, Some(true));

        let mut sup_u16_false = CsmMessage::new(MSG_ROUTE_GUIDANCE_UPDATE);
        sup_u16_false.push_u16(0x0011, 0);
        let (_, evs_sup0) = sess.handle_message(&sup_u16_false.encode(), &mfi).unwrap();
        let Iap2Event::RouteGuidance(rg_sup0) = &evs_sup0[0] else {
            panic!("expected RouteGuidance");
        };
        assert_eq!(rg_sup0.source_supports_route_guidance, Some(false));

        let mut sup_u8_true = CsmMessage::new(MSG_ROUTE_GUIDANCE_UPDATE);
        sup_u8_true.push_u8(0x0011, 1);
        let (_, evs_sup8) = sess.handle_message(&sup_u8_true.encode(), &mfi).unwrap();
        let Iap2Event::RouteGuidance(rg_sup8) = &evs_sup8[0] else {
            panic!("expected RouteGuidance");
        };
        assert_eq!(rg_sup8.source_supports_route_guidance, Some(true));

        // 8) Unknown msg_id emits UnhandledMessage with bounded param summary
        let mut unk = CsmMessage::new(0x5999);
        unk.push_u16(0x0000, 1234);
        unk.push_u8(0x0005, 7);
        let (_, evs_unk) = sess.handle_message(&unk.encode(), &mfi).unwrap();
        assert_eq!(
            evs_unk,
            vec![Iap2Event::UnhandledMessage {
                msg_id: 0x5999,
                param_summary: vec![(0x0000, 2), (0x0005, 1)],
            }]
        );
    }

    #[test]
    fn bt_call_state_deferral_covers_ready_active_call_release_hangup_and_probe_timeout() {
        let mfi = MockMfiProvider::new(vec![0x30; 64], vec![0xAA; 64]);
        let make_bt_cfg = |enable_call_state: bool| Iap2SessionConfig {
            mode: Iap2TransportMode::BluetoothBootstrap,
            name: "CarPlay".into(),
            model: "cprxd-1".into(),
            manufacturer: "cprxd".into(),
            serial: "CP00112233".into(),
            firmware_version: "0.3.0".into(),
            hardware_version: "1.0".into(),
            bt_mac: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            wifi_bssid: [0x02, 0x11, 0x22, 0x33, 0x44, 0x56],
            wifi_ssid: "CarPlay-AP".into(),
            wifi_passphrase: "test-passphrase-123".into(),
            wifi_channel: 6,
            enable_location: false,
            enable_route_guidance: false,
            enable_call_state,
        };
        let call_msg = |status: u8| {
            let mut m = CsmMessage::new(MSG_CALL_STATE_UPDATE);
            m.push_u8(0x0002, status);
            m.encode()
        };
        let t0 = Instant::now();

        // Status classification helper check (1..=5 active; 0 Disconnected, 6 Disconnecting inactive)
        assert!(!is_call_state_active(0));
        for active in 1..=5 {
            assert!(is_call_state_active(active));
        }
        assert!(!is_call_state_active(6));

        // (a) audio_output_ready=true -> 0 ms immediate 0x5703, zero 0x4154/0x4155/0x4156 overhead
        let mut sess_ready = Iap2ControlSession::new(make_bt_cfg(false));
        let (id_out, _) = sess_ready
            .handle_message_with_readiness(
                &CsmMessage::new(MSG_START_IDENTIFICATION).encode(),
                &mfi,
                true,
                t0,
            )
            .unwrap();
        let id_csm = CsmMessage::decode(&id_out[0]).unwrap();
        assert_eq!(
            id_csm.find(0x0006).unwrap(),
            &MSG_WIFI_CONFIG_INFO.to_be_bytes()
        );
        assert_eq!(
            id_csm.find(0x0007).unwrap(),
            &MSG_REQUEST_WIFI_CONFIG.to_be_bytes()
        );
        let (acc_out, _) = sess_ready
            .handle_message_with_readiness(
                &CsmMessage::new(MSG_IDENTIFICATION_ACCEPTED).encode(),
                &mfi,
                true,
                t0,
            )
            .unwrap();
        assert!(acc_out.is_empty());
        let (wifi_out, wifi_evs) = sess_ready
            .handle_message_with_readiness(
                &CsmMessage::new(MSG_REQUEST_WIFI_CONFIG).encode(),
                &mfi,
                true,
                t0,
            )
            .unwrap();
        assert_eq!(wifi_evs, vec![Iap2Event::WifiCredentialsSent]);
        assert_eq!(wifi_out.len(), 1);
        assert_eq!(
            CsmMessage::decode(&wifi_out[0]).unwrap().msg_id,
            MSG_WIFI_CONFIG_INFO
        );
        assert!(!sess_ready.has_deferred_wifi_handoff());

        // (b) audio_output_ready=false + 0x4155 Active -> 0x5703 deferred;
        // (c) set_audio_output_ready(true) releases deferred 0x5703 + 0x4156 immediately!
        let mut sess_call = Iap2ControlSession::new(make_bt_cfg(true));
        let (id_out2, _) = sess_call
            .handle_message_with_readiness(
                &CsmMessage::new(MSG_START_IDENTIFICATION).encode(),
                &mfi,
                false,
                t0,
            )
            .unwrap();
        let id_csm2 = CsmMessage::decode(&id_out2[0]).unwrap();
        let sent_ids: Vec<u16> = id_csm2
            .find(0x0006)
            .unwrap()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_be_bytes(c))
            .collect();
        let recv_ids: Vec<u16> = id_csm2
            .find(0x0007)
            .unwrap()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_be_bytes(c))
            .collect();
        assert_eq!(
            sent_ids,
            vec![
                MSG_WIFI_CONFIG_INFO,
                MSG_START_CALL_STATE,
                MSG_STOP_CALL_STATE
            ]
        );
        assert_eq!(
            recv_ids,
            vec![MSG_REQUEST_WIFI_CONFIG, MSG_CALL_STATE_UPDATE]
        );

        let (acc_out2, _) = sess_call
            .handle_message_with_readiness(
                &CsmMessage::new(MSG_IDENTIFICATION_ACCEPTED).encode(),
                &mfi,
                false,
                t0,
            )
            .unwrap();
        assert_eq!(acc_out2.len(), 1);
        assert_eq!(
            CsmMessage::decode(&acc_out2[0]).unwrap().msg_id,
            MSG_START_CALL_STATE
        );

        let (call_out, call_evs) = sess_call
            .handle_message_with_readiness(&call_msg(4), &mfi, false, t0)
            .unwrap();
        assert!(call_out.is_empty());
        assert!(matches!(call_evs[0], Iap2Event::CallState(ref c) if c.status == 4));

        let (def_out, def_evs) = sess_call
            .handle_message_with_readiness(
                &CsmMessage::new(MSG_REQUEST_WIFI_CONFIG).encode(),
                &mfi,
                false,
                t0,
            )
            .unwrap();
        assert!(def_out.is_empty());
        assert_eq!(
            def_evs,
            vec![Iap2Event::WifiCredentialsDeferred { call_active: true }]
        );
        assert!(sess_call.has_deferred_wifi_handoff());
        // Must remain deferred even well past 250 ms while call is active & audio not ready
        let (still_out, still_evs) =
            sess_call.poll_deferred_handoff(false, t0 + Duration::from_secs(60));
        assert!(still_out.is_empty());
        assert!(still_evs.is_empty());
        assert!(sess_call.has_deferred_wifi_handoff());

        // Flipping audio_output_ready=true flushes 0x5703 + 0x4156 immediately
        let (rel_out, rel_evs) =
            sess_call.poll_deferred_handoff(true, t0 + Duration::from_secs(61));
        assert_eq!(rel_evs, vec![Iap2Event::WifiCredentialsSent]);
        assert_eq!(rel_out.len(), 2);
        assert_eq!(
            CsmMessage::decode(&rel_out[0]).unwrap().msg_id,
            MSG_WIFI_CONFIG_INFO
        );
        assert_eq!(
            CsmMessage::decode(&rel_out[1]).unwrap().msg_id,
            MSG_STOP_CALL_STATE
        );
        assert!(!sess_call.has_deferred_wifi_handoff());

        // (d) 0x5702 arrives BEFORE 0x4155 -> bounded probe upgraded by 0x4155 Active -> released
        //     immediately on 0x4155 Disconnected even while audio_output_ready remains false!
        let mut sess_hangup = Iap2ControlSession::new(make_bt_cfg(true));
        let _ = sess_hangup
            .handle_message_with_readiness(
                &CsmMessage::new(MSG_IDENTIFICATION_ACCEPTED).encode(),
                &mfi,
                false,
                t0,
            )
            .unwrap();
        let (p_out, p_evs) = sess_hangup
            .handle_message_with_readiness(
                &CsmMessage::new(MSG_REQUEST_WIFI_CONFIG).encode(),
                &mfi,
                false,
                t0,
            )
            .unwrap();
        assert!(p_out.is_empty());
        assert_eq!(
            p_evs,
            vec![Iap2Event::WifiCredentialsDeferred { call_active: false }]
        );
        // Active call arrives at +40 ms -> upgrades probe to ActiveCall deferral
        let (a_out, a_evs) = sess_hangup
            .handle_message_with_readiness(
                &call_msg(2),
                &mfi,
                false,
                t0 + Duration::from_millis(40),
            )
            .unwrap();
        assert!(a_out.is_empty());
        assert!(a_evs.contains(&Iap2Event::WifiCredentialsDeferred { call_active: true }));
        let (hold_out, _) = sess_hangup.poll_deferred_handoff(false, t0 + Duration::from_secs(5));
        assert!(hold_out.is_empty());
        // Call ends (status=0 Disconnected) -> immediately flushes 0x5703 + 0x4156!
        let (h_out, h_evs) = sess_hangup
            .handle_message_with_readiness(&call_msg(0), &mfi, false, t0 + Duration::from_secs(6))
            .unwrap();
        assert!(h_evs.contains(&Iap2Event::WifiCredentialsSent));
        assert_eq!(h_out.len(), 2);
        assert_eq!(
            CsmMessage::decode(&h_out[0]).unwrap().msg_id,
            MSG_WIFI_CONFIG_INFO
        );
        assert_eq!(
            CsmMessage::decode(&h_out[1]).unwrap().msg_id,
            MSG_STOP_CALL_STATE
        );

        // (e) Non-call pre-wake safety bound: if peer never sends 0x4155, bounded 250 ms probe
        //     releases 0x5703 automatically so pre-wake never hangs!
        let mut sess_probe = Iap2ControlSession::new(make_bt_cfg(true));
        let _ = sess_probe
            .handle_message_with_readiness(
                &CsmMessage::new(MSG_IDENTIFICATION_ACCEPTED).encode(),
                &mfi,
                false,
                t0,
            )
            .unwrap();
        let (w_out, _) = sess_probe
            .handle_message_with_readiness(
                &CsmMessage::new(MSG_REQUEST_WIFI_CONFIG).encode(),
                &mfi,
                false,
                t0,
            )
            .unwrap();
        assert!(w_out.is_empty());
        let (early_out, _) =
            sess_probe.poll_deferred_handoff(false, t0 + Duration::from_millis(200));
        assert!(early_out.is_empty());
        let (tm_out, tm_evs) = sess_probe.poll_deferred_handoff(false, t0 + BT_CALL_PROBE_TIMEOUT);
        assert_eq!(tm_evs, vec![Iap2Event::WifiCredentialsSent]);
        assert_eq!(tm_out.len(), 2);
        assert_eq!(
            CsmMessage::decode(&tm_out[0]).unwrap().msg_id,
            MSG_WIFI_CONFIG_INFO
        );
        assert_eq!(
            CsmMessage::decode(&tm_out[1]).unwrap().msg_id,
            MSG_STOP_CALL_STATE
        );

        // (f) Late in-flight 0x4155 Active arriving AFTER 0x5703 + 0x4156 were already emitted
        //     (either via probe timeout OR audio_output_ready=true) MUST be ignored completely!
        let call_uuid_msg = |uuid: &str, status: u8| {
            let mut m = CsmMessage::new(MSG_CALL_STATE_UPDATE);
            m.push_u8(0x0002, status);
            m.push_cstr(0x0004, uuid);
            m.encode()
        };
        let (late_tm_out, late_tm_evs) = sess_probe
            .handle_message_with_readiness(
                &call_uuid_msg("uuid-late-probe", 4),
                &mfi,
                false,
                t0 + BT_CALL_PROBE_TIMEOUT + Duration::from_millis(20),
            )
            .unwrap();
        assert!(late_tm_out.is_empty());
        assert!(
            late_tm_evs.is_empty(),
            "late 0x4155 after probe timeout + 0x4156 must be ignored, got {late_tm_evs:?}"
        );
        assert!(!sess_probe.bt_call_active);

        let (late_rel_out, late_rel_evs) = sess_call
            .handle_message_with_readiness(
                &call_uuid_msg("uuid-late-ready", 4),
                &mfi,
                false,
                t0 + Duration::from_secs(62),
            )
            .unwrap();
        assert!(late_rel_out.is_empty());
        assert!(
            late_rel_evs.is_empty(),
            "late 0x4155 after audio_output_ready release + 0x4156 must be ignored, got {late_rel_evs:?}"
        );
        assert!(!sess_call.bt_call_active);

        // (g) Multi-call / call-waiting CallUUID tracking:
        //     uuid-1 Active + uuid-2 Ringing + uuid-2 Disconnected MUST stay deferred until uuid-1 ends!
        let mut sess_multi = Iap2ControlSession::new(make_bt_cfg(true));
        let _ = sess_multi
            .handle_message_with_readiness(
                &CsmMessage::new(MSG_IDENTIFICATION_ACCEPTED).encode(),
                &mfi,
                false,
                t0,
            )
            .unwrap();
        let (_, m1_evs) = sess_multi
            .handle_message_with_readiness(&call_uuid_msg("uuid-1", 4), &mfi, false, t0)
            .unwrap();
        assert!(m1_evs.contains(&Iap2Event::BtCallActivity { active: true }));
        let (mdef_out, mdef_evs) = sess_multi
            .handle_message_with_readiness(
                &CsmMessage::new(MSG_REQUEST_WIFI_CONFIG).encode(),
                &mfi,
                false,
                t0,
            )
            .unwrap();
        assert!(mdef_out.is_empty());
        assert_eq!(
            mdef_evs,
            vec![Iap2Event::WifiCredentialsDeferred { call_active: true }]
        );
        // Second call (call-waiting) rings and then disconnects -> Call 1 stays protected!
        let (m2_ring_out, m2_ring_evs) = sess_multi
            .handle_message_with_readiness(
                &call_uuid_msg("uuid-2", 2),
                &mfi,
                false,
                t0 + Duration::from_secs(1),
            )
            .unwrap();
        assert!(m2_ring_out.is_empty());
        assert!(m2_ring_evs.contains(&Iap2Event::BtCallActivity { active: true }));
        let (m2_end_out, m2_end_evs) = sess_multi
            .handle_message_with_readiness(
                &call_uuid_msg("uuid-2", 0),
                &mfi,
                false,
                t0 + Duration::from_secs(2),
            )
            .unwrap();
        assert!(
            m2_end_out.is_empty(),
            "ending secondary uuid-2 must NOT flush 0x5703 while uuid-1 is active"
        );
        assert!(m2_end_evs.contains(&Iap2Event::BtCallActivity { active: true }));
        assert!(!m2_end_evs.contains(&Iap2Event::WifiCredentialsSent));
        assert!(sess_multi.has_deferred_wifi_handoff());
        // Ending Call 1 (uuid-1 Disconnected) flushes 0x5703 + 0x4156 immediately!
        let (m1_end_out, m1_end_evs) = sess_multi
            .handle_message_with_readiness(
                &call_uuid_msg("uuid-1", 0),
                &mfi,
                false,
                t0 + Duration::from_secs(3),
            )
            .unwrap();
        assert_eq!(m1_end_out.len(), 2);
        assert_eq!(
            CsmMessage::decode(&m1_end_out[0]).unwrap().msg_id,
            MSG_WIFI_CONFIG_INFO
        );
        assert_eq!(
            CsmMessage::decode(&m1_end_out[1]).unwrap().msg_id,
            MSG_STOP_CALL_STATE
        );
        assert!(m1_end_evs.contains(&Iap2Event::BtCallActivity { active: false }));
        assert!(m1_end_evs.contains(&Iap2Event::WifiCredentialsSent));
        assert!(!sess_multi.has_deferred_wifi_handoff());
        assert!(sess_multi.bt_active_call_uuids.is_empty());
    }
}
