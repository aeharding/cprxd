// SPDX-License-Identifier: GPL-3.0-or-later
//! Head-unit-agnostic `v=1` IPC schema data types (`docs/IPC_V1.md` §3.3–3.4).

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Entity {
    Controller,
    Accessory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[cfg_attr(test, derive(Serialize))]
#[serde(rename_all = "camelCase")]
pub enum ModeTransferType {
    Take,
    Borrow,
    Unborrow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[cfg_attr(test, derive(Serialize))]
#[serde(rename_all = "camelCase")]
pub enum ResourceConstraint {
    Anytime,
    UserInitiated,
    Never,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[cfg_attr(test, derive(Serialize))]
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
#[cfg_attr(test, derive(Serialize))]
pub struct ResourceTransfer {
    pub transfer: ModeTransferType,
    pub entity: Entity,
    pub reason: Option<BorrowReason>,
    pub take_constraint: Option<ResourceConstraint>,
    pub borrow_constraint: Option<ResourceConstraint>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[cfg_attr(test, derive(Serialize))]
pub struct ModeChangeRequest {
    pub screen: Option<ResourceTransfer>,
    pub main_audio: Option<ResourceTransfer>,
    pub turn_by_turn: Option<Option<Entity>>,
    pub phone_call: Option<Option<Entity>>,
    pub speech: Option<Option<SpeechState>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(Deserialize))]
pub struct ScreenModeSnapshot {
    pub screen_owner: Entity,
    pub screen_permanent_owner: Entity,
    pub screen_borrowed: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(Deserialize))]
pub struct MainAudioModeSnapshot {
    pub main_audio_owner: Entity,
    pub main_audio_permanent_owner: Entity,
    pub main_audio_borrowed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(Deserialize))]
pub struct ModeStateSnapshot {
    pub carplay_connected: bool,
    #[serde(flatten)]
    pub screen: ScreenModeSnapshot,
    #[serde(flatten)]
    pub main_audio: MainAudioModeSnapshot,
    pub turn_by_turn: Option<Entity>,
    pub phone_call: Option<Entity>,
    pub speech: Option<SpeechState>,
    pub reverse_active: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[cfg_attr(test, derive(Serialize))]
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
#[cfg_attr(test, derive(Serialize))]
pub struct OemIconDescriptor {
    pub width_px: u16,
    pub height_px: u16,
    pub prerendered: bool,
    pub byte_len: usize,
    pub path: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[cfg_attr(test, derive(Serialize))]
pub enum GnssFixQuality {
    Invalid,
    GpsFix,
    DgpsFix,
    DeadReckoning,
}

#[derive(Debug, Clone, Copy, PartialEq, Deserialize)]
#[cfg_attr(test, derive(Serialize))]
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
#[cfg_attr(test, derive(Deserialize))]
pub struct PositionSentenceMask {
    pub gpgga: bool,
    pub gprmc: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[cfg_attr(test, derive(Deserialize))]
pub struct KinematicsSentenceMask {
    pub gpvtg: bool,
    pub gphdt: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
#[cfg_attr(test, derive(Deserialize))]
pub struct NmeaSentenceMask {
    #[serde(flatten)]
    pub position: PositionSentenceMask,
    #[serde(flatten)]
    pub kinematics: KinematicsSentenceMask,
}

impl NmeaSentenceMask {
    #[cfg(test)]
    pub const fn from_parts(
        position: PositionSentenceMask,
        kinematics: KinematicsSentenceMask,
    ) -> Self {
        Self {
            position,
            kinematics,
        }
    }

    pub const fn from_iap2_mask(mask: cprx_iap2::control::LocationMask) -> Self {
        Self {
            position: PositionSentenceMask {
                gpgga: mask.gpgga,
                gprmc: mask.gprmc,
            },
            kinematics: KinematicsSentenceMask {
                gpvtg: false,
                gphdt: mask.gphdt,
            },
        }
    }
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
#[cfg_attr(test, derive(Deserialize))]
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
#[cfg_attr(test, derive(Deserialize))]
#[serde(rename_all = "snake_case")]
pub enum CallDirection {
    Incoming,
    Outgoing,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(Deserialize))]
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
#[cfg_attr(test, derive(Deserialize))]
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
#[cfg_attr(test, derive(Deserialize))]
#[serde(rename_all = "snake_case")]
#[allow(dead_code)]
pub enum TimeObservationSource {
    Iap2DeviceTime,
    AirplayTimesync,
}
