// SPDX-License-Identifier: GPL-3.0-or-later
//! Rate-limited lifecycle telemetry formatters and diagnostic trackers for CarPlay sessions.

use super::SharedRuntimeState;
use crate::cprx_life;
use crate::ipc::{
    CarPlayManeuverType, CarPlayRouteState, Entity, ModeChangeRequest, ModeTransferType,
    ResourceTransfer, SpeechMode,
};
#[cfg(target_os = "linux")]
use crate::{cprx_err, log};
#[cfg(target_os = "linux")]
use cprx_rtsp::carplay_ctrl::CtrlInviteEvent;
use cprx_rtsp::server::WireModesState;
use std::sync::Mutex;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct RouteGuidanceLogKey {
    pub(super) raw_route_state: u8,
    pub(super) mapped_route_state: Option<CarPlayRouteState>,
    pub(super) maneuver: CarPlayManeuverType,
    pub(super) maneuver_raw_code: Option<u16>,
    pub(super) junction_exit_angle_deg: Option<i16>,
    pub(super) road_name: Option<String>,
    pub(super) current_road_name: Option<String>,
}

const ROUTE_GUIDANCE_INITIAL_RAW_FRAMES: u32 = 8;
const ROUTE_GUIDANCE_LOG_MIN_INTERVAL: Duration = Duration::from_secs(2);
const MAX_TRACKED_UNHANDLED_IAP2_MSGS: usize = 64;

#[derive(Debug, Default)]
pub(super) struct RouteGuidanceLogState {
    frames_seen: u32,
    last_logged_at: Option<Instant>,
    last_key: Option<RouteGuidanceLogKey>,
    unhandled_msg_ids: Vec<u16>,
}

impl RouteGuidanceLogState {
    pub(super) fn reset(&mut self) {
        self.frames_seen = 0;
        self.last_logged_at = None;
        self.last_key = None;
        self.unhandled_msg_ids.clear();
    }

    /// Returns `(should_log, include_raw_summary)`:
    /// - First 8 frames of each session ALWAYS log including `raw=[...]`.
    /// - Every `raw_route_state` / `mapped_route_state` transition logs immediately with `raw=[...]`,
    ///   even hours into a drive; duplicate identical unknown-state frames are rate-limited to
    ///   `>= 2.0 s` periodic logs and always include `raw=[...]` when logged.
    /// - Subsequent identical-state frames log on maneuver/angle/road transition OR every `>= 2.0 s`.
    pub(super) fn on_route_guidance(
        &mut self,
        now: Instant,
        key: RouteGuidanceLogKey,
    ) -> (bool, bool) {
        self.frames_seen = self.frames_seen.saturating_add(1);
        let in_initial = self.frames_seen <= ROUTE_GUIDANCE_INITIAL_RAW_FRAMES;
        let state_changed = self.last_key.as_ref().is_none_or(|prev| {
            prev.raw_route_state != key.raw_route_state
                || prev.mapped_route_state != key.mapped_route_state
        });
        let unknown_state = key.mapped_route_state.is_none();
        let changed = self.last_key.as_ref() != Some(&key);
        let periodic = self
            .last_logged_at
            .is_none_or(|t| now.saturating_duration_since(t) >= ROUTE_GUIDANCE_LOG_MIN_INTERVAL);
        if in_initial || changed || periodic {
            self.last_logged_at = Some(now);
            self.last_key = Some(key);
            (true, in_initial || state_changed || unknown_state)
        } else {
            (false, false)
        }
    }

    pub(super) fn on_cached_maneuver(&mut self) -> bool {
        if self.frames_seen < ROUTE_GUIDANCE_INITIAL_RAW_FRAMES {
            self.frames_seen = self.frames_seen.saturating_add(1);
            true
        } else {
            false
        }
    }

    pub(super) fn on_unhandled_msg(&mut self, msg_id: u16) -> bool {
        if self.unhandled_msg_ids.contains(&msg_id)
            || self.unhandled_msg_ids.len() >= MAX_TRACKED_UNHANDLED_IAP2_MSGS
        {
            return false;
        }
        self.unhandled_msg_ids.push(msg_id);
        true
    }
}

/// Simple monotonic cooldown rate-limiter shared by lifecycle log and handoff throttles.
#[derive(Default)]
pub(super) struct Cooldown(Mutex<Option<Instant>>);

impl Cooldown {
    pub(super) fn allow(&self, interval: Duration, default_on_poison: bool) -> bool {
        self.0
            .lock()
            .map(|mut g| {
                let allow = g.is_none_or(|t| t.elapsed() >= interval);
                if allow {
                    *g = Some(Instant::now());
                }
                allow
            })
            .unwrap_or(default_on_poison)
    }
}

/// Encapsulates mode transition dedup, route-guidance wire-log throttling, and reconnect/handoff
/// log rate limiters.
#[derive(Default)]
pub(super) struct SessionTelemetryState {
    last_logged_modes: Mutex<Option<WireModesState>>,
    route_guidance_log: Mutex<RouteGuidanceLogState>,
    last_suppress_log: Cooldown,
    last_detach_defer_log: Cooldown,
}

impl SessionTelemetryState {
    pub(super) fn allow_detach_defer_log(&self) -> bool {
        self.last_detach_defer_log
            .allow(Duration::from_secs(1), true)
    }
}

fn wire_entity_str(v: u8) -> &'static str {
    match v {
        1 => "ctrl",
        2 => "acc",
        _ => "none",
    }
}

fn ipc_entity_str(e: Entity) -> &'static str {
    match e {
        Entity::Controller => "ctrl",
        Entity::Accessory => "acc",
    }
}

fn format_resource_transfer(tr: ResourceTransfer) -> String {
    let verb = match tr.transfer {
        ModeTransferType::Take => "take",
        ModeTransferType::Borrow => "borrow",
        ModeTransferType::Unborrow => "unborrow",
    };
    format!("{verb}:{}", ipc_entity_str(tr.entity))
}

/// Formats a compact single-line summary of inbound `WireModesState` ownership for `LIFE` logging.
pub(super) fn format_wire_modes_summary(m: &WireModesState) -> String {
    format!(
        "screen={}(perm={}) main_audio={}(perm={}) speech={}({}) call={} tbt={}",
        wire_entity_str(m.screen_entity),
        wire_entity_str(m.screen_permanent),
        wire_entity_str(m.main_audio_entity),
        wire_entity_str(m.main_audio_permanent),
        wire_entity_str(m.speech_entity),
        m.speech_mode,
        wire_entity_str(m.phone_call_entity),
        wire_entity_str(m.turn_by_turn_entity),
    )
}

/// Formats a compact single-line summary of an outbound host `ContinuityCommand::ChangeModes`.
pub(super) fn format_mode_change_request_summary(req: &ModeChangeRequest) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(s) = req.screen {
        parts.push(format!("screen={}", format_resource_transfer(s)));
    }
    if let Some(a) = req.main_audio {
        parts.push(format!("main_audio={}", format_resource_transfer(a)));
    }
    if let Some(sp) = req.speech {
        match sp {
            Some(s) => {
                let mode = match s.mode {
                    SpeechMode::Speaking => "speaking",
                    SpeechMode::Recognizing => "recognizing",
                };
                parts.push(format!("speech={}:{mode}", ipc_entity_str(s.entity)));
            }
            None => parts.push("speech=clear".to_string()),
        }
    }
    if let Some(call) = req.phone_call {
        let v = call.map(ipc_entity_str).unwrap_or("clear");
        parts.push(format!("call={v}"));
    }
    if let Some(tbt) = req.turn_by_turn {
        let v = tbt.map(ipc_entity_str).unwrap_or("clear");
        parts.push(format!("tbt={v}"));
    }
    if parts.is_empty() {
        "empty".to_string()
    } else {
        parts.join(" ")
    }
}

impl SharedRuntimeState {
    /// Records an inbound `WireModesState` snapshot and returns `true` iff it represents a new
    /// session baseline or an actual mode transition (prevents duplicate `LIFE` log spam).
    pub(super) fn record_modes_transition(&self, modes: &WireModesState) -> bool {
        if let Ok(mut g) = self.telemetry.last_logged_modes.lock() {
            if g.as_ref() == Some(modes) {
                return false;
            }
            *g = Some(modes.clone());
            true
        } else {
            false
        }
    }

    pub(super) fn clear_logged_modes(&self) {
        if let Ok(mut g) = self.telemetry.last_logged_modes.lock() {
            *g = None;
        }
    }

    pub(super) fn reset_route_guidance_log(&self) {
        if let Ok(mut g) = self.telemetry.route_guidance_log.lock() {
            g.reset();
        }
    }

    pub(super) fn should_log_route_guidance(&self, key: RouteGuidanceLogKey) -> (bool, bool) {
        self.telemetry
            .route_guidance_log
            .lock()
            .map(|mut g| g.on_route_guidance(Instant::now(), key))
            .unwrap_or((false, false))
    }

    pub(super) fn should_log_cached_route_maneuver(&self) -> bool {
        self.telemetry
            .route_guidance_log
            .lock()
            .map(|mut g| g.on_cached_maneuver())
            .unwrap_or(false)
    }

    pub(super) fn should_log_unhandled_iap2_msg(&self, msg_id: u16) -> bool {
        self.telemetry
            .route_guidance_log
            .lock()
            .map(|mut g| g.on_unhandled_msg(msg_id))
            .unwrap_or(false)
    }

    /// Emits a rate-limited (`>= 1 s`) `LIFE` telemetry line whenever an incoming RTSP/mDNS
    /// CarPlay auto-reconnect is refused during pairing mode or explicit user disconnect.
    pub fn log_reconnect_suppressed(&self, source: &str, peer: &str) {
        if self
            .telemetry
            .last_suppress_log
            .allow(Duration::from_secs(1), true)
        {
            if self.policy.is_suspended() {
                cprx_life!(
                    "SUSPEND_SUPPRESS",
                    "suspended=true: suppressing CarPlay auto-reconnect source={source} peer={peer}"
                );
            } else if self.policy.is_bt_pairing() {
                cprx_life!(
                    "PAIRING_MODE_SUPPRESS",
                    "pairing_mode=true: suppressing CarPlay auto-reconnect source={source} peer={peer}"
                );
            } else if self.policy.is_call_hijack_deferred() {
                cprx_life!(
                    "CALL_HIJACK_DEFER",
                    "audio_output_ready=false bt_call_active=true: deferring CarPlay connect source={source} peer={peer}"
                );
            } else if self.policy.is_user_disconnected() {
                cprx_life!(
                    "RECONNECT_SUPPRESS",
                    "user_disconnected=true: suppressing CarPlay auto-reconnect source={source} peer={peer}"
                );
            } else {
                cprx_life!(
                    "RECONNECT_SUPPRESS",
                    "policy=peer_or_unpaired: suppressing CarPlay auto-reconnect source={source} peer={peer}"
                );
            }
        }
    }

    #[cfg(target_os = "linux")]
    pub fn log_ctrl_invite_event(ev: CtrlInviteEvent, invite_logged: &AtomicBool) {
        match ev {
            CtrlInviteEvent::Invited {
                peer,
                addr,
                dev_id,
                status,
                accepted,
            } => {
                if accepted && !invite_logged.swap(true, Ordering::Relaxed) {
                    log::emit_boot_stage("ctrl_invite_ok", None);
                }
                cprx_life!(
                    "CARPLAY_CTRL_INVITE",
                    "peer={peer} addr={addr} dev_id={dev_id} status={status:?}"
                );
            }
            CtrlInviteEvent::Error { peer, addr, error } => {
                if let Some(addr) = addr {
                    cprx_err!("CARPLAY_CTRL_INVITE_ERR: peer={peer} addr={addr} err={error}");
                } else {
                    cprx_err!("CARPLAY_CTRL_INVITE_ERR: peer={peer} err={error}");
                }
            }
            CtrlInviteEvent::StalePortEvicted { peer, port } => {
                cprx_life!(
                    "CARPLAY_CTRL_STALE_PORT",
                    "peer={peer} port={port} action=evict_and_refresh_mdns"
                );
            }
        }
    }
}
