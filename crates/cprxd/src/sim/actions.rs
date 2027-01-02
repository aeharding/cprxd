// SPDX-License-Identifier: GPL-3.0-or-later
//! Simulator handlers for inbound IPC `v=1` commands and DSL trigger actions.

use super::dsl::SimAction;
use super::ingress::SimLocationState;
use super::state::{SimPowerState, SimState};
use crate::cprx_life;
use crate::ipc::{
    CallStatus, CarPlayHidAction, CarPlayManeuverType, CarPlayRouteState, ContinuityCommand,
    ContinuityEvent, ControlServer, DistanceUnits, Entity, SpeechState, TimeObservationSource,
};
use crate::log;
use crate::session::format_send_hid_detail;
use std::time::Instant;

struct RouteGuidanceParams {
    state: CarPlayRouteState,
    maneuver: CarPlayManeuverType,
    raw_code: Option<u16>,
    distance_m: Option<u32>,
    road_name: Option<String>,
    current_road_name: Option<String>,
    destination_name: Option<String>,
    speed_limit_kph: Option<u16>,
    eta_seconds: Option<u32>,
}

impl SimState {
    pub(super) fn handle_ipc_command(
        &mut self,
        server: &mut ControlServer,
        cmd: ContinuityCommand,
    ) {
        match cmd {
            ContinuityCommand::SetNightMode { enabled } => {
                self.emit(server, ContinuityEvent::NightModeAck { enabled });
            }
            ContinuityCommand::ChangeModes { request } => {
                if self.is_connected() {
                    self.apply_mode_change(&request);
                    self.emit_modes(server);
                }
            }
            ContinuityCommand::RequestUi { .. } => self.handle_request_ui(server),
            ContinuityCommand::RequestKeyframe => {
                self.stats.keyframe_requests = self.stats.keyframe_requests.saturating_add(1);
                if self.is_connected() {
                    self.write_synthetic_vpu_keyframe();
                }
            }
            ContinuityCommand::SendHid { action } => self.handle_send_hid(server, action),
            ContinuityCommand::SetOemIcons { .. }
            | ContinuityCommand::SetNavGain { .. }
            | ContinuityCommand::SetNavSplit { .. } => {}
            ContinuityCommand::SetMediaMuted { muted } => {
                if self.audio.media_muted != muted {
                    self.audio.media_muted = muted;
                    cprx_life!("SET_MEDIA_MUTED", "sim=true muted={muted}");
                }
            }
            ContinuityCommand::SetAudioOutputReady { ready } => {
                let changed = self.audio.output_ready != ready;
                self.audio.output_ready = ready;
                cprx_life!("AUDIO_OUTPUT_READY", "sim=true ready={ready}");
                if changed && self.is_connected() {
                    if !ready {
                        let perm = self.modes.main_audio.main_audio_permanent_owner;
                        let borrowed = perm != Entity::Accessory;
                        if self.modes.main_audio.main_audio_owner != Entity::Accessory
                            || self.modes.main_audio.main_audio_borrowed != borrowed
                        {
                            self.modes.main_audio.main_audio_owner = Entity::Accessory;
                            self.modes.main_audio.main_audio_borrowed = borrowed;
                            self.emit_modes(server);
                        }
                    } else if self.modes.main_audio.main_audio_borrowed
                        && self.modes.main_audio.main_audio_owner == Entity::Accessory
                    {
                        self.modes.main_audio.main_audio_owner =
                            self.modes.main_audio.main_audio_permanent_owner;
                        self.modes.main_audio.main_audio_borrowed = false;
                        self.emit_modes(server);
                    }
                }
            }
            ContinuityCommand::SendLocation { nmea_sentences } => {
                self.handle_ipc_location(&nmea_sentences, Instant::now());
            }
            ContinuityCommand::DisconnectSession { .. } => {
                self.user_disconnected = true;
                if let SimPowerState::Suspended {
                    ref mut reattach_on_resume,
                } = self.power
                {
                    *reattach_on_resume = false;
                }
                self.disconnect(server, "ipc_command");
            }
            ContinuityCommand::ConnectSession { bt_mac } => {
                if matches!(self.power, SimPowerState::Suspended { .. }) {
                    cprx_life!(
                        "CONNECT_SESSION_IGNORED",
                        "sim=true reason=suspended bt_mac={bt_mac:?}"
                    );
                    return;
                }
                self.user_disconnected = false;
                if !self.is_connected() {
                    let mac = bt_mac.unwrap_or_else(|| self.last_bt_mac.clone());
                    let name = self.last_device_name.clone();
                    self.attach(server, name, mac);
                }
            }
            ContinuityCommand::SetPairingMode { active } => {
                self.handle_pairing_mode(server, active)
            }
            ContinuityCommand::SetSuspended { suspended } => {
                self.handle_set_suspended(server, suspended);
            }
            ContinuityCommand::ForgetDevice { bt_mac, .. } => {
                self.handle_forget_device(server, bt_mac);
            }
            ContinuityCommand::ClearPairings => {
                self.paired_macs.clear();
                self.user_disconnected = false;
                if let SimPowerState::Suspended {
                    ref mut reattach_on_resume,
                } = self.power
                {
                    *reattach_on_resume = false;
                }
                if self.is_connected() {
                    self.disconnect(server, "clear_pairings");
                }
            }
            ContinuityCommand::DumpDiag => self.handle_dump_diag(server),
        }
    }

    fn handle_request_ui(&mut self, server: &mut ControlServer) {
        if self.is_connected() && self.modes.screen.screen_owner != Entity::Controller {
            self.modes.screen.screen_owner = Entity::Controller;
            self.modes.screen.screen_permanent_owner = Entity::Controller;
            self.modes.screen.screen_borrowed = false;
            self.modes.reverse_active = false;
            self.emit_modes(server);
        }
    }

    fn handle_send_hid(&mut self, server: &mut ControlServer, action: CarPlayHidAction) {
        cprx_life!(
            "SEND_HID",
            "{}",
            format_send_hid_detail(action, self.is_connected())
        );
        if !self.is_connected() {
            return;
        }
        match action {
            CarPlayHidAction::CallAnswerPulse if self.call.status == CallStatus::Incoming => {
                self.set_call(server, CallStatus::Active, None);
            }
            CarPlayHidAction::CallHangupPulse if self.call.status != CallStatus::Idle => {
                self.set_call(server, CallStatus::Idle, None);
            }
            CarPlayHidAction::AcHomePulse
            | CarPlayHidAction::AcBack { .. }
            | CarPlayHidAction::SiriVoicePulse
            | CarPlayHidAction::PlayPausePulse
            | CarPlayHidAction::NextTrackPulse
            | CarPlayHidAction::PrevTrackPulse
            | CarPlayHidAction::CallAnswerPulse
            | CarPlayHidAction::CallHangupPulse => {}
        }
    }

    fn handle_pairing_mode(&mut self, server: &mut ControlServer, active: bool) {
        if active && matches!(self.power, SimPowerState::Suspended { .. }) {
            cprx_life!(
                "SET_PAIRING_MODE_IGNORED",
                "sim=true active=true reason=suspended"
            );
            return;
        }
        cprx_life!("SET_PAIRING_MODE", "sim=true active={active}");
        if !active {
            return;
        }
        if self.is_connected() {
            self.disconnect(server, "pairing_mode");
        } else if self.wifi_priority {
            self.wifi_priority = false;
            self.emit(
                server,
                ContinuityEvent::RadioPriority {
                    wifi_priority: false,
                },
            );
        }
    }

    fn handle_set_suspended(&mut self, server: &mut ControlServer, suspended: bool) {
        let was_suspended = matches!(self.power, SimPowerState::Suspended { .. });
        cprx_life!(
            "SET_SUSPENDED",
            "sim=true suspended={suspended} was_suspended={was_suspended} user_disconnected={}",
            self.user_disconnected
        );
        if suspended {
            if !was_suspended {
                self.power = SimPowerState::Suspended {
                    reattach_on_resume: self.is_connected(),
                };
            }
            if self.is_connected() {
                self.disconnect(server, "suspended");
            } else if self.wifi_priority {
                self.wifi_priority = false;
                self.emit(
                    server,
                    ContinuityEvent::RadioPriority {
                        wifi_priority: false,
                    },
                );
            }
        } else {
            let prev = std::mem::replace(&mut self.power, SimPowerState::Running);
            if let SimPowerState::Suspended {
                reattach_on_resume: true,
            } = prev
                && !self.user_disconnected
                && !self.is_connected()
            {
                let name = self.last_device_name.clone();
                let mac = self.last_bt_mac.clone();
                self.attach(server, name, mac);
            }
        }
    }

    fn handle_forget_device(&mut self, server: &mut ControlServer, bt_mac: Option<String>) {
        if let Some(ref mac) = bt_mac {
            self.paired_macs.retain(|m| !m.eq_ignore_ascii_case(mac));
        } else {
            self.paired_macs.clear();
        }
        let matches_active = bt_mac.as_deref().is_none_or(|m| {
            self.active_bt_mac()
                .is_some_and(|cur| cur.eq_ignore_ascii_case(m))
        });
        let matches_resume = bt_mac
            .as_deref()
            .is_none_or(|m| self.last_bt_mac.eq_ignore_ascii_case(m));
        if matches_resume
            && let SimPowerState::Suspended {
                ref mut reattach_on_resume,
            } = self.power
        {
            *reattach_on_resume = false;
        }
        if matches_active || !self.is_connected() {
            self.user_disconnected = !self.paired_macs.is_empty();
        }
        if self.is_connected() && matches_active {
            self.disconnect(server, "forget_device");
        }
    }

    fn handle_dump_diag(&self, server: &mut ControlServer) {
        log::dump_flight_recorder_to_stderr(0, 0);
        let s = log::snapshot_diag(0, 0);
        self.emit(
            server,
            ContinuityEvent::DiagDump {
                uptime_ms: s.uptime_ms,
                errors: s.errors,
                audio_trims: s.audio_trims,
                alsa_xruns: s.alsa_xruns,
                coex_watchdogs: s.coex_watchdogs,
                sessions_connected: s.sessions_connected,
                ring_bytes: s.ring_bytes,
                truncated: s.truncated,
                lines: s.lines,
            },
        );
    }

    pub(super) fn execute_action(&mut self, server: &mut ControlServer, action: SimAction) -> bool {
        match action {
            SimAction::WaitClient { .. } | SimAction::Sleep { .. } => false,
            SimAction::Attach {
                device_name,
                bt_mac,
            } => {
                self.attach(server, device_name, bt_mac);
                false
            }
            SimAction::Disconnect => {
                self.disconnect(server, "sim_trigger");
                false
            }
            SimAction::Pairing { active } => {
                self.handle_ipc_command(server, ContinuityCommand::SetPairingMode { active });
                false
            }
            SimAction::Call { status, caller } => {
                self.set_call(server, status, caller);
                false
            }
            SimAction::AltAudio { active } => {
                self.audio.alt_audio_active = active;
                self.emit(server, ContinuityEvent::AltAudioState { active });
                false
            }
            SimAction::RouteGuidance {
                state,
                maneuver,
                raw_code,
                distance_m,
                road_name,
                current_road_name,
                destination_name,
                speed_limit_kph,
                eta_seconds,
            } => {
                self.apply_route_guidance(
                    server,
                    RouteGuidanceParams {
                        state,
                        maneuver,
                        raw_code,
                        distance_m,
                        road_name,
                        current_road_name,
                        destination_name,
                        speed_limit_kph,
                        eta_seconds,
                    },
                );
                false
            }
            SimAction::OemExit => {
                self.apply_oem_exit(server);
                false
            }
            SimAction::RadioPriority { wifi_priority } => {
                self.wifi_priority = wifi_priority;
                self.emit(server, ContinuityEvent::RadioPriority { wifi_priority });
                false
            }
            SimAction::Location { active, mask } => {
                let eff_mask = self.location.set_state(active, mask);
                cprx_life!(
                    "LOCATION_CONTROL",
                    "sim=true active={active} gpgga={} gprmc={} gphdt={}",
                    eff_mask.gpgga,
                    eff_mask.gprmc,
                    eff_mask.gphdt
                );
                self.emit(server, SimLocationState::location_event(active, eff_mask));
                false
            }
            SimAction::Speech { mode } => {
                self.modes.speech = mode.map(|m| SpeechState {
                    entity: Entity::Controller,
                    mode: m,
                });
                self.emit_modes(server);
                false
            }
            SimAction::Time {
                utc_ms,
                utc_offset_min,
                dst_offset_min,
            } => {
                let valid = utc_ms.is_some();
                self.emit(
                    server,
                    ContinuityEvent::TimeObservation {
                        source: TimeObservationSource::Iap2DeviceTime,
                        valid,
                        observed_mono_ms: log::mono_ms(),
                        utc_ms,
                        utc_offset_min: valid.then_some(utc_offset_min).flatten(),
                        dst_offset_min: valid.then_some(dst_offset_min).flatten(),
                        uncertainty_ms: valid.then_some(1_000),
                    },
                );
                false
            }
            SimAction::Quit => true,
        }
    }

    fn apply_route_guidance(&mut self, server: &mut ControlServer, p: RouteGuidanceParams) {
        let mut g = Self::empty_guidance(p.state, p.maneuver);
        g.distance_to_maneuver_m = p.distance_m;
        g.distance_units = p.distance_m.map(|_| DistanceUnits::Meters);
        g.distance_display = p.distance_m.map(|d| format!("{d} m"));
        g.road_name = p.road_name;
        g.current_road_name = p.current_road_name;
        g.destination_name = p.destination_name;
        g.speed_limit_kph = p.speed_limit_kph;
        g.eta_seconds = p.eta_seconds;
        g.maneuver_raw_code = p.raw_code;
        let tbt_active = matches!(
            p.state,
            CarPlayRouteState::Active | CarPlayRouteState::Rerouting
        );
        let new_tbt = tbt_active.then_some(Entity::Controller);
        self.guidance = tbt_active.then(|| g.clone());
        self.emit(server, ContinuityEvent::RouteGuidance { guidance: g });
        if self.modes.turn_by_turn != new_tbt {
            self.modes.turn_by_turn = new_tbt;
            self.emit_modes(server);
        }
    }

    fn apply_oem_exit(&mut self, server: &mut ControlServer) {
        self.modes.screen.screen_owner = Entity::Accessory;
        if self.opts.oem_return_take_screen {
            self.modes.screen.screen_permanent_owner = Entity::Accessory;
            self.modes.screen.screen_borrowed = false;
        } else {
            self.modes.screen.screen_borrowed =
                self.modes.screen.screen_owner != self.modes.screen.screen_permanent_owner;
        }
        self.modes.reverse_active = false;
        self.emit_modes(server);
    }
}
