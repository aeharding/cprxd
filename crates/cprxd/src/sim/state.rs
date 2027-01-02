// SPDX-License-Identifier: GPL-3.0-or-later
//! Simulator session, mode, location, and synthetic VPU state.

use super::SimRunStats;
use super::dsl::{DEFAULT_BT_MAC, DEFAULT_DEVICE_NAME};
use super::ingress::SimLocationState;
use crate::config::EnvConfig;
use crate::cprx_life;
use crate::ipc::{
    CallStatus, CarPlayCallState, CarPlayRouteGuidance, ContinuityEvent, ControlServer,
    ModeStateSnapshot, clear_carplay_incoming, touch_carplay_incoming,
};
use crate::log;
use std::io::Write;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

const DEFAULT_PEER_IP: &str = "192.0.2.10";

/// Minimal valid H.264 Annex-B SPS (NAL 7) + PPS (NAL 8) + IDR (NAL 5) test frame.
pub(super) const SYNTHETIC_H264_IDR: &[u8] = &[
    0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xC0, 0x0A, 0xDD, 0xC4, // SPS
    0x00, 0x00, 0x00, 0x01, 0x68, 0xCE, 0x38, 0x80, // PPS
    0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x00, 0x33, 0xFF, // IDR
];

pub(super) struct SimOptions {
    pub(super) run_dir: PathBuf,
    pub(super) vpu_sock_path: PathBuf,
    pub(super) display_width: u16,
    pub(super) display_height: u16,
    pub(super) oem_return_take_screen: bool,
}

pub(super) struct SimActivePeer {
    pub(super) session_id: u64,
    pub(super) device_name: String,
    pub(super) bt_mac: String,
    pub(super) vpu_stream: Option<UnixStream>,
}

pub(super) struct SimAudioState {
    pub(super) alt_audio_active: bool,
    pub(super) output_ready: bool,
    pub(super) media_muted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum SimPowerState {
    #[default]
    Running,
    Suspended {
        reattach_on_resume: bool,
    },
}

pub(super) struct SimState {
    pub(super) opts: SimOptions,
    pub(super) active_peer: Option<SimActivePeer>,
    pub(super) next_session_id: u64,
    pub(super) last_ended_session_id: u64,
    pub(super) last_device_name: String,
    pub(super) last_bt_mac: String,
    pub(super) paired_macs: Vec<String>,
    pub(super) power: SimPowerState,
    pub(super) user_disconnected: bool,
    pub(super) wifi_priority: bool,
    pub(super) audio: SimAudioState,
    pub(super) location: SimLocationState,
    pub(super) modes: ModeStateSnapshot,
    pub(super) call: CarPlayCallState,
    pub(super) guidance: Option<CarPlayRouteGuidance>,
    pub(super) stats: SimRunStats,
}

impl SimState {
    pub(super) fn new(cfg: &EnvConfig) -> Self {
        let output_ready = !cfg.audio.start_audio_output_unready;
        Self {
            opts: SimOptions {
                run_dir: cfg.run_dir.clone(),
                vpu_sock_path: cfg.vpu_stream_sock.clone(),
                display_width: cfg.display.width,
                display_height: cfg.display.height,
                oem_return_take_screen: cfg.options.oem_return_take_screen,
            },
            active_peer: None,
            next_session_id: 1,
            last_ended_session_id: 0,
            last_device_name: DEFAULT_DEVICE_NAME.into(),
            last_bt_mac: DEFAULT_BT_MAC.into(),
            paired_macs: Vec::new(),
            power: SimPowerState::Running,
            user_disconnected: false,
            wifi_priority: false,
            audio: SimAudioState {
                alt_audio_active: false,
                output_ready,
                media_muted: false,
            },
            location: SimLocationState::default(),
            modes: Self::base_modes(false, output_ready),
            call: Self::idle_call(),
            guidance: None,
            stats: SimRunStats::default(),
        }
    }

    pub(super) fn is_connected(&self) -> bool {
        self.active_peer.is_some()
    }

    pub(super) fn active_bt_mac(&self) -> Option<&str> {
        self.active_peer.as_ref().map(|p| p.bt_mac.as_str())
    }

    pub(super) fn session_event(&self) -> ContinuityEvent {
        match &self.active_peer {
            Some(peer) => ContinuityEvent::SessionState {
                connected: true,
                device_name: Some(peer.device_name.clone()),
                wireless: true,
                peer_ip: Some(DEFAULT_PEER_IP.into()),
                bt_mac: Some(peer.bt_mac.clone()),
                session_id: peer.session_id,
            },
            None => ContinuityEvent::SessionState {
                connected: false,
                device_name: None,
                wireless: true,
                peer_ip: None,
                bt_mac: None,
                session_id: self.last_ended_session_id,
            },
        }
    }

    pub(super) fn initial_control_events(&self) -> Vec<ContinuityEvent> {
        let mut evs = vec![
            ContinuityEvent::RadioPriority {
                wifi_priority: self.wifi_priority,
            },
            self.session_event(),
            ContinuityEvent::ModesChanged {
                snapshot: self.modes.clone(),
            },
        ];
        if self.is_connected() {
            if self.audio.alt_audio_active {
                evs.push(ContinuityEvent::AltAudioState { active: true });
            }
            if self.call.status != CallStatus::Idle {
                evs.push(ContinuityEvent::CallState {
                    call: self.call.clone(),
                });
            }
            if let Some(ref g) = self.guidance {
                evs.push(ContinuityEvent::RouteGuidance {
                    guidance: g.clone(),
                });
            }
            if self.location.active {
                evs.push(SimLocationState::location_event(true, self.location.mask));
            }
        }
        evs
    }

    fn touch_carplay_incoming(&self) {
        touch_carplay_incoming(&self.opts.run_dir);
    }

    pub(super) fn clear_carplay_incoming(&self) {
        clear_carplay_incoming(&self.opts.run_dir);
    }

    pub(super) fn write_synthetic_vpu_keyframe(&mut self) {
        let Some(ref mut peer) = self.active_peer else {
            return;
        };
        if peer.vpu_stream.is_none()
            && let Ok(stream) = UnixStream::connect(&self.opts.vpu_sock_path)
        {
            let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
            peer.vpu_stream = Some(stream);
        }
        if let Some(ref mut stream) = peer.vpu_stream {
            let len = (SYNTHETIC_H264_IDR.len() as u32).to_le_bytes();
            if stream.write_all(&len).is_err()
                || stream.write_all(SYNTHETIC_H264_IDR).is_err()
                || stream.flush().is_err()
            {
                peer.vpu_stream = None;
            }
        }
    }

    pub(super) fn emit(&self, server: &mut ControlServer, evt: ContinuityEvent) {
        server.broadcast_event(log::mono_ms(), &evt);
    }

    pub(super) fn attach(
        &mut self,
        server: &mut ControlServer,
        device_name: String,
        bt_mac: String,
    ) {
        if self.is_connected() {
            self.disconnect(server, "reattach");
        } else {
            self.clear_session_substates(server);
        }
        self.last_device_name = device_name.clone();
        self.last_bt_mac = bt_mac.clone();
        self.user_disconnected = false;
        self.power = SimPowerState::Running;
        if !self
            .paired_macs
            .iter()
            .any(|m| m.eq_ignore_ascii_case(&bt_mac))
        {
            self.paired_macs.push(bt_mac.clone());
        }
        let session_id = self.next_session_id;
        self.next_session_id = self.next_session_id.saturating_add(1).max(1);
        self.active_peer = Some(SimActivePeer {
            session_id,
            device_name,
            bt_mac,
            vpu_stream: None,
        });
        self.wifi_priority = true;
        self.modes = Self::base_modes(true, self.audio.output_ready);
        log::inc_sessions_connected();
        self.touch_carplay_incoming();
        self.write_synthetic_vpu_keyframe();
        cprx_life!("SESSION_CONNECTED", "sim=true session_id={session_id}");
        self.emit(
            server,
            ContinuityEvent::RadioPriority {
                wifi_priority: true,
            },
        );
        self.emit(server, self.session_event());
        self.emit_modes(server);
    }

    pub(super) fn disconnect(&mut self, server: &mut ControlServer, reason: &str) {
        let ended_session_id = self.active_peer.take().map(|p| p.session_id);
        self.clear_carplay_incoming();
        self.clear_session_substates(server);
        self.modes = Self::base_modes(false, self.audio.output_ready);
        self.wifi_priority = false;
        if let Some(id) = ended_session_id {
            self.last_ended_session_id = id;
            cprx_life!(
                "SESSION_DISCONNECTED",
                "sim=true session_id={id} reason={reason}"
            );
        }
        self.emit(server, self.session_event());
        self.emit_modes(server);
        self.emit(
            server,
            ContinuityEvent::RadioPriority {
                wifi_priority: false,
            },
        );
    }

    pub(super) fn finish_shutdown(mut self) -> SimRunStats {
        if let Some(ref mut peer) = self.active_peer {
            peer.vpu_stream = None;
        }
        self.clear_carplay_incoming();
        cprx_life!(
            "SIM_SHUTDOWN",
            "keyframes={} hid_touch={} hid_knob={} hid_err={} loc_batches={} loc_sentences={} loc_rejected={}",
            self.stats.keyframe_requests,
            self.stats.hid_touch_count,
            self.stats.hid_knob_count,
            self.stats.hid_parse_err_count,
            self.stats.location_tx_batches,
            self.stats.location_tx_sentences,
            self.stats.location_rejected
        );
        std::mem::take(&mut self.stats)
    }
}

impl Drop for SimState {
    fn drop(&mut self) {
        if let Some(ref mut peer) = self.active_peer {
            peer.vpu_stream = None;
        }
        self.clear_carplay_incoming();
    }
}
