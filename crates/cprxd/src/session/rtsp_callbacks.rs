// SPDX-License-Identifier: GPL-3.0-or-later
//! `cprx-rtsp` server callbacks bridging RTSP lifecycle, Screen/Audio streams, Modes, and Wi-Fi iAP2.

use super::{SharedRuntimeState, format_wire_modes_summary};
use crate::ipc::{
    CallDirection, CallStatus, CarPlayCallState, CarPlayManeuverType, CarPlayRouteGuidance,
    CarPlayRouteState, ContinuityEvent, DistanceUnits, Entity, HidInputMode, ModeStateSnapshot,
    NmeaSentenceMask, SpeechMode, SpeechState,
};
use crate::log;
use crate::{cprx_err, cprx_info, cprx_life};
use cprx_hid::wake::WakeNotifier;
use cprx_iap2::control::{Iap2Event, Iap2SessionConfig, Iap2TransportMode, LocationMask};
use cprx_media::mixer::MixerLane;
use cprx_media::rtp_audio::{RtpAudioStatsSnapshot, RtpAudioStreamConfig, spawn_rtp_audio_stream};
use cprx_media::screen::{ScreenStreamConfig, spawn_screen_receiver};
use cprx_rtsp::events::ReverseEventSender;
use cprx_rtsp::info::AccessoryInfoConfig;
use cprx_rtsp::rtsp_wire::SessionLivenessSnapshot;
use cprx_rtsp::server::{
    AudioStreamPorts, AudioStreamSetup, RtspCallbacks, ScreenStreamSetup, WireModesState,
};
use cprx_rtsp::timesync::TimeSyncConfig;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::Duration;

/// Classifies `spawn_rtp_audio_stream` callback strings that represent runtime errors/warnings
/// and MUST route to `cprx_err!` (incrementing `ERR_COUNT` / `DiagDump` health counters).
pub(super) fn is_audio_stream_error_msg(msg: &str) -> bool {
    msg.starts_with("AUDIO_RX_ERR:")
        || msg.starts_with("CARPLAY_MIC_TX_ERR:")
        || msg.starts_with("CARPLAY_MIC_CAP_ERR:")
        || msg.starts_with("CARPLAY_MIC_TX_WARN:")
}

pub(super) fn snapshot_from_wire_modes(
    m: &WireModesState,
    screen_accessory_override: bool,
) -> ModeStateSnapshot {
    let map_e = |v: u8| {
        if v == 1 {
            Entity::Controller
        } else {
            Entity::Accessory
        }
    };
    let map_opt_e = |v: u8| match v {
        1 => Some(Entity::Controller),
        2 => Some(Entity::Accessory),
        _ => None,
    };
    let speech = match (map_opt_e(m.speech_entity), m.speech_mode) {
        (Some(entity), 1) => Some(SpeechState {
            entity,
            mode: SpeechMode::Speaking,
        }),
        (Some(entity), 2) => Some(SpeechState {
            entity,
            mode: SpeechMode::Recognizing,
        }),
        _ => None,
    };
    let (screen_owner, screen_permanent_owner, screen_borrowed) = if screen_accessory_override {
        (Entity::Accessory, Entity::Accessory, false)
    } else {
        (
            map_e(m.screen_entity),
            map_e(m.screen_permanent),
            m.screen_entity != m.screen_permanent,
        )
    };
    ModeStateSnapshot {
        carplay_connected: true,
        screen_owner,
        screen_permanent_owner,
        screen_borrowed,
        main_audio_owner: map_e(m.main_audio_entity),
        main_audio_permanent_owner: map_e(m.main_audio_permanent),
        main_audio_borrowed: m.main_audio_entity != m.main_audio_permanent,
        turn_by_turn: map_opt_e(m.turn_by_turn_entity),
        phone_call: map_opt_e(m.phone_call_entity),
        speech,
        reverse_active: false,
    }
}

fn log_close_audio(
    stream_type: u8,
    lane: MixerLane,
    s: RtpAudioStatsSnapshot,
    alt_underruns_delta: u32,
) {
    if stream_type == 101 || lane == MixerLane::AltPrompt {
        cprx_life!(
            "CARPLAY_CLOSE_AUDIO",
            "stream_type={stream_type} rx_pkts={} rx_frames={} ctrl_rx_pkts={} max_peak_i16={} decrypt_errs={} decode_errs={} rtp_ooo={} rtp_lost={} rtp_rtx_tx={} rtp_rtx_ok={} alt_underruns={alt_underruns_delta}",
            s.rx_packets,
            s.rx_frames,
            s.ctrl_rx_packets,
            s.max_peak_i16,
            s.decrypt_errs,
            s.decode_errs,
            s.rtp_ooo,
            s.rtp_lost,
            s.rtp_rtx_tx,
            s.rtp_rtx_ok
        );
    } else {
        cprx_life!(
            "CARPLAY_CLOSE_AUDIO",
            "stream_type={stream_type} rx_pkts={} rx_frames={} ctrl_rx_pkts={} max_peak_i16={} decrypt_errs={} decode_errs={} rtp_ooo={} rtp_lost={} rtp_rtx_tx={} rtp_rtx_ok={}",
            s.rx_packets,
            s.rx_frames,
            s.ctrl_rx_packets,
            s.max_peak_i16,
            s.decrypt_errs,
            s.decode_errs,
            s.rtp_ooo,
            s.rtp_lost,
            s.rtp_rtx_tx,
            s.rtp_rtx_ok
        );
    }
}

/// Bridges `cprx-rtsp` server callbacks into `SharedRuntimeState`.
pub struct DaemonRtspCallbacks {
    pub state: Arc<SharedRuntimeState>,
}

impl RtspCallbacks for DaemonRtspCallbacks {
    fn info_config(&self) -> AccessoryInfoConfig {
        self.state.build_info_config()
    }

    fn info_bplist_bytes(&self) -> Arc<[u8]> {
        let icon_count = self.state.oem_icons.lock().map(|g| g.len()).unwrap_or(0);
        if icon_count == 0 {
            let label = self
                .state
                .oem_label
                .lock()
                .map(|g| g.clone())
                .unwrap_or_else(|_| self.state.cfg.oem_icon_label.clone());
            cprx_life!(
                "OEM_ICONS_EMPTY",
                "dir={:?} label={label:?} detail=\"sending /info without oemIcons\"",
                self.state.cfg.oem_icon_dir
            );
        }
        self.state.cached_info_bplist_bytes()
    }

    fn wifi_iap2_config(&self) -> Option<Iap2SessionConfig> {
        if !self.state.cfg.wifi_iap2 {
            return None;
        }
        let wifi_bssid = self
            .state
            .wifi_bssid
            .lock()
            .map(|g| *g)
            .unwrap_or([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
        let bt_mac = self
            .state
            .bt_mac_bytes
            .lock()
            .map(|g| *g)
            .unwrap_or(wifi_bssid);
        let serial = format!(
            "CP{:02X}{:02X}{:02X}{:02X}",
            wifi_bssid[2], wifi_bssid[3], wifi_bssid[4], wifi_bssid[5]
        );
        Some(Iap2SessionConfig {
            mode: Iap2TransportMode::WifiInSession,
            name: self.state.cfg.bt_alias.clone(),
            model: "cprxd-1".into(),
            manufacturer: "cprxd".into(),
            serial,
            firmware_version: env!("CARGO_PKG_VERSION").to_string(),
            hardware_version: "1.0".into(),
            bt_mac,
            wifi_bssid,
            wifi_ssid: self.state.cfg.ssid.clone(),
            wifi_passphrase: self.state.cfg.pass.as_str().to_string(),
            wifi_channel: self.state.cfg.channel,
            enable_location: true,
            enable_route_guidance: self.state.cfg.iap2_route_guidance,
            enable_call_state: self.state.cfg.iap2_call_state,
        })
    }

    fn ev_ac_vo(&self) -> bool {
        self.state.cfg.ev_ac_vo
    }

    fn ev_stop_wait(&self) -> bool {
        self.state.cfg.ev_stop_wait
    }

    fn timesync_config(&self) -> TimeSyncConfig {
        self.state.cfg.timesync_cfg
    }

    fn oem_return_take_screen(&self) -> bool {
        self.state.cfg.oem_return_take_screen
    }

    fn hid_ack_wake(&self) -> Option<Arc<WakeNotifier>> {
        self.state.hid_wake.clone()
    }

    fn should_suppress_incoming_session(&self) -> bool {
        self.state.is_mdns_autoconnect_suppressed() || self.state.is_call_hijack_deferred()
    }

    fn should_suppress_incoming_peer(&self, peer_ip: IpAddr) -> bool {
        self.state.is_peer_ip_suppressed(peer_ip)
    }

    fn allow_pair_setup(&self) -> bool {
        self.state.is_pair_setup_allowed()
    }

    fn on_pair_setup_denied(&self, peer: &str) {
        cprx_life!(
            "PAIR_SETUP_DENIED",
            "peer={peer} reason=no_bt_handoff paired_controllers={}",
            self.state
                .store
                .lock()
                .map(|s| s.paired_count())
                .unwrap_or(0)
        );
        if !self.state.session_ctl.is_active() {
            self.state.restore_bt_coex("pair_setup_denied");
            self.state.clear_bt_paging_pause();
        }
    }

    fn should_allow_verified_controller(&self, controller_id: &str, peer_ip: IpAddr) -> bool {
        self.state
            .should_allow_verified_controller(controller_id, peer_ip)
    }

    fn on_verified_session_peer(&self, controller_id: &str, peer_ip: IpAddr) {
        self.state
            .record_active_session_peer(controller_id, peer_ip);
    }

    fn on_rtsp_suppressed(&self, peer: &str) {
        self.state.log_reconnect_suppressed("rtsp", peer);
    }

    fn on_rtsp_accepted(&self, peer: &str) {
        log::emit_boot_stage("rtsp_accept", Some(peer));
        self.state.touch_carplay_incoming();
        self.state.try_persist_mfi_cert_cache();
        // Always pause outbound `/ctrl-int/1/connect` invites while an RTSP handshake is active
        // (even when `should_defer_preauth_rtsp_radio_switch()` defers BT coex/paging changes);
        // `on_rtsp_closed(false)` immediately clears the pause if a pre-auth probe closes.
        self.state.pause_ctrl_inviter(Duration::from_secs(4));
        if (self.state.has_eligible_paired_controllers() || self.state.is_pair_setup_allowed())
            && !self.state.should_defer_preauth_rtsp_radio_switch()
        {
            self.state.pause_bt_paging(Duration::from_secs(12));
            self.state.enter_wifi_coex_off("rtsp_accept");
        }
    }

    fn on_rtsp_closed(&self, session_installed: bool) {
        // Release any temporary handshake invite pause immediately when a pre-auth probe
        // (e.g. GET /info txtAirPlay) closes so CarPlayCtrlInviter never stalls for 4 s!
        if !session_installed && !self.state.is_mdns_autoconnect_suppressed() {
            self.state.clear_ctrl_inviter_pause();
        }
    }

    fn on_pair_verify_ok(&self, controller_id: &str) {
        log::emit_boot_stage("pair_verify_ok", Some(controller_id));
        self.state.associate_verified_controller(controller_id);
        self.state.pause_bt_paging(Duration::from_secs(10));
        self.state.enter_wifi_coex_off("pair_verify_ok");
    }

    fn on_pair_verify_failed(&self, reason: &str) {
        cprx_life!("CARPLAY_PAIR_VERIFY_FAIL", "reason={reason}");
    }

    fn on_auth_setup_ok(&self) {
        log::emit_boot_stage("auth_setup_ok", None);
    }

    fn on_info_sent(&self, bytes: usize) {
        log::emit_boot_stage("info_sent", Some(&format!("{bytes}B")));
    }

    fn on_rtsp_setup_start(&self, device_name: Option<&str>) {
        log::emit_boot_stage("rtsp_setup", device_name);
        self.state.reset_hid_session_flags();
        self.state.pause_bt_paging(Duration::from_secs(10));
        cprx_life!("RTSP_SETUP", "device={device_name:?}");
    }

    fn on_session_live(&self, device_name: Option<String>, _event_tx: ReverseEventSender) {
        log::inc_sessions_connected();
        let (peer_ip, bt_mac) = self.state.active_session_peer_meta();
        cprx_life!(
            "SESSION_CONNECTED",
            "device={device_name:?} wireless=true peer_ip={peer_ip:?} bt_mac={bt_mac:?}"
        );
        self.state.try_persist_mfi_cert_cache();
        if let Ok(mut g) = self.state.live_device_name.lock() {
            *g = device_name.clone();
        }
        self.state.clear_logged_modes();
        self.state.reset_route_guidance_log();
        self.state.mark_hid_session_reset();
        self.state.location_active.store(false, Ordering::SeqCst);
        if let Ok(mut g) = self.state.location_mask.lock() {
            *g = LocationMask::default();
        }
        self.state.reset_location_forwarder();
        self.state.consume_bt_handoff_on_session_live();
        self.state.clear_bt_call_active();
        self.state.post_creds_rfcomm.notify_all();
        self.state
            .disconnect_cmd_active
            .store(false, Ordering::SeqCst);
        if self.state.bt_coex.enter_session_live(&self.state.stop) {
            self.state.emit_radio_priority(true);
        }
        #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
        if let Ok(g) = self.state.bt_ctl.lock()
            && let Some(ref ctl) = *g
        {
            ctl.set_wifi_carplay_active(true);
        }
        self.state
            .continuity_out
            .push(ContinuityEvent::SessionState {
                connected: true,
                device_name,
                wireless: true,
                peer_ip,
                bt_mac,
            });
        // Defer Wi-Fi iAP2 (`start_wifi_iap2`) until AFTER `SCREEN_FIRST_IDR` (with a 600 ms
        // fallback if Screen stream doesn't open) so MFi I2C + `accessoryd` XPC never contend
        // with `SETUP Screen` / first H.264 IDR frame!
        let sess_gen = self
            .state
            .session_gen
            .fetch_add(1, Ordering::SeqCst)
            .wrapping_add(1);
        if self.state.cfg.wifi_iap2 {
            let st_fb = Arc::clone(&self.state);
            if let Err(e) = thread::Builder::new()
                .name("cprx-iap2-defer".into())
                .spawn(move || {
                    for _ in 0..12 {
                        thread::sleep(Duration::from_millis(50));
                        if st_fb.session_gen.load(Ordering::SeqCst) != sess_gen
                            || !st_fb.session_ctl.is_active()
                        {
                            return;
                        }
                    }
                    if st_fb.session_gen.load(Ordering::SeqCst) == sess_gen
                        && st_fb.session_ctl.is_active()
                    {
                        st_fb.session_ctl.start_wifi_iap2();
                    }
                })
            {
                cprx_err!("spawn cprx-iap2-defer failed (starting Wi-Fi iAP2 directly): {e}");
                self.state.session_ctl.start_wifi_iap2();
            }
        }
    }

    fn on_session_liveness_summary(&self, reason: &str, snap: SessionLivenessSnapshot) {
        cprx_life!(
            "SESSION_LIVENESS",
            "reason={reason} uptime_ms={} rtsp_idle_ms={} kplv_idle_ms={:?} ts_idle_ms={:?} screen_idle_ms={:?} ev_idle_ms={:?} rtsp_rx={} kplv_rx={} ts_rx={}",
            snap.uptime_ms,
            snap.rtsp_idle_ms,
            snap.kplv_idle_ms,
            snap.ts_idle_ms,
            snap.screen_idle_ms,
            snap.event_idle_ms,
            snap.rtsp_rx,
            snap.keepalive_rx,
            snap.timesync_rx
        );
    }

    fn on_session_ended(&self, reason: &str) {
        self.state.session_gen.fetch_add(1, Ordering::SeqCst);
        let (trims, xruns, ring) = self
            .state
            .audio_mixer()
            .map(|m| (m.trim_count(), m.xrun_count(), m.ring_stats()))
            .unwrap_or((0, 0, Default::default()));
        cprx_life!(
            "SESSION_DISCONNECTED",
            "reason={reason} audio_trims={trims} alsa_xruns={xruns} media_underruns={} alt_underruns={} drift_ppm={} ring_ms={}",
            ring.media_underruns,
            ring.alt_underruns,
            ring.media_drift_ppm,
            ring.media_ring_ms
        );
        if let Ok(mut g) = self.state.live_device_name.lock() {
            *g = None;
        }
        self.state.clear_logged_modes();
        self.state.reset_route_guidance_log();
        self.state.clear_active_session_peer();
        let was_loc_active = self.state.location_active.swap(false, Ordering::SeqCst);
        if let Ok(mut g) = self.state.location_mask.lock() {
            *g = LocationMask::default();
        }
        self.state.reset_location_forwarder();
        self.state.pll.reset();
        self.state.reset_hid_session_flags();
        self.state.mark_hid_session_reset();
        let drained_streams: Vec<_> = self
            .state
            .audio_streams
            .lock()
            .map(|mut g| g.drain(..).collect())
            .unwrap_or_default();
        for h in &drained_streams {
            h.stop();
        }
        let alt_underruns_now = self
            .state
            .audio_mixer()
            .map(|m| m.alt_underrun_count())
            .unwrap_or(0);
        for h in drained_streams {
            let s = h.stats_snapshot();
            let alt_delta = alt_underruns_now.saturating_sub(h.alt_underruns_start);
            log_close_audio(h.stream_type, h.lane, s, alt_delta);
        }
        if let Ok(mut g) = self.state.nav_split.lock() {
            g.1 = false;
        }
        if let Some(m) = self.state.audio_mixer() {
            m.reset_session();
        }
        let from_disconnect_cmd = self
            .state
            .disconnect_cmd_active
            .swap(false, Ordering::SeqCst);
        if !from_disconnect_cmd && !self.state.is_mdns_autoconnect_suppressed() {
            self.state.clear_ctrl_inviter_pause();
            #[cfg(target_os = "linux")]
            self.state.boost_mdns_discovery();
        }
        self.state.restore_bt_coex("session_ended");
        self.state.clear_carplay_incoming();
        #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
        if let Ok(g) = self.state.bt_ctl.lock()
            && let Some(ref ctl) = *g
        {
            ctl.set_wifi_carplay_active(false);
        }
        self.state.clear_phone_time_on_session_end();
        if was_loc_active {
            self.state
                .continuity_out
                .push(ContinuityEvent::LocationControl {
                    active: false,
                    mask: NmeaSentenceMask::default(),
                });
        }
        self.state
            .continuity_out
            .push(ContinuityEvent::SessionState {
                connected: false,
                device_name: None,
                wireless: true,
                peer_ip: None,
                bt_mac: None,
            });
    }

    fn on_setup_screen(&self, setup: ScreenStreamSetup) -> io::Result<u16> {
        self.on_teardown_screen();
        let scfg = ScreenStreamConfig {
            shared_secret: setup.shared_secret,
            stream_connection_id: setup.stream_connection_id,
            vpu_stream_sock: self.state.cfg.vpu_stream_sock.clone(),
            screen_rcvbuf: self.state.cfg.screen_rcvbuf,
        };
        let state_kf = Arc::clone(&self.state);
        let state_idr = Arc::clone(&self.state);
        let state_cad = Arc::clone(&self.state);
        let state_act = Arc::clone(&self.state);
        let (port, handle) = spawn_screen_receiver(
            scfg,
            Arc::clone(&self.state.pll),
            |mode| {
                log::emit_boot_stage("vpu_client_attach", Some(mode));
                cprx_life!("VPU_ATTACHED", "mode={mode}");
            },
            |accepted| {
                cprx_life!("SCREEN_ACCEPTED", "{accepted}");
            },
            move |idr_bytes| {
                log::emit_boot_stage("screen_first_idr", Some(&format!("{idr_bytes}B")));
                log::emit_boot_stage("first_idr", Some("screen"));
                cprx_life!("SCREEN_FIRST_IDR", "bytes={idr_bytes}");
                if state_idr.cfg.wifi_iap2 {
                    state_idr.session_ctl.start_wifi_iap2();
                }
            },
            move |is_early, cadence| {
                let tag = if is_early {
                    "SCREEN_CADENCE_EARLY"
                } else {
                    "SCREEN_CADENCE"
                };
                let (kplv_rx, ts_rx) = state_cad
                    .session_ctl
                    .liveness_snapshot()
                    .map(|s| (s.keepalive_rx, s.timesync_rx))
                    .unwrap_or((0, 0));
                if let Some((avg_us, max_us)) = state_cad.session_ctl.take_timesync_rtt_window() {
                    let avg_t = avg_us / 100;
                    let max_t = max_us / 100;
                    cprx_life!(
                        tag,
                        "{cadence} kplv_rx={kplv_rx} ts_rx={ts_rx} ts_rtt_ms={}.{} ts_rtt_max_ms={}.{}",
                        avg_t / 10,
                        avg_t % 10,
                        max_t / 10,
                        max_t % 10
                    );
                } else {
                    cprx_life!(tag, "{cadence} kplv_rx={kplv_rx} ts_rx={ts_rx}");
                }
            },
            move || {
                state_kf.request_keyframe();
            },
            move || {
                state_act.session_ctl.record_screen_activity();
            },
            |reason| {
                cprx_life!("SCREEN_CLOSED", "reason={reason}");
            },
            |err| {
                cprx_err!("SCREEN_ERROR: {err}");
            },
        )?;
        if let Ok(mut g) = self.state.screen_handle.lock() {
            *g = Some(handle);
        }
        let all_keys = setup.raw_keys.join(",");
        log::emit_boot_stage("setup_screen", Some(&format!("port={port}")));
        cprx_life!(
            "SCREEN_SETUP",
            "data_port={port} conn_id={} latency_ms={:?} all_keys={all_keys}",
            setup.stream_connection_id,
            setup.latency_ms
        );
        Ok(port)
    }

    fn on_teardown_screen(&self) {
        if let Ok(mut g) = self.state.screen_handle.lock()
            && let Some(h) = g.take()
        {
            h.mark_expect_teardown();
            h.stop();
        }
    }

    fn on_setup_audio(&self, setup: AudioStreamSetup) -> io::Result<AudioStreamPorts> {
        let mixer = self
            .state
            .audio_mixer()
            .ok_or_else(|| io::Error::other("audio mixer not initialized"))?;

        // Tear down any existing stream of the same type cleanly before re-opening
        self.on_teardown_audio(setup.stream_type);

        let rtp_cfg = RtpAudioStreamConfig {
            stream_type: setup.stream_type,
            stream_connection_id: setup.stream_connection_id,
            audio_format: setup.audio_format,
            audio_type: setup.audio_type.clone(),
            input: setup.input,
            spf: setup.spf,
            peer_ip: setup.peer_ip,
            peer_scope_id: setup.peer_scope_id,
            peer_data_port: setup.peer_data_port,
            peer_control_port: setup.peer_control_port,
            shared_secret: setup.shared_secret,
            alsa_dev: self.state.cfg.alsa_dev.clone(),
            mic_tx_sndbuf: self.state.cfg.mic_tx_sndbuf,
            telephony_aec: self.state.cfg.telephony_aec,
        };
        let (ports, handle) = spawn_rtp_audio_stream(rtp_cfg, mixer, |msg| {
            if is_audio_stream_error_msg(msg) {
                cprx_err!("{msg}");
            } else if msg.starts_with("CARPLAY_AUDIO_") || msg.starts_with("CARPLAY_MIC_") {
                cprx_life!("AUDIO_DATA", "{msg}");
            } else {
                cprx_err!("AUDIO_STREAM: {msg}");
            }
        })?;
        let all_keys = setup.raw_keys.join(",");
        cprx_life!(
            "CARPLAY_OPEN_AUDIO",
            "stream_type={} audio_type={} duplex={} format=0x{:x} spf={} latency_ms={} ct={:?} peer_data_port={:?} peer_ctrl_port={:?} audio_buf_sz={:?} lane={:?} data_port={} ctrl_port={:?} all_keys={all_keys}",
            setup.stream_type,
            setup.audio_type,
            setup.input,
            setup.audio_format,
            setup.spf,
            setup.audio_latency_ms,
            setup.ct,
            setup.peer_data_port,
            setup.peer_control_port,
            setup.audio_buffer_size,
            handle.lane,
            ports.data_port,
            ports.control_port
        );
        if let Ok(mut g) = self.state.audio_streams.lock() {
            g.push(handle);
        }
        Ok(AudioStreamPorts {
            data_port: ports.data_port,
            control_port: ports.control_port,
        })
    }

    fn on_teardown_audio(&self, stream_type: u8) {
        let mut closed_streams = Vec::new();
        if let Ok(mut g) = self.state.audio_streams.lock() {
            g.retain(|h| {
                if h.stream_type == stream_type {
                    h.stop();
                    closed_streams.push((h.lane, h.alt_underruns_start, h.stats_snapshot()));
                    false
                } else {
                    true
                }
            });
        }
        let alt_underruns_now = self
            .state
            .audio_mixer()
            .map(|m| m.alt_underrun_count())
            .unwrap_or(0);
        for (lane, start_alt, s) in closed_streams {
            let alt_delta = alt_underruns_now.saturating_sub(start_alt);
            log_close_audio(stream_type, lane, s, alt_delta);
        }
    }

    fn on_flush_audio(&self) {
        if let Some(m) = self.state.audio_mixer() {
            m.flush();
        }
        cprx_info!("RTSP FLUSH audio");
    }

    fn on_duck_audio(&self, volume_db: f64, duration_ms: f64) {
        let hw_split_bypass = self
            .state
            .audio_mixer()
            .map(|m| m.on_duck_audio(volume_db, duration_ms))
            .unwrap_or(false);
        cprx_life!(
            "CARPLAY_AUDIO_DUCK",
            "volume_db={volume_db:.1} duration_ms={duration_ms:.0} hw_split_bypass={hw_split_bypass}"
        );
    }

    fn on_unduck_audio(&self, volume_db: f64, duration_ms: f64) {
        if let Some(m) = self.state.audio_mixer() {
            m.on_unduck_audio(volume_db, duration_ms);
        }
        cprx_life!(
            "CARPLAY_AUDIO_UNDUCK",
            "volume_db={volume_db:.1} duration_ms={duration_ms:.0}"
        );
    }

    fn on_modes_changed(&self, m: &WireModesState) {
        if self.state.record_modes_transition(m) {
            cprx_life!("MODES_CHANGED", "dir=ios {}", format_wire_modes_summary(m));
        }
        // Preempt AltAudioState whenever Siri speech or PhoneCall mode is active (§11.2)
        let siri_or_call = m.speech_entity != 0 || m.phone_call_entity != 0;
        if let Some(mixer) = self.state.audio_mixer() {
            mixer.set_modes_preemption(siri_or_call);
        }
        let snapshot = snapshot_from_wire_modes(m, false);
        self.state
            .continuity_out
            .push(ContinuityEvent::ModesChanged { snapshot });
    }

    fn on_oem_return_icon(&self, m: &WireModesState) {
        // Hot-screen OEM Return Icon tap: override ONLY screen ownership to Accessory while
        // preserving active phone_call, turn_by_turn, speech, and main_audio state!
        self.state.mark_screen_expect_teardown();
        let snapshot = snapshot_from_wire_modes(m, true);
        cprx_life!(
            "OEM_RETURN_ICON_TAP",
            "hot_screen={}",
            !self.state.cfg.oem_return_take_screen
        );
        self.state
            .continuity_out
            .push(ContinuityEvent::ModesChanged { snapshot });
    }

    fn on_hid_set_input_mode(&self, uuid: &str, mode: u8) {
        let m = match mode {
            1 => HidInputMode::Character,
            2 => HidInputMode::Scrolling,
            3 => HidInputMode::ScrollingWithCharacters,
            4 => HidInputMode::DialPad,
            _ => HidInputMode::Default,
        };
        self.state
            .continuity_out
            .push(ContinuityEvent::HidSetInputMode {
                uuid: uuid.to_string(),
                mode: m,
            });
    }

    fn on_disable_bluetooth(&self, device_id: &str) {
        let disconnect_acl = self.state.cfg.bt_disable_on_iap2;
        let action = if disconnect_acl {
            "disconnect_acl_and_suppress_paging"
        } else {
            "suppress_paging_only"
        };
        let safe_id: String = device_id
            .chars()
            .take(64)
            .map(|c| if c.is_ascii_graphic() { c } else { '.' })
            .collect();
        cprx_life!(
            "DISABLE_BLUETOOTH",
            "device_id={safe_id} action={action} manage_disc={}",
            self.state.cfg.bt_manage_discoverable
        );
        self.state.pause_bt_paging(Duration::from_secs(10));
        #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
        if let Ok(g) = self.state.bt_ctl.lock()
            && let Some(ref ctl) = *g
        {
            let mac = if device_id.is_empty() {
                None
            } else {
                Some(device_id.to_string())
            };
            ctl.disable_bluetooth_for_session(mac, disconnect_acl);
        }
        self.state
            .continuity_out
            .push(ContinuityEvent::DisableBluetooth {
                device_id: device_id.to_string(),
            });
    }

    fn on_wifi_iap2_event(&self, event: Iap2Event) {
        match event {
            Iap2Event::Identified => {
                cprx_life!(
                    "WIFI_IAP2_IDENTIFIED",
                    "location=true route_guidance={} call_state={}",
                    self.state.cfg.iap2_route_guidance,
                    self.state.cfg.iap2_call_state
                );
            }
            Iap2Event::AuthFailed => {
                cprx_err!("WIFI_IAP2_ERROR: stage=auth reason=auth_failed");
            }
            Iap2Event::IdentificationRejected => {
                cprx_err!("WIFI_IAP2_ERROR: stage=identification reason=rejected");
            }
            Iap2Event::LocationControl {
                active,
                mask,
                raw_param_ids,
            } => {
                let raw_hex: Vec<String> = raw_param_ids
                    .iter()
                    .map(|id| format!("0x{id:04x}"))
                    .collect();
                cprx_life!(
                    "LOCATION_CONTROL",
                    "active={active} gpgga={} gprmc={} gphdt={} raw_params=[{}]",
                    mask.gpgga,
                    mask.gprmc,
                    mask.gphdt,
                    raw_hex.join(",")
                );
                self.state.location_active.store(active, Ordering::SeqCst);
                if let Ok(mut g) = self.state.location_mask.lock() {
                    *g = mask;
                }
                if !active {
                    self.state.reset_location_forwarder();
                }
                self.state
                    .continuity_out
                    .push(ContinuityEvent::LocationControl {
                        active,
                        mask: NmeaSentenceMask {
                            gpgga: mask.gpgga,
                            gprmc: mask.gprmc,
                            gpvtg: false,
                            gphdt: mask.gphdt,
                        },
                    });
            }
            Iap2Event::RouteGuidance(rg) => {
                let route_state = map_iap2_route_state(rg.route_state);
                let distance_units = rg.distance_units.map(|u| match u {
                    0 => DistanceUnits::Kilometers,
                    1 => DistanceUnits::Miles,
                    2 => DistanceUnits::Meters,
                    3 => DistanceUnits::Yards,
                    _ => DistanceUnits::Feet,
                });
                let maneuver = map_iap2_maneuver(
                    rg.maneuver_type.unwrap_or(0),
                    rg.exit_number,
                    rg.driving_side_left,
                );
                let guidance = CarPlayRouteGuidance {
                    route_state,
                    maneuver,
                    distance_to_maneuver_m: rg.distance_m,
                    distance_units,
                    road_name: rg.road_name,
                    current_road_name: rg.current_road,
                    destination_name: rg.destination,
                    speed_limit_kph: None,
                    eta_seconds: rg.eta_seconds,
                    distance_display: rg.distance_display,
                    maneuver_state: rg.maneuver_state,
                    driving_side_left: rg.driving_side_left,
                    junction_type: rg.junction_type,
                    junction_exit_angle_deg: rg.junction_exit_angle_deg,
                    maneuver_raw_code: rg.maneuver_type,
                };
                let (should_log, include_raw) = self.state.should_log_route_guidance(
                    guidance.route_state,
                    guidance.maneuver,
                    guidance.maneuver_raw_code,
                    guidance.junction_exit_angle_deg,
                    guidance.road_name.as_deref(),
                    guidance.current_road_name.as_deref(),
                );
                if should_log {
                    let raw_suffix = if include_raw {
                        format!(" raw=[{}]", format_raw_param_summary(&rg.raw_param_summary))
                    } else {
                        String::new()
                    };
                    cprx_life!(
                        "ROUTE_GUIDANCE_RX",
                        "msg=0x{:04x} state={:?} mstate={:?} idx={:?} maneuver={:?} raw_code={:?} dist_m={:?} dist_str={:?} units={:?} angle={:?} lhd={:?} jtype={:?} road={:?} cur={:?}{raw_suffix}",
                        rg.raw_msg_id,
                        guidance.route_state,
                        guidance.maneuver_state,
                        rg.active_maneuver_index,
                        guidance.maneuver,
                        guidance.maneuver_raw_code,
                        guidance.distance_to_maneuver_m,
                        guidance.distance_display,
                        guidance.distance_units,
                        guidance.junction_exit_angle_deg,
                        guidance.driving_side_left,
                        guidance.junction_type,
                        guidance.road_name,
                        guidance.current_road_name
                    );
                }
                self.state
                    .continuity_out
                    .push(ContinuityEvent::RouteGuidance { guidance });
            }
            Iap2Event::RouteGuidanceManeuverCached {
                index,
                active_index,
                maneuver_type,
                raw_param_summary,
            } => {
                if self.state.should_log_cached_route_maneuver() {
                    let raw = format_raw_param_summary(&raw_param_summary);
                    cprx_life!(
                        "ROUTE_GUIDANCE_RX",
                        "msg=0x5202 cached_only=true idx={index} active_idx={active_index:?} raw_code={maneuver_type:?} raw=[{raw}]"
                    );
                }
            }
            Iap2Event::UnhandledMessage {
                msg_id,
                param_summary,
            } => {
                if self.state.should_log_unhandled_iap2_msg(msg_id) {
                    let raw = format_raw_param_summary(&param_summary);
                    cprx_life!("WIFI_IAP2_UNHANDLED", "msg_id=0x{msg_id:04x} raw=[{raw}]");
                }
            }
            Iap2Event::CallState(cs) => {
                let status = match cs.status {
                    1 | 3 => CallStatus::Dialing,
                    2 => CallStatus::Incoming,
                    4 => CallStatus::Active,
                    5 => CallStatus::Holding,
                    6 => CallStatus::Disconnecting,
                    _ => CallStatus::Idle,
                };
                let direction = cs.direction.map(|d| {
                    if d == 0 {
                        CallDirection::Incoming
                    } else {
                        CallDirection::Outgoing
                    }
                });
                self.state.continuity_out.push(ContinuityEvent::CallState {
                    call: CarPlayCallState {
                        status,
                        call_uuid: cs.call_uuid,
                        display_name: cs.display_name,
                        started_mono_ms: (status == CallStatus::Active).then(log::mono_ms),
                        direction,
                        muted: false,
                    },
                });
            }
            other => {
                cprx_info!("Wi-Fi iAP2 event: {other:?}");
            }
        }
    }

    fn on_log_info(&self, msg: &str) {
        cprx_info!("{msg}");
    }

    fn on_log_warn(&self, msg: &str) {
        cprx_err!("{msg}");
    }

    fn on_event_telemetry(&self, tag: &str, detail: &str) {
        cprx_life!(tag, "{detail}");
    }
}

fn format_raw_param_summary(params: &[(u16, usize)]) -> String {
    let parts: Vec<String> = params
        .iter()
        .map(|(id, len)| format!("0x{id:04x}:{len}"))
        .collect();
    parts.join(",")
}

pub(super) fn map_iap2_route_state(state: u8) -> CarPlayRouteState {
    match state {
        1 | 6 => CarPlayRouteState::Active,
        2 => CarPlayRouteState::Arrived,
        3..=5 => CarPlayRouteState::Rerouting,
        _ => CarPlayRouteState::NotSet,
    }
}

pub(crate) fn map_iap2_maneuver(
    code: u16,
    exit_number: Option<u8>,
    driving_side_left: Option<bool>,
) -> CarPlayManeuverType {
    match code {
        0 => CarPlayManeuverType::NoTurn,
        1 | 20 => CarPlayManeuverType::Left,
        2 | 21 => CarPlayManeuverType::Right,
        3 | 5 | 11 | 15..=17 => CarPlayManeuverType::Straight,
        4 | 18 | 19 | 26 => {
            if driving_side_left == Some(true) {
                CarPlayManeuverType::UTurnRight
            } else {
                CarPlayManeuverType::UTurnLeft
            }
        }
        6 | 7 => CarPlayManeuverType::RoundaboutExit {
            exit_number: exit_number.unwrap_or(1).max(1),
        },
        8 | 23 => CarPlayManeuverType::OffRampRight,
        9 => CarPlayManeuverType::MergeRight,
        10 | 12 | 27 => CarPlayManeuverType::Arrive,
        13 | 52 => CarPlayManeuverType::KeepLeft,
        14 | 51 | 53 => CarPlayManeuverType::KeepRight,
        22 => CarPlayManeuverType::OffRampLeft,
        24 => CarPlayManeuverType::ArriveLeft,
        25 => CarPlayManeuverType::ArriveRight,
        28..=46 => CarPlayManeuverType::RoundaboutExit {
            exit_number: (code - 27) as u8,
        },
        47 => CarPlayManeuverType::SharpLeft,
        48 => CarPlayManeuverType::SharpRight,
        49 => CarPlayManeuverType::SlightLeft,
        50 => CarPlayManeuverType::SlightRight,
        _ => CarPlayManeuverType::Straight,
    }
}
