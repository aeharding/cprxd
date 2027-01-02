// SPDX-License-Identifier: GPL-3.0-or-later
//! `cprx-rtsp` server callbacks bridging RTSP lifecycle, Screen/Audio streams, Modes, and Wi-Fi iAP2.

mod iap2;
mod media;
mod modes;

#[cfg(any(feature = "sim", test))]
pub(crate) use iap2::map_iap2_maneuver;
#[cfg(test)]
pub(super) use iap2::map_iap2_route_state;
pub(super) use modes::{notify_modes_changed, snapshot_from_wire_modes};

use super::SharedRuntimeState;
use crate::ipc::{ContinuityEvent, HidInputMode, NmeaSentenceMask};
use crate::log;
use crate::{cprx_err, cprx_info, cprx_life};
use cprx_iap2::control::{Iap2Event, Iap2SessionConfig};
use cprx_rtsp::events::{EventTelemetryKind, ReverseEventSender};
use cprx_rtsp::info::{AccessoryInfoConfig, InitialMainAudioPolicy};
use cprx_rtsp::rtsp_wire::SessionLivenessSnapshot;
use cprx_rtsp::server::{
    AudioStreamPorts, AudioStreamSetup, DisableBluetoothAction, RtspCallbacks, ScreenStreamSetup,
    WireModesState,
};
use cprx_rtsp::timesync::TimeSyncConfig;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

/// Bridges `cprx-rtsp` server callbacks into `SharedRuntimeState`.
pub struct DaemonRtspCallbacks {
    pub state: Arc<SharedRuntimeState>,
}

impl RtspCallbacks for DaemonRtspCallbacks {
    fn info_config(&self) -> AccessoryInfoConfig {
        self.state.build_info_config()
    }

    fn info_bplist_snapshot(&self) -> (Arc<[u8]>, InitialMainAudioPolicy) {
        if self.state.info.oem_icon_count() == 0 {
            let label = self.state.info.oem_label_or(&self.state.cfg.oem_icon_label);
            cprx_life!(
                "OEM_ICONS_EMPTY",
                "dir={:?} label={label:?} detail=\"sending /info without oemIcons\"",
                self.state.cfg.oem_icon_dir
            );
        }
        self.state.cached_info_bplist_snapshot()
    }

    fn wifi_iap2_config(&self) -> Option<Iap2SessionConfig> {
        iap2::build_wifi_iap2_config(&self.state)
    }

    fn ev_ac_vo(&self) -> bool {
        self.state.cfg.options.ev_ac_vo
    }

    fn touch_drag_max_inflight(&self) -> usize {
        self.state.cfg.display.touch_drag_inflight
    }

    fn timesync_config(&self) -> TimeSyncConfig {
        self.state.cfg.timesync_cfg
    }

    fn oem_return_take_screen(&self) -> bool {
        self.state.cfg.options.oem_return_take_screen
    }

    fn should_suppress_incoming_session(&self) -> bool {
        self.state.is_mdns_autoconnect_suppressed() || self.state.is_call_hijack_deferred()
    }

    fn should_suppress_incoming_peer(&self, peer_ip: IpAddr) -> bool {
        self.state.is_peer_ip_suppressed(peer_ip)
    }

    fn allow_pair_setup(&self) -> bool {
        self.state
            .drain_revoked_provisional_controllers("pair_setup_check");
        self.state.is_pair_setup_allowed()
    }

    fn on_pair_setup_authorize(
        &self,
        controller_id: &str,
        existing_mapped_mac: Option<&str>,
        previous_ltpk: Option<[u8; 32]>,
        peer_ip: IpAddr,
    ) -> bool {
        self.state
            .authorize_pair_setup(controller_id, existing_mapped_mac, previous_ltpk, peer_ip)
    }

    fn on_pair_setup_aborted(&self, controller_id: &str, previous_ltpk: Option<[u8; 32]>) {
        self.state
            .handle_pair_setup_aborted(controller_id, previous_ltpk);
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

    fn on_verified_session_peer(&self, session_id: u64, controller_id: &str, peer_ip: IpAddr) {
        self.state
            .record_verified_session_peer(session_id, controller_id, peer_ip);
    }

    fn on_rtsp_suppressed(&self, peer: &str) {
        self.state.log_reconnect_suppressed("rtsp", peer);
    }

    fn on_rtsp_accepted(&self, peer: &str) {
        log::emit_boot_stage("rtsp_accept", Some(peer));
        self.state.touch_carplay_incoming();
        self.state.try_flush_pending_store();
        // Always pause outbound `/ctrl-int/1/connect` invites while an RTSP handshake is active
        // (even when `should_defer_preauth_rtsp_radio_switch()` defers BT coex/paging changes);
        // `on_rtsp_closed(false)` immediately clears the pause if a pre-auth probe closes.
        self.state.pause_ctrl_inviter(Duration::from_secs(4));
        if (self.state.has_eligible_paired_controllers()
            || self.state.policy.has_active_first_pair_window())
            && !self.state.should_defer_preauth_rtsp_radio_switch()
        {
            self.state.pause_bt_paging(Duration::from_secs(12));
            self.state.enter_wifi_coex_off("rtsp_accept");
        }
    }

    fn on_rtsp_closed(&self, session_installed: bool) {
        self.state
            .drain_revoked_provisional_controllers("rtsp_closed");
        // Release any temporary handshake invite pause immediately when a pre-auth probe
        // (e.g. GET /info txtAirPlay) closes so CarPlayCtrlInviter never stalls for 4 s!
        if !session_installed && !self.state.is_mdns_autoconnect_suppressed() {
            self.state.clear_ctrl_inviter_pause();
        }
    }

    fn on_pair_verify_ok(&self, session_id: u64, controller_id: &str, _peer_ip: IpAddr) {
        if self.state.is_stale_session(session_id) {
            cprx_life!(
                "PAIR_VERIFY_OK_STALE",
                "session_id={session_id} controller_id={controller_id}"
            );
            return;
        }
        log::emit_boot_stage("pair_verify_ok", Some(controller_id));
        self.state.cancel_bt_post_creds_rfcomm_hold();
        self.state.pause_bt_paging(Duration::from_secs(10));
        self.state.enter_wifi_coex_off("pair_verify_ok");
        if self.state.cfg.options.bt_disable_on_iap2 && !self.state.is_bt_bootstrap_in_flight() {
            // Only disconnect a BT ACL that is already mapped to this verified non-provisional
            // session; freshly paired / unmapped peers disconnect authoritatively on
            // `POST /command disableBluetooth { deviceID }`.
            let bt_mac = self
                .state
                .active_session_peer()
                .filter(|p| session_id == 0 || p.session_id == 0 || p.session_id == session_id)
                .and_then(|p| p.bt_mac);
            if bt_mac.is_some() {
                self.state.disconnect_bt_acl_keep_cache(bt_mac);
            }
        }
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

    fn on_session_live(
        &self,
        session_id: u64,
        device_name: Option<String>,
        _event_tx: ReverseEventSender,
    ) {
        if self.state.is_stale_session(session_id) {
            cprx_life!(
                "SESSION_LIVE_STALE",
                "session_id={session_id} device={device_name:?}"
            );
            return;
        }
        if self.state.policy.is_suspended() {
            cprx_life!(
                "SESSION_LIVE_SUSPENDED",
                "session_id={session_id} device={device_name:?}"
            );
            self.state.disconnect_active_session();
            return;
        }
        log::inc_sessions_connected();
        let (peer_ip, bt_mac) = self
            .state
            .mark_active_session_live(session_id, device_name.clone());
        cprx_life!(
            "SESSION_CONNECTED",
            "session_id={session_id} device={device_name:?} wireless=true peer_ip={peer_ip:?} bt_mac={bt_mac:?}"
        );
        self.state.try_flush_pending_store();
        self.state.clear_logged_modes();
        self.state.reset_route_guidance_log();
        self.state.mark_hid_session_reset();
        self.state.location.reset_for_new_session();
        let entered_live_coex = self
            .state
            .policy
            .on_session_live(session_id, &self.state.stop);
        self.state
            .drain_revoked_provisional_controllers("session_live_superseded");
        self.state.cancel_coex_watchdog();
        if entered_live_coex {
            self.state.emit_radio_priority(true);
        }
        #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
        if let Some(ctl) = self.state.bt_ctl() {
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
                session_id,
            });
        // Defer Wi-Fi iAP2 (`start_wifi_iap2`) until AFTER `SCREEN_FIRST_IDR` (with a 600 ms
        // deadline fallback serviced by `cprx-control`'s `poll(2)` loop if Screen stream doesn't
        // open) so MFi I2C never contends with `SETUP Screen` / first H.264 IDR frame.
        let sess_gen = self
            .state
            .session_gen
            .fetch_add(1, Ordering::SeqCst)
            .wrapping_add(1);
        if self.state.cfg.iap2.wifi_iap2 {
            self.state
                .arm_iap2_defer(sess_gen, Duration::from_millis(600));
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

    fn on_session_ended(&self, session_id: u64, reason: &str) {
        let ended_out = self
            .state
            .policy
            .on_session_ended(Instant::now(), session_id);
        if let Some((revoked, expected_bt_mac)) = ended_out.revoked_provisional {
            cprx_life!(
                "PAIR_SETUP_PROVISIONAL_UNCONFIRMED_END",
                "session_id={session_id} controller_id={} expected_bt_mac={expected_bt_mac} reason={reason} restored_prev_key={}",
                revoked.controller_id,
                revoked.previous_ltpk.is_some()
            );
            self.state
                .revoke_provisional_controller(&revoked, "session_ended_unconfirmed");
        }
        self.state
            .drain_revoked_provisional_controllers("session_ended");
        if !self.state.finish_active_session(session_id) {
            cprx_life!(
                "SESSION_DISCONNECTED_STALE",
                "session_id={session_id} reason={reason}"
            );
            return;
        }
        self.state.session_gen.fetch_add(1, Ordering::SeqCst);
        self.state.cancel_iap2_defer();
        let (trims, xruns, ring) = self
            .state
            .audio_mixer()
            .map(|m| (m.trim_count(), m.xrun_count(), m.ring_stats()))
            .unwrap_or((0, 0, Default::default()));
        cprx_life!(
            "SESSION_DISCONNECTED",
            "session_id={session_id} reason={reason} audio_trims={trims} alsa_xruns={xruns} media_underruns={} alt_underruns={} drift_ppm={} ring_ms={}",
            ring.media_underruns,
            ring.alt_underruns,
            ring.media_drift_ppm,
            ring.media_ring_ms
        );
        self.state.clear_logged_modes();
        self.state.reset_route_guidance_log();
        let was_loc_active = self.state.location.take_active_and_reset();
        self.state.reset_hid_session_flags();
        self.state.mark_hid_session_reset();
        media::close_all_audio_streams(&self.state);
        self.state.media.reset_audio_session();
        if !ended_out.from_disconnect_cmd && !self.state.is_mdns_autoconnect_suppressed() {
            self.state.clear_ctrl_inviter_pause();
            #[cfg(target_os = "linux")]
            self.state.boost_mdns_discovery();
        }
        if ended_out.restore_bt_coex {
            self.state.restore_bt_coex("session_ended");
        }
        if ended_out.clear_carplay_incoming {
            self.state.clear_carplay_incoming();
        }
        #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
        if let Some(ctl) = self.state.bt_ctl() {
            ctl.set_wifi_carplay_active(false);
        }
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
                session_id,
            });
    }

    fn on_setup_screen(&self, setup: ScreenStreamSetup) -> io::Result<u16> {
        media::setup_screen(&self.state, setup)
    }

    fn on_teardown_screen(&self) {
        media::teardown_screen(&self.state);
    }

    fn on_setup_audio(&self, setup: AudioStreamSetup) -> io::Result<AudioStreamPorts> {
        media::setup_audio(&self.state, setup)
    }

    fn on_teardown_audio(&self, stream_type: u8) {
        media::teardown_audio(&self.state, stream_type);
    }

    fn on_flush_audio(&self) {
        if let Some(m) = self.state.audio_mixer() {
            m.flush();
        }
        cprx_info!("RTSP FLUSH audio");
    }

    fn on_duck_audio(&self, volume_db: f64, duration_ms: f64) {
        let tel = self
            .state
            .audio_mixer()
            .map(|m| m.on_duck_audio(volume_db, duration_ms))
            .unwrap_or_else(|| cprx_media::mixer::DuckTelemetry {
                hw_split_bypass: false,
                media_muted: self.state.media.is_media_muted(),
            });
        cprx_life!(
            "CARPLAY_AUDIO_DUCK",
            "volume_db={volume_db:.1} duration_ms={duration_ms:.0} hw_split_bypass={} media_muted={}",
            tel.hw_split_bypass,
            tel.media_muted
        );
    }

    fn on_unduck_audio(&self, volume_db: f64, duration_ms: f64) {
        let media_muted = self
            .state
            .audio_mixer()
            .map(|m| m.on_unduck_audio(volume_db, duration_ms))
            .unwrap_or_else(|| self.state.media.is_media_muted());
        cprx_life!(
            "CARPLAY_AUDIO_UNDUCK",
            "volume_db={volume_db:.1} duration_ms={duration_ms:.0} media_muted={media_muted}"
        );
    }

    fn on_modes_changed(&self, m: &WireModesState) {
        notify_modes_changed(&self.state, m, "ios");
    }

    fn on_oem_return_icon(&self, m: &WireModesState) {
        // Hot-screen OEM Return Icon tap: override ONLY screen ownership to Accessory while
        // preserving active phone_call, turn_by_turn, speech, and main_audio state!
        self.state.mark_screen_expect_teardown();
        self.state.session_ctl.set_timesync_screen_active(false);
        let snapshot = snapshot_from_wire_modes(m, true);
        cprx_life!(
            "OEM_RETURN_ICON_TAP",
            "hot_screen={}",
            !self.state.cfg.options.oem_return_take_screen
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

    fn on_disable_bluetooth(
        &self,
        session_id: u64,
        controller_id: Option<&str>,
        peer_ip: IpAddr,
        device_id: &str,
    ) -> DisableBluetoothAction {
        self.state
            .handle_disable_bluetooth(session_id, controller_id, peer_ip, device_id)
    }

    fn on_wifi_iap2_event(&self, event: Iap2Event) {
        iap2::handle_wifi_iap2_event(&self.state, event);
    }

    fn on_log_info(&self, msg: &str) {
        cprx_info!("{msg}");
    }

    fn on_log_warn(&self, msg: &str) {
        cprx_err!("{msg}");
    }

    fn on_event_telemetry(&self, kind: EventTelemetryKind, detail: &str) {
        match kind {
            EventTelemetryKind::ReverseCmdError => cprx_err!("{}: {detail}", kind.as_tag()),
            _ => cprx_life!(kind.as_tag(), "{detail}"),
        }
    }

    fn on_main_audio_hold(&self, detail: &str) {
        cprx_life!("MAIN_AUDIO_HOLD", "{detail}");
    }
}
