// SPDX-License-Identifier: GPL-3.0-or-later
//! Radio coexistence, pairing mode, pre-ACC call-hijack deferral, and Bluetooth->Wi-Fi handoff.

use super::policy::{
    CallHijackEdge, CallHijackTransition, CoexEnterOutcome, DisplacedPeer, PostCredsRejectReason,
};
use super::{
    CONNECT_WATCHDOG_DUR, POST_CREDS_CONNECT_WATCHDOG_DUR, SharedRuntimeState,
    post_creds_paging_pause_duration,
};
use crate::cprx_life;
use cprx_iap2::bt_cache::normalize_mac;
use cprx_rtsp::mdns::CarPlayCtrlPeer;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Outcome of coordinating Wi-Fi/BT radio handoff on `_carplay-ctrl._tcp` mDNS discovery.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub struct MdnsCtrlHandoffAction {
    /// `true` when `mdns_ctrl_found` deferred `wifi_priority=true` and skipped duplicate
    /// ACL disconnect because Bluetooth bootstrap is actively finishing RFCOMM close / `LMP_DETACH`.
    pub deferred_for_post_creds_detach: bool,
    /// `Some(mac_opt)` when an async `disconnect_bt_acl_keep_cache(mac_opt)` was dispatched;
    /// `None` when skipped (deferred, throttled, BT disconnect disabled, or suppressed-peer guard).
    pub bt_acl_disconnect_dispatched: Option<Option<String>>,
}

/// Outcome of [`SharedRuntimeState::begin_post_creds_handoff`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum PostCredsHandoffOutcome {
    /// Rejected because `cprxd` is suspended (`SetSuspended { suspended: true }`).
    Suspended,
    /// Rejected because an explicit targeted connect is active for a different Bluetooth peer.
    TargetMismatch,
    /// First-time unpaired peer: RFCOMM stays passively open for iOS consent and `wifi_priority`
    /// waits for actual Wi-Fi arrival (`mdns_ctrl_found`, `rtsp_accept`, or `pair_verify_ok`).
    UnpairedHold,
    /// Already-HAP-paired peer: sequential RFCOMM fast-close + BT ACL detach is in flight and
    /// `BtBootstrapComplete` will flip `wifi_priority=true` under the returned generation.
    PairedCoexGen(u32),
}

#[cfg(test)]
impl PostCredsHandoffOutcome {
    pub(crate) fn is_paired(self) -> bool {
        matches!(self, Self::PairedCoexGen(_))
    }
}

impl SharedRuntimeState {
    /// Returns `true` while a `post_wifi_creds` Bluetooth RFCOMM-close / ACL `LMP_DETACH`
    /// bootstrap teardown is actively finishing sequentially on `cprx-iap2-bt`.
    pub fn is_bt_bootstrap_in_flight(&self) -> bool {
        self.policy.is_bt_bootstrap_in_flight()
    }

    /// Always restores balanced Wi-Fi/BT coex (`wifi_priority=false`) and cancels any pending
    /// handoff or connect watchdog. Safe to call from any lifecycle exit or shutdown path.
    pub fn restore_bt_coex(&self, reason: &str) {
        let restored = self.policy.restore_coex_unconditional(reason);
        // Cancel AFTER `policy` advances `coex_gen` so a preempted older `arm_coex_watchdog`
        // either gets cleared here or sees the newer `coex_gen` and declines to arm.
        self.cancel_coex_watchdog();
        if restored {
            self.emit_radio_priority(false);
        }
    }

    /// Updates BlueZ `Adapter1` pairing-window state (`Discoverable` / post-SSP `Pairable` grace).
    #[allow(dead_code)]
    pub fn set_bt_pairing_window(&self, active: bool) {
        let transition = self.policy.set_adapter_pairing(active, &self.stop);
        if active {
            self.cancel_coex_watchdog();
        }
        if let Some(wifi_priority) = transition {
            self.emit_radio_priority(wifi_priority);
        }
    }

    fn resolve_idle_bt_peer_mac(&self) -> Option<String> {
        #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
        if let Some(ctl) = self.bt_ctl()
            && let Some(mac) = ctl.resolve_peer_mac(None)
        {
            return Some(mac);
        }
        self.store
            .lock()
            .ok()
            .and_then(|s| s.last_bt_mac().map(ToOwned::to_owned))
    }

    fn resolve_displaced_pairing_peer(&self) -> (Option<DisplacedPeer>, Option<String>) {
        if let Some(active) = self.active_session_peer() {
            let mapped_mac = active
                .bt_mac
                .or_else(|| self.lookup_mac_for_controller(&active.controller_id));
            (
                Some(DisplacedPeer {
                    bt_mac: mapped_mac.clone(),
                    controller_id: Some(active.controller_id),
                    peer_ip: Some(active.peer_ip),
                    persist_after_pairing_exit: true,
                }),
                mapped_mac,
            )
        } else if let Some(idle_mac) = self.resolve_idle_bt_peer_mac() {
            (
                Some(DisplacedPeer {
                    bt_mac: Some(idle_mac.clone()),
                    controller_id: None,
                    peer_ip: None,
                    persist_after_pairing_exit: false,
                }),
                Some(idle_mac),
            )
        } else {
            (None, None)
        }
    }

    /// Enters or exits explicit pairing mode (`SetPairingMode`) with a bounded safety `timeout`:
    /// - On `active == true`: disconnects any live CarPlay session, holds off incoming Wi-Fi RTSP /
    ///   mDNS / BT reconnects from already-paired phones for `timeout`, clears cached `_carplay-ctrl`
    ///   peers, sends an mDNS goodbye, and restores balanced radio coex.
    /// - On `active == false`: releases the bounded pairing hold and resumes discovery if idle and
    ///   no pre-existing indefinite `user_disconnected` hold is active.
    pub fn set_pairing_mode_for(&self, active: bool, timeout: Duration) {
        if active {
            // Record any currently active CarPlay peer as displaced BEFORE tearing down the
            // session so a premature `SetPairingMode(false)` (e.g. right after bare SSP Bonded=true)
            // cannot re-invite the old phone over mDNS and slam `BT_COEX: state=0` mid-SDP!
            let (displaced, displaced_mac) = self.resolve_displaced_pairing_peer();
            let outcome = self.policy.enter_pairing_mode(
                Instant::now(),
                timeout,
                displaced,
                self.session_ctl.is_active(),
                &self.stop,
            );
            if !outcome.entered {
                cprx_life!("SET_PAIRING_MODE_IGNORED", "active=true reason=suspended");
                return;
            }
            cprx_life!(
                "SET_PAIRING_MODE",
                "active=true timeout_s={} pairing_mode=true: suppressing CarPlay auto-reconnect",
                timeout.as_secs()
            );
            self.drain_revoked_provisional_controllers("pairing_mode_entered");
            self.cancel_coex_watchdog();
            if let Some(wifi_priority) = outcome.wifi_priority_transition {
                self.emit_radio_priority(wifi_priority);
            }
            self.teardown_wifi_discovery(None);
            self.session_ctl.disconnect_active();
            #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
            if let Some(ctl) = self.bt_ctl() {
                ctl.on_pairing_started();
                ctl.defer_paging(Duration::from_millis(500));
                ctl.request_disconnect(displaced_mac, false);
            }
            #[cfg(not(all(target_os = "linux", feature = "bluez-dbus")))]
            let _ = displaced_mac;
        } else {
            cprx_life!("SET_PAIRING_MODE", "active=false");
            if let Some(wifi_priority) = self.policy.exit_pairing_mode(&self.stop) {
                self.emit_radio_priority(wifi_priority);
            }
            #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
            if let Some(ctl) = self.bt_ctl() {
                ctl.resume_after_pairing_exit();
            }
            if !self.policy.is_autoconnect_suppressed() {
                self.clear_ctrl_inviter_pause();
                #[cfg(target_os = "linux")]
                if self.can_advertise_mdns() && !self.has_suppressed_peers() {
                    self.boost_mdns_discovery();
                }
            }
        }
    }

    #[cfg(test)]
    pub fn is_user_disconnected(&self) -> bool {
        self.policy.is_user_disconnected()
    }

    #[cfg(test)]
    pub fn is_suspended(&self) -> bool {
        self.policy.is_suspended()
    }

    #[cfg(test)]
    pub fn is_audio_output_ready(&self) -> bool {
        self.policy.is_audio_output_ready()
    }

    #[cfg(test)]
    pub fn is_bt_call_active(&self) -> bool {
        self.policy.is_bt_call_active()
    }

    /// Returns `true` when vehicle speakers/audio output are not ready (`!audio_output_ready`)
    /// AND Bluetooth iAP2 reported an active phone call (`bt_call_active`), deferring CarPlay
    /// Wi-Fi handoff (`ctrl_invite` / mDNS / incoming RTSP).
    pub fn is_call_hijack_deferred(&self) -> bool {
        self.policy.is_call_hijack_deferred()
    }

    fn handle_call_hijack_transition(&self, tr: CallHijackTransition, reason: &str) {
        match tr.edge {
            CallHijackEdge::Deferred => {
                cprx_life!(
                    "CALL_HIJACK_DEFER",
                    "reason={reason} audio_output_ready={} bt_call_active={}",
                    tr.audio_ready,
                    tr.bt_call_active
                );
            }
            CallHijackEdge::Released => {
                cprx_life!(
                    "CALL_HIJACK_RELEASED",
                    "reason={reason} audio_output_ready={} bt_call_active={}",
                    tr.audio_ready,
                    tr.bt_call_active
                );
                if !self.is_session_active() && !self.policy.is_autoconnect_suppressed() {
                    self.clear_ctrl_inviter_pause();
                    self.boost_mdns_discovery();
                }
            }
            CallHijackEdge::Unchanged => {}
        }
    }

    /// Updates `audio_output_ready` from `ContinuityCommand::SetAudioOutputReady`.
    /// Invalidates cached `/info`, atomically syncs live-session `MainAudio` withholding
    /// (`Borrow unborrowConstraint=Never` on `false`, bare `Unborrow` on `true`), and releases any
    /// deferred `ctrl_invite` / mDNS discovery when transitioning to ready.
    pub fn set_audio_output_ready(&self, ready: bool) {
        let (tr, sync) = self
            .policy
            .set_audio_output_ready_with(ready, |r| self.session_ctl.sync_audio_output_ready(r));
        if tr.audio_ready_changed {
            self.info.invalidate_cache();
            cprx_life!(
                "AUDIO_OUTPUT_READY",
                "ready={} bt_call_active={}",
                tr.audio_ready,
                tr.bt_call_active
            );
        }
        if sync.wire_action != cprx_rtsp::server::AudioReadyWireAction::None {
            cprx_life!(
                "MAIN_AUDIO_HOLD",
                "trigger=audio_output_ready ready={} action={}",
                tr.audio_ready,
                sync.wire_action.as_str()
            );
        }
        if let Some(ref modes) = sync.updated_modes {
            super::rtsp_callbacks::notify_modes_changed(self, modes, "host");
        }
        self.handle_call_hijack_transition(tr, "audio_output_ready");
    }

    /// Updates Bluetooth iAP2 active-call state (`0x4155 CallStateUpdate`).
    #[allow(dead_code)]
    pub fn set_bt_call_active(&self, active: bool) {
        let tr = self.policy.set_bt_call_active(active);
        self.handle_call_hijack_transition(
            tr,
            if active {
                "bt_call_active"
            } else {
                "bt_call_ended"
            },
        );
    }

    /// Handles sequential Bluetooth bootstrap completion (`BtStatusEvent::BtBootstrapComplete`):
    /// atomically clears BT active-call state, consumes pending bootstrap generation, transitions
    /// `wifi_priority=true`, re-boosts mDNS into the clear 2.4 GHz radio, and arms the 10 s
    /// connect watchdog on `cprx-control`.
    #[allow(dead_code)]
    pub fn on_bt_bootstrap_complete(&self, wifi_creds_sent: bool) {
        let out = self
            .policy
            .on_bt_bootstrap_complete(wifi_creds_sent, &self.stop, || self.is_session_active());
        self.handle_call_hijack_transition(out.call_transition, "bt_rfcomm_closed");
        if out.coex_transitioned_to_true {
            self.emit_radio_priority(true);
        }
        if let Some(my_gen) = out.watchdog_gen {
            if !self.is_session_active() && !self.policy.is_autoconnect_suppressed() {
                self.boost_mdns_discovery();
            }
            self.arm_coex_watchdog(my_gen, POST_CREDS_CONNECT_WATCHDOG_DUR);
        }
    }

    /// Returns `true` when `_carplay-ctrl` auto-invites, incoming RTSP auto-reconnects, and
    /// `bt_coex_state=0` must be suppressed.
    pub fn is_mdns_autoconnect_suppressed(&self) -> bool {
        self.policy.is_autoconnect_suppressed()
    }

    #[cfg(test)]
    pub fn clear_mdns_autoconnect_suppression(&self) {
        self.policy.set_user_disconnected(false);
    }

    /// Coordinates Wi-Fi/BT radio handoff when mDNS discovers a `_carplay-ctrl._tcp` peer.
    #[allow(dead_code)]
    pub fn prepare_mdns_ctrl_handoff(
        self: &Arc<Self>,
        peer: &CarPlayCtrlPeer,
    ) -> MdnsCtrlHandoffAction {
        self.pause_bt_paging(Duration::from_secs(6));
        if self.is_bt_bootstrap_in_flight() {
            if self.telemetry.allow_detach_defer_log() {
                let safe_peer: String = peer
                    .instance
                    .chars()
                    .take(64)
                    .map(|c| if c.is_ascii_graphic() { c } else { '.' })
                    .collect();
                cprx_life!(
                    "MDNS_CTRL_BT_HANDOFF_DEFERRED",
                    "peer={safe_peer} reason=post_wifi_creds_detach_in_flight"
                );
            }
            return MdnsCtrlHandoffAction {
                deferred_for_post_creds_detach: true,
                bt_acl_disconnect_dispatched: None,
            };
        }
        self.cancel_bt_post_creds_rfcomm_hold();
        self.enter_wifi_coex_off("mdns_ctrl_found");
        let mut bt_acl_disconnect_dispatched = None;
        if self.cfg.options.bt_disable_on_iap2 {
            let disc_mac = peer
                .bt_id
                .as_deref()
                .and_then(normalize_mac)
                .or_else(|| self.active_connect_target_bt_mac());
            if (disc_mac.is_some() || !self.has_suppressed_peers())
                && self
                    .ctrl_bt_disconnect_cooldown
                    .allow(Duration::from_secs(5), false)
            {
                self.disconnect_bt_acl_keep_cache(disc_mac.clone());
                bt_acl_disconnect_dispatched = Some(disc_mac);
            }
        }
        MdnsCtrlHandoffAction {
            deferred_for_post_creds_detach: false,
            bt_acl_disconnect_dispatched,
        }
    }

    /// Immediately sets `wifi_priority=true` (if not already set), emits `RadioPriority`, and arms
    /// an 8 s connect watchdog deadline on `cprx-control`. Defers cleanly while Bluetooth bootstrap
    /// is finishing `LMP_DETACH`.
    pub fn enter_wifi_coex_off(self: &Arc<Self>, reason: &str) {
        match self
            .policy
            .enter_coex_off_if_needed(reason, &self.stop, || self.session_ctl.is_active())
        {
            CoexEnterOutcome::DeferredForBootstrap => {
                cprx_life!(
                    "BT_COEX_DEFERRED",
                    "reason={reason} detail=post_wifi_creds_detach_in_flight"
                );
            }
            CoexEnterOutcome::Unchanged => {}
            CoexEnterOutcome::Entered { watchdog_gen } => {
                self.emit_radio_priority(true);
                if let Some(my_gen) = watchdog_gen {
                    self.arm_coex_watchdog(my_gen, CONNECT_WATCHDOG_DUR);
                }
            }
        }
    }

    /// Applies `wifi_priority=true` for `my_gen` immediately after Bluetooth bootstrap finishes.
    #[cfg(test)]
    pub(crate) fn apply_post_creds_coex_off(&self, my_gen: u32) -> bool {
        let (run_wd, transitioned) =
            self.policy
                .apply_post_creds_coex_off(my_gen, &self.stop, || self.is_session_active());
        if transitioned {
            self.emit_radio_priority(true);
        }
        run_wd
    }

    /// Completes the post-`WifiCredentialsSent` transition to `wifi_priority=true` and re-boosts
    /// mDNS discovery into the now-clear wireless radio when idle.
    #[cfg(test)]
    pub(crate) fn finish_post_creds_coex_off(&self, my_gen: u32) -> bool {
        if !self.apply_post_creds_coex_off(my_gen) {
            return false;
        }
        if !self.is_session_active() && !self.policy.is_autoconnect_suppressed() {
            self.boost_mdns_discovery();
        }
        true
    }

    /// Starts the post-`WifiCredentialsSent` handoff without spawning a coordination thread:
    /// validates multi-phone target affinity, pauses outbound BT paging, clears pairing /
    /// autoconnect suppression, boosts mDNS, and arms `pending_bootstrap_gen` under `policy`
    /// strictly for already-HAP-paired peers (unpaired peers hold RFCOMM + balanced coex until
    /// Wi-Fi arrival).
    #[allow(dead_code)]
    pub fn begin_post_creds_handoff(&self, peer_mac: Option<String>) -> PostCredsHandoffOutcome {
        let norm_mac = peer_mac.as_deref().and_then(normalize_mac);
        let mapped_cid = norm_mac
            .as_deref()
            .and_then(|m| self.lookup_paired_controller_for_mac(m));
        let is_hap_paired = mapped_cid.is_some();
        let coex_gen = match self.policy.begin_post_creds_handoff(
            Instant::now(),
            norm_mac.as_deref(),
            mapped_cid.as_deref(),
            is_hap_paired,
        ) {
            Ok(gen_opt) => gen_opt,
            Err(PostCredsRejectReason::Suspended) => {
                cprx_life!(
                    "BT_HANDOFF_SUPPRESSED",
                    "peer_mac={norm_mac:?} reason=suspended source=wifi_creds_sent"
                );
                return PostCredsHandoffOutcome::Suspended;
            }
            Err(PostCredsRejectReason::TargetMismatch(target_mac)) => {
                if let Some(ref m) = norm_mac {
                    cprx_life!(
                        "BT_PEER_MISMATCH_IGNORED",
                        "peer_mac={m} target_mac={target_mac} source=wifi_creds_sent"
                    );
                }
                return PostCredsHandoffOutcome::TargetMismatch;
            }
        };
        let pause_dur = post_creds_paging_pause_duration(is_hap_paired);
        self.drain_revoked_provisional_controllers("post_creds_handoff");
        self.pause_bt_paging_post_creds(norm_mac.as_deref(), pause_dur);
        self.boost_mdns_discovery();
        match coex_gen {
            Some(my_gen) => PostCredsHandoffOutcome::PairedCoexGen(my_gen),
            None => PostCredsHandoffOutcome::UnpairedHold,
        }
    }

    /// Handles `Iap2Event::WifiCredentialsSent` from Bluetooth bootstrap:
    /// on `TargetMismatch`, immediately cancels any passive unpaired RFCOMM hold without touching
    /// `<run_dir>/carplay-incoming` so global `active_rfcomm` is released for the target phone;
    /// otherwise prewarms `<run_dir>/carplay-incoming` and emits the `iap2_wifi_sent` boot stage.
    #[allow(dead_code)]
    pub fn on_bt_wifi_credentials_sent(&self, peer_mac: &str) -> PostCredsHandoffOutcome {
        let outcome = self.begin_post_creds_handoff(Some(peer_mac.to_string()));
        match outcome {
            PostCredsHandoffOutcome::Suspended | PostCredsHandoffOutcome::TargetMismatch => {
                self.cancel_bt_post_creds_rfcomm_hold();
            }
            PostCredsHandoffOutcome::UnpairedHold | PostCredsHandoffOutcome::PairedCoexGen(_) => {
                self.touch_carplay_incoming();
                crate::log::emit_boot_stage("iap2_wifi_sent", Some(peer_mac));
            }
        }
        outcome
    }
}
