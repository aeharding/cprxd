// SPDX-License-Identifier: GPL-3.0-or-later
//! Thin `BluezControl` transport handle for paging schedules, pauses, and ACL disconnects.
//!
//! All pairing/suppression/target-pinning policy lives in `BtTransportPolicy`; all mutable
//! transport lifecycle state lives inside `BluezShared::state` (`BtTransportState`).

use super::disconnect::dispatch_pending_disconnect;
use super::shared::BluezShared;
use crate::bt_cache::normalize_mac;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

/// Runtime handle allowing the AirPlay session to drive BT paging, pauses, and ACL teardown.
#[derive(Clone)]
pub struct BluezControl {
    shared: Arc<BluezShared>,
}

impl BluezControl {
    pub(super) fn new(shared: Arc<BluezShared>) -> Self {
        Self { shared }
    }

    pub fn set_wifi_carplay_active(&self, active: bool) {
        self.shared
            .wifi_carplay_active
            .store(active, Ordering::SeqCst);
        if active {
            self.shared.cancel_post_creds_rfcomm_hold();
            if let Ok(mut st) = self.shared.state.lock() {
                st.set_wifi_active_clear_pause();
            }
        }
    }

    /// Releases any active unpaired post-`WifiCredentialsSent` RFCOMM hold so `cprx-iap2-bt`
    /// exits promptly (within `<= 50 ms`) once Wi-Fi CarPlay arrives or a control command preempts.
    pub fn cancel_post_creds_rfcomm_hold(&self) {
        self.shared.cancel_post_creds_rfcomm_hold();
    }

    /// Defers the next outbound BT page attempt by at least `dur` without altering policy.
    pub fn defer_paging(&self, dur: Duration) {
        if let Ok(mut st) = self.shared.state.lock() {
            st.defer_paging(Instant::now(), dur);
        }
    }

    /// Invalidates pre-pairing outbound page echo tracking, advances pager generation, aborts any
    /// in-flight direct RFCOMM dial, and cancels any active/recent kernel BR/EDR page when an
    /// explicit pairing window opens so pre-pairing pages cannot suppress a fresh re-pair or
    /// block `hci_sync` during `Discoverable=true`.
    pub fn on_pairing_started(&self) {
        self.shared.on_pairing_started();
    }

    /// Clears any generic paging pause after exiting pairing mode and re-arms outbound paging
    /// after [`super::PAIRING_EXIT_SETTLE_DELAY`] (`1,500 ms`) when idle and not suppressed by
    /// `BtTransportPolicy`.
    pub fn resume_after_pairing_exit(&self) {
        let now = Instant::now();
        let policy_suppressed = self.shared.cfg.policy.is_paging_suppressed(now);
        let wifi_active = self.shared.wifi_carplay_active.load(Ordering::Relaxed);
        if let Ok(mut st) = self.shared.state.lock() {
            let _ = st.resume_after_pairing_exit(now, policy_suppressed, wifi_active);
        }
    }

    /// Aborts any in-flight outbound pages / RFCOMM holds and disconnects active peer ACLs for
    /// `SetSuspended { suspended: true }` without clearing `last_bt_mac` or RFCOMM channel caches.
    pub fn on_suspended(&self, active_peer_mac: Option<String>) {
        let fallback_cached = self.shared.cfg.peer_cache.last_bt_mac();
        let now = Instant::now();
        let bluez_online = self.shared.bluez_online.load(Ordering::Acquire);
        let Ok(plan) = self.shared.state.lock().map(|mut st| {
            st.on_suspended(
                active_peer_mac.as_deref(),
                fallback_cached,
                bluez_online,
                now,
            )
        }) else {
            self.shared.cancel_post_creds_rfcomm_hold();
            self.shared.abort_in_flight_pages();
            return;
        };
        if plan.cancel_rfcomm_hold {
            self.shared.cancel_post_creds_rfcomm_hold();
        }
        if plan.abort_pages {
            self.shared.abort_in_flight_pages();
        }
        for pending in plan.immediate_disconnects {
            dispatch_pending_disconnect(&self.shared, pending);
        }
    }

    /// Clears stale paging pauses after `SetSuspended { suspended: false }` and immediately
    /// re-arms outbound BT paging when idle and not suppressed by `BtTransportPolicy` (respecting
    /// any preserved `UserDisconnected` hold).
    pub fn resume_from_suspend(&self) {
        let now = Instant::now();
        let policy_suppressed = self.shared.cfg.policy.is_paging_suppressed(now);
        let wifi_active = self.shared.wifi_carplay_active.load(Ordering::Relaxed);
        if let Ok(mut st) = self.shared.state.lock() {
            let _ = st.resume_from_suspend(now, policy_suppressed, wifi_active);
        }
    }

    /// Clears paging pauses and immediately arms an event-triggered outbound BT page.
    pub fn trigger_connect(&self, target_mac: Option<String>) {
        self.trigger_connect_with_pairing_exit(target_mac, false);
    }

    /// Clears paging pauses and arms an event-triggered outbound BT page, using
    /// [`super::CONNECTED_SETTLE_DELAY`] (`300 ms`) when exiting pairing or when the target ACL
    /// is already open to avoid RFCOMM glare against an inbound phone connection.
    pub fn trigger_connect_with_pairing_exit(
        &self,
        target_mac: Option<String>,
        exited_pairing: bool,
    ) {
        let now = Instant::now();
        let valid_target = target_mac.as_deref().and_then(normalize_mac);
        self.shared.cancel_post_creds_rfcomm_hold();
        if let Ok(mut st) = self.shared.state.lock() {
            st.trigger_connect_with_pairing_exit(valid_target, now, exited_pairing);
        }
    }

    /// Temporarily pauses outbound BT paging (monotonic extension; never shortens an active
    /// longer post-creds handoff pause).
    pub fn pause_paging_for(&self, dur: Duration) {
        if let Ok(mut st) = self.shared.state.lock() {
            st.pause_paging_generic(Instant::now(), dur);
        }
    }

    /// Pauses outbound BT paging after `WifiCredentialsSent` for `peer_mac` (`30 s` unpaired /
    /// `20 s` paired), deferring `BtPagerState` and guarding the pause against same-MAC
    /// `Device1.Connected` / `ServicesResolved` churn while `"Use CarPlay?"` is displayed.
    pub fn pause_paging_for_post_creds(&self, peer_mac: Option<&str>, dur: Duration) {
        if let Ok(mut st) = self.shared.state.lock() {
            st.pause_paging_for_post_creds(peer_mac, Instant::now(), dur);
        }
    }

    /// Clears any generic outbound BT paging pause while preserving any active
    /// post-`WifiCredentialsSent` handoff pause.
    pub fn clear_paging_pause(&self) {
        if let Ok(mut st) = self.shared.state.lock() {
            let _ = st.clear_generic_paging_pause(Instant::now());
        }
    }

    /// Resolves `target_mac` (falling back to in-memory `last_connected_mac` and cached
    /// `last_bt_mac`), optionally clears cached peer hints scoped to `mac` (or unconditionally
    /// when `mac` is `None`), and dispatches an async ACL teardown.
    pub fn request_disconnect(&self, mac: Option<String>, clear_cache: bool) {
        let norm_mac = match mac {
            None => None,
            Some(raw) => {
                let Some(valid) = normalize_mac(&raw) else {
                    return;
                };
                Some(valid)
            }
        };
        let fallback_cached = self.shared.cfg.peer_cache.last_bt_mac();
        if clear_cache {
            self.shared
                .cfg
                .peer_cache
                .clear_last_bt_mac_if_matches(norm_mac.as_deref());
        }
        let now = Instant::now();
        let bluez_online = self.shared.bluez_online.load(Ordering::Acquire);
        let Ok(plan) = self.shared.state.lock().map(|mut st| {
            st.request_disconnect(norm_mac, fallback_cached, clear_cache, bluez_online, now)
        }) else {
            return;
        };
        if plan.cancel_rfcomm_hold {
            self.shared.cancel_post_creds_rfcomm_hold();
        }
        if plan.abort_pages {
            self.shared.abort_in_flight_pages();
        }
        for pending in plan.immediate_disconnects {
            dispatch_pending_disconnect(&self.shared, pending);
        }
    }

    /// Resolves the best known BT peer MAC (`explicit -> last_connected_mac -> peer_cache`)
    /// without mutating transport state.
    pub fn resolve_peer_mac(&self, explicit: Option<&str>) -> Option<String> {
        self.shared.resolve_target_mac(explicit)
    }

    /// Handles CarPlay `disableBluetooth` while a wireless session is active.
    pub fn disable_bluetooth_for_session(&self, mac: Option<String>, disconnect_acl: bool) {
        self.shared
            .wifi_carplay_active
            .store(true, Ordering::SeqCst);
        self.shared.cancel_post_creds_rfcomm_hold();
        let now = Instant::now();
        if let Ok(mut st) = self.shared.state.lock() {
            st.pause_paging_generic(now, Duration::from_secs(10));
            st.defer_paging(now, Duration::from_secs(10));
        }
        if disconnect_acl {
            self.request_disconnect(mac, false);
        }
    }

    /// Resets transient transport caches, aborts any active/recent outbound pages, and disconnects
    /// any active peer after `ClearPairings` or forgetting the last paired controller.
    pub fn reset_for_cleared_pairings(&self, target_mac: Option<String>) {
        let now = Instant::now();
        let fallback_cached = self.shared.cfg.peer_cache.last_bt_mac();
        self.shared.cfg.peer_cache.clear_last_bt_mac();
        self.shared.cfg.peer_cache.clear_rfcomm_channels();
        let bluez_online = self.shared.bluez_online.load(Ordering::Acquire);
        let Ok(plan) = self.shared.state.lock().map(|mut st| {
            st.reset_for_cleared_pairings(target_mac.as_deref(), fallback_cached, bluez_online, now)
        }) else {
            self.shared.cancel_post_creds_rfcomm_hold();
            return;
        };
        if plan.cancel_rfcomm_hold {
            self.shared.cancel_post_creds_rfcomm_hold();
        }
        if plan.abort_pages {
            self.shared.abort_in_flight_pages();
        }
        for pending in plan.immediate_disconnects {
            dispatch_pending_disconnect(&self.shared, pending);
        }
    }

    pub fn hci(&self) -> &str {
        &self.shared.cfg.hci
    }
}
