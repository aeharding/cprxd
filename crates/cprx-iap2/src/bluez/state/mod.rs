// SPDX-License-Identifier: GPL-3.0-or-later
//! Unified single-owner Bluetooth transport lifecycle state machine (`BtTransportState`).
//!
//! Consolidates per-peer BR/EDR ACL state, active page / RFCOMM tracking, bounded exponential
//! backoff paging, post-credentials paging pauses, stale-ACL self-heal, and disconnect queueing
//! under one strictly leaf lock (`Mutex<BtTransportState>`) with zero I/O or cross-crate policy
//! calls performed while locked.

mod events;
mod peer_link;

pub use peer_link::{PeerAclState, PeerLinkMap};

use super::disconnect::{DisconnectMode, RfcommBootstrapMode, should_disconnect_acl_after_rfcomm};
use super::pager::{BtPagerState, PageAttemptOutcome, RefusedRfcommCache};
use super::policy::{PageLaunchKind, PagingPause};
use super::{
    CONNECTED_SETTLE_DELAY, PAIRING_EXIT_SETTLE_DELAY, STALE_ACL_REFUSED_THRESHOLD,
    UNPAIRED_TIMEOUT_POST_DISCONNECT_SETTLE,
};
use crate::bt_cache::normalize_mac;
use crate::rfcomm_runner::{PostWifiClosePolicy, RfcommCloseReason};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisconnectRequest {
    pub target_mac: Option<String>,
    pub clear_scope: Option<String>,
    pub clear_cache: bool,
    pub mode: DisconnectMode,
}

/// Concrete disconnect action ready to execute outside the `BtTransportState` lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingDisconnect {
    pub peer_mac: String,
    pub mode: DisconnectMode,
    pub acl_epoch: u32,
    pub skip_already_disconnected: bool,
}

/// Metadata for an actively running outbound page (`cprx-bt-direct` or `cprx-bt-page`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivePage {
    pub peer_mac: String,
    pub gen_id: u32,
    pub abort_epoch: u32,
    pub launch_kind: PageLaunchKind,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ActiveRfcomm {
    peer_mac: String,
    bootstrap: RfcommBootstrapMode,
}

/// Action plan returned by [`BtTransportState::request_disconnect`] and
/// [`BtTransportState::reset_for_cleared_pairings`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestDisconnectPlan {
    pub cancel_rfcomm_hold: bool,
    pub abort_pages: bool,
    pub immediate_disconnects: Vec<PendingDisconnect>,
}

/// Action plan returned by [`BtTransportState::plan_rfcomm_close`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RfcommClosePlan {
    pub wifi_creds_sent: bool,
    pub sync_disconnect_epoch: Option<u32>,
    pub is_unpaired_timeout: bool,
}

/// Result of completing one outbound page attempt (`cprx-bt-page`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageCompletionInput<'a> {
    pub peer_mac: &'a str,
    pub launched_gen: u32,
    pub now: Instant,
    pub outcome: PageAttemptOutcome,
    pub connection_refused: bool,
    pub eligible_stale_heal: bool,
    pub bluez_online: bool,
}

/// Single authoritative Bluetooth transport lifecycle state owned by `BluezShared`.
#[derive(Debug)]
pub struct BtTransportState {
    peers: PeerLinkMap,
    active_page: Option<ActivePage>,
    active_rfcomm: Option<ActiveRfcomm>,
    pager: BtPagerState,
    pause_paging: PagingPause,
    last_connected_mac: Option<String>,
    disconnect_queue: Vec<DisconnectRequest>,
    refused_rfcomm: RefusedRfcommCache,
}

impl BtTransportState {
    pub fn new(now: Instant) -> Self {
        Self {
            peers: PeerLinkMap::default(),
            active_page: None,
            active_rfcomm: None,
            pager: BtPagerState::new(now),
            pause_paging: PagingPause::default(),
            last_connected_mac: None,
            disconnect_queue: Vec::new(),
            refused_rfcomm: RefusedRfcommCache::default(),
        }
    }

    pub fn peers(&self) -> &PeerLinkMap {
        &self.peers
    }

    pub fn pager(&self) -> &BtPagerState {
        &self.pager
    }

    pub fn has_active_page(&self) -> bool {
        self.active_page.is_some()
    }

    pub fn has_active_rfcomm(&self) -> bool {
        self.active_rfcomm.is_some()
    }

    pub fn last_connected_mac(&self) -> Option<&str> {
        self.last_connected_mac.as_deref()
    }

    #[cfg(test)]
    pub fn set_last_connected_mac(&mut self, mac: Option<String>) {
        self.last_connected_mac = mac.as_deref().and_then(normalize_mac);
    }

    pub fn is_paging_paused(&self, now: Instant) -> bool {
        self.pause_paging.is_paused(now)
    }

    pub fn is_refused_rfcomm(&self, peer_mac: &str, channel: u8) -> bool {
        self.refused_rfcomm.is_refused(peer_mac, channel)
    }

    pub fn record_refused_rfcomm(&mut self, peer_mac: &str, channel: u8) {
        self.refused_rfcomm.record_refused(peer_mac, channel);
    }

    pub fn clear_refused_rfcomm_peer(&mut self, peer_mac: &str) {
        self.refused_rfcomm.clear_peer(peer_mac);
    }

    pub fn resolve_target_mac(
        &self,
        explicit: Option<&str>,
        cached_last: Option<String>,
    ) -> Option<String> {
        explicit
            .and_then(normalize_mac)
            .or_else(|| self.last_connected_mac.clone())
            .or(cached_last)
    }

    pub fn set_wifi_active_clear_pause(&mut self) {
        self.pause_paging.clear();
    }

    pub fn defer_paging(&mut self, now: Instant, dur: Duration) {
        self.pager.defer_at_least(now, dur);
    }

    pub fn pause_paging_generic(&mut self, now: Instant, dur: Duration) {
        self.pause_paging.pause_generic(now, dur);
    }

    pub fn pause_paging_for_post_creds(
        &mut self,
        peer_mac: Option<&str>,
        now: Instant,
        dur: Duration,
    ) {
        self.pause_paging.pause_for_post_creds(peer_mac, now, dur);
        self.pager.defer_at_least(now, dur);
    }

    pub fn clear_generic_paging_pause(&mut self, now: Instant) -> bool {
        self.pause_paging.clear_generic(now)
    }

    pub fn reset_pager_for_idle(&mut self, now: Instant, delay: Duration) {
        self.pager.reset_and_arm(now, delay);
    }

    /// Handles a `wifi_carplay_active: true -> false` edge without clobbering an explicit
    /// `ConnectSession` or event-triggered wake that was already armed while teardown ran.
    pub fn on_wifi_carplay_inactive(&mut self, now: Instant, delay: Duration) {
        if self.pager.is_event_triggered() {
            return;
        }
        self.pager.reset_and_arm(now, delay);
    }

    pub fn resume_after_pairing_exit(
        &mut self,
        now: Instant,
        policy_suppressed: bool,
        wifi_active: bool,
    ) -> bool {
        let cleared = self.pause_paging.clear_generic(now);
        if cleared && !policy_suppressed && !wifi_active {
            self.pager.reset_and_arm(now, PAIRING_EXIT_SETTLE_DELAY);
            true
        } else {
            false
        }
    }

    /// Clears stale paging pauses after exiting `SetSuspended` and immediately re-arms background
    /// outbound BT paging when idle and not suppressed by `BtTransportPolicy` (respecting any
    /// pre-existing `UserDisconnected` hold). Drops undrained non-cache-clearing suspend
    /// disconnects so a rapid suspend->resume transition cannot tear down the fresh wake.
    pub fn resume_from_suspend(
        &mut self,
        now: Instant,
        policy_suppressed: bool,
        wifi_active: bool,
    ) -> bool {
        self.pause_paging.clear();
        if !policy_suppressed && !wifi_active {
            self.disconnect_queue.retain(|r| r.clear_cache);
            self.peers.clear_all_disconnected_latches();
            self.pager.reset_and_arm(now, Duration::ZERO);
            true
        } else {
            false
        }
    }

    pub fn trigger_connect(&mut self, valid_target: Option<String>, now: Instant) {
        self.trigger_connect_with_pairing_exit(valid_target, now, false);
    }

    /// Clears paging pauses and arms an event-triggered outbound BT page, applying
    /// [`CONNECTED_SETTLE_DELAY`] (`300 ms`) when exiting pairing or when the target already has
    /// an open BR/EDR ACL so inbound phone RFCOMM connections win without glare.
    pub fn trigger_connect_with_pairing_exit(
        &mut self,
        valid_target: Option<String>,
        now: Instant,
        exited_pairing: bool,
    ) {
        self.pause_paging.clear();
        let target_acl_connected = valid_target
            .as_deref()
            .is_some_and(|m| matches!(self.peers.acl_state(m), Some(PeerAclState::Connected)));
        if let Some(m) = valid_target {
            self.peers.clear_disconnected_latch(&m);
            self.last_connected_mac = Some(m);
        } else {
            self.peers.clear_all_disconnected_latches();
        }
        let delay = if exited_pairing || target_acl_connected {
            CONNECTED_SETTLE_DELAY
        } else {
            Duration::ZERO
        };
        self.pager.reset_and_arm_triggered(now, delay);
    }

    pub fn can_launch_page(
        &self,
        now: Instant,
        policy_suppressed: bool,
        disc_suppress: bool,
    ) -> Option<PageLaunchKind> {
        if self.active_rfcomm.is_some()
            || self.active_page.is_some()
            || self.pause_paging.is_paused(now)
            || policy_suppressed
            || !self.pager.is_due(now)
        {
            return None;
        }
        let triggered = self.pager.is_event_triggered();
        if !(triggered || !disc_suppress) {
            return None;
        }
        Some(if triggered {
            PageLaunchKind::EventTriggered
        } else {
            PageLaunchKind::Background
        })
    }

    pub fn begin_page_from_candidates(
        &mut self,
        candidates: &[String],
        now: Instant,
        abort_epoch: u32,
        launch_kind: PageLaunchKind,
    ) -> Option<ActivePage> {
        if self.active_page.is_some() {
            return None;
        }
        let Some(mac) = self.pager.pick_candidate(candidates).map(str::to_string) else {
            self.pager.defer_at_least(now, Duration::from_millis(500));
            return None;
        };
        let gen_id = self.pager.begin_attempt_for(&mac);
        self.peers.on_page_started(&mac);
        let active = ActivePage {
            peer_mac: mac,
            gen_id,
            abort_epoch,
            launch_kind,
        };
        self.active_page = Some(active.clone());
        Some(active)
    }

    pub fn begin_direct_boot_page(
        &mut self,
        peer_mac: &str,
        abort_epoch: u32,
    ) -> Option<ActivePage> {
        if self.active_page.is_some() {
            return None;
        }
        let mac = normalize_mac(peer_mac)?;
        let gen_id = self.pager.begin_attempt_for(&mac);
        self.peers.on_page_started(&mac);
        let active = ActivePage {
            peer_mac: mac,
            gen_id,
            abort_epoch,
            launch_kind: PageLaunchKind::Background,
        };
        self.active_page = Some(active.clone());
        Some(active)
    }

    pub fn abort_unspawned_page(
        &mut self,
        peer_mac: &str,
        launched_gen: u32,
        now: Instant,
        delay: Duration,
    ) {
        if self
            .active_page
            .as_ref()
            .is_some_and(|p| p.gen_id == launched_gen)
        {
            self.active_page = None;
        }
        self.peers.on_page_spawn_failed(peer_mac);
        self.pager.abort_attempt(launched_gen, now, delay);
    }

    pub fn finish_page_without_backoff(&mut self, launched_gen: u32, now: Instant) {
        if let Some(ref p) = self.active_page
            && p.gen_id == launched_gen
        {
            self.peers.on_page_finished(&p.peer_mac, now);
        }
        self.pager.finish_attempt_without_backoff(launched_gen, now);
    }

    pub fn release_active_page(&mut self, launched_gen: u32, now: Instant) {
        if self
            .active_page
            .as_ref()
            .is_some_and(|p| p.gen_id == launched_gen)
            && let Some(page) = self.active_page.take()
        {
            self.peers.on_page_finished(&page.peer_mac, now);
        }
    }

    pub fn complete_page_attempt(
        &mut self,
        input: PageCompletionInput<'_>,
    ) -> Option<PendingDisconnect> {
        self.peers.on_page_finished(input.peer_mac, input.now);
        self.pager
            .record_outcome(input.launched_gen, input.now, input.outcome);
        let threshold = if self.peers.is_creds_tainted(input.peer_mac) {
            1
        } else {
            STALE_ACL_REFUSED_THRESHOLD
        };
        let eligible_heal = input.eligible_stale_heal
            && self.active_rfcomm.is_none()
            && !self.pause_paging.is_paused(input.now);
        let trigger_heal = self.pager.evaluate_stale_acl_disconnect_with_threshold(
            input.launched_gen,
            input.now,
            input.peer_mac,
            input.connection_refused,
            eligible_heal,
            threshold,
        );
        if !trigger_heal {
            return None;
        }
        let mac = normalize_mac(input.peer_mac)?;
        self.peers.clear_disconnected_latch(&mac);
        if input.bluez_online {
            self.enqueue_disconnect_req(DisconnectRequest {
                target_mac: Some(mac.clone()),
                clear_scope: Some(mac),
                clear_cache: false,
                mode: DisconnectMode::ForceAcl,
            });
            None
        } else {
            Some(self.make_pending_disconnect(mac, DisconnectMode::ForceAcl))
        }
    }

    pub fn try_begin_rfcomm(&mut self, peer_mac: &str) -> bool {
        if self.active_rfcomm.is_some() {
            return false;
        }
        let norm = normalize_mac(peer_mac);
        if let Some(ref m) = norm {
            self.peers.on_acl_connected(m);
            self.last_connected_mac = Some(m.clone());
        }
        self.active_rfcomm = Some(ActiveRfcomm {
            peer_mac: norm.unwrap_or_else(|| peer_mac.to_string()),
            bootstrap: RfcommBootstrapMode::NoCredentialsSent,
        });
        true
    }

    pub fn on_rfcomm_wifi_creds_sent(
        &mut self,
        peer_mac: &str,
        paired_at_creds: bool,
        max_unpaired_hold: Duration,
    ) -> PostWifiClosePolicy {
        let mode = if paired_at_creds {
            RfcommBootstrapMode::PairedCredsSent
        } else {
            RfcommBootstrapMode::UnpairedCredsSent
        };
        if let Some(ref mut active) = self.active_rfcomm
            && active.peer_mac.eq_ignore_ascii_case(peer_mac)
        {
            active.bootstrap = mode;
        }
        self.peers.on_wifi_creds_sent(peer_mac);
        if paired_at_creds {
            PostWifiClosePolicy::FastClose
        } else {
            PostWifiClosePolicy::HoldUntilPeerOrCancel {
                max_hold: max_unpaired_hold,
            }
        }
    }

    pub fn plan_rfcomm_close(
        &self,
        peer_mac: &str,
        close_reason: RfcommCloseReason,
        disconnect_acl_on_bootstrap: bool,
        runtime_idle: bool,
    ) -> RfcommClosePlan {
        let bootstrap_mode = self
            .active_rfcomm
            .as_ref()
            .filter(|r| r.peer_mac.eq_ignore_ascii_case(peer_mac))
            .map_or(RfcommBootstrapMode::NoCredentialsSent, |r| r.bootstrap);
        let wifi_creds_sent = !matches!(bootstrap_mode, RfcommBootstrapMode::NoCredentialsSent);
        let is_unpaired_timeout = matches!(bootstrap_mode, RfcommBootstrapMode::UnpairedCredsSent)
            && close_reason == RfcommCloseReason::Timeout;
        let sync_disconnect_epoch = should_disconnect_acl_after_rfcomm(
            bootstrap_mode,
            close_reason,
            disconnect_acl_on_bootstrap,
            runtime_idle,
            peer_mac,
        )
        .then(|| self.peers.acl_epoch(peer_mac));
        RfcommClosePlan {
            wifi_creds_sent,
            sync_disconnect_epoch,
            is_unpaired_timeout,
        }
    }

    pub fn finish_rfcomm_sync_disconnect(
        &mut self,
        peer_mac: &str,
        expected_epoch: u32,
        confirmed: bool,
        has_error: bool,
        is_unpaired_timeout: bool,
        now: Instant,
    ) {
        self.peers
            .on_disconnect_confirmed(peer_mac, Some(expected_epoch), confirmed, has_error);
        if is_unpaired_timeout {
            self.pager
                .defer_at_least(now, UNPAIRED_TIMEOUT_POST_DISCONNECT_SETTLE);
        }
    }

    pub fn release_active_rfcomm(&mut self) {
        self.active_rfcomm = None;
    }
}
