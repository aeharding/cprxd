// SPDX-License-Identifier: GPL-3.0-or-later
//! Device-signal, pairing-window, disconnect planning/queueing, and pairing-clear transitions on
//! [`BtTransportState`].

use super::{BtTransportState, DisconnectRequest, PendingDisconnect, RequestDisconnectPlan};
use crate::bluez::disconnect::DisconnectMode;
use crate::bt_cache::normalize_mac;
use std::time::{Duration, Instant};

impl BtTransportState {
    fn active_page_matches(&self, peer_mac: &str) -> bool {
        self.active_page
            .as_ref()
            .is_some_and(|p| p.peer_mac.eq_ignore_ascii_case(peer_mac))
    }

    fn active_rfcomm_matches(&self, peer_mac: &str) -> bool {
        self.active_rfcomm
            .as_ref()
            .is_some_and(|r| r.peer_mac.eq_ignore_ascii_case(peer_mac))
    }

    fn clear_last_connected_mac_if_matches(&mut self, target_mac: Option<&str>) {
        let norm_target = match target_mac {
            None => None,
            Some(raw) => match normalize_mac(raw) {
                Some(m) => Some(m),
                None => return,
            },
        };
        let should_clear = match norm_target.as_deref() {
            None => true,
            Some(target) => self.last_connected_mac.as_deref() == Some(target),
        };
        if should_clear {
            self.last_connected_mac = None;
        }
    }

    pub(super) fn enqueue_disconnect_req(&mut self, req: DisconnectRequest) {
        if let Some(existing) = self.disconnect_queue.iter_mut().find(|r| {
            r.target_mac == req.target_mac
                && (!r.clear_cache || !req.clear_cache || r.clear_scope == req.clear_scope)
        }) {
            if !existing.clear_cache && req.clear_cache {
                existing.clear_cache = true;
                existing.clear_scope = req.clear_scope;
            }
            existing.mode = existing.mode.merge(req.mode);
        } else {
            self.disconnect_queue.push(req);
        }
    }

    fn collect_active_or_recent_paging_macs(&self, now: Instant) -> Vec<String> {
        let mut macs: Vec<String> = Vec::new();
        let mut push_unique = |mac: String| {
            if !macs.iter().any(|m| m.eq_ignore_ascii_case(&mac)) {
                macs.push(mac);
            }
        };
        if let Some(ref p) = self.active_page {
            push_unique(p.peer_mac.clone());
        }
        for mac in self.peers.recent_paging_macs(now) {
            push_unique(mac);
        }
        if let Some(mac) = self.pager.active_or_recent_page_mac(now) {
            push_unique(mac);
        }
        macs
    }

    fn enqueue_or_plan_cancel_pages(
        &mut self,
        cancel_macs: Vec<String>,
        bluez_online: bool,
        immediate: &mut Vec<PendingDisconnect>,
    ) {
        for mac in cancel_macs {
            self.peers.clear_disconnected_latch(&mac);
            if bluez_online {
                self.enqueue_disconnect_req(DisconnectRequest {
                    target_mac: Some(mac.clone()),
                    clear_scope: Some(mac),
                    clear_cache: false,
                    mode: DisconnectMode::CancelPendingPage,
                });
            } else {
                immediate
                    .push(self.make_pending_disconnect(mac, DisconnectMode::CancelPendingPage));
            }
        }
    }

    pub(super) fn make_pending_disconnect(
        &self,
        peer_mac: String,
        mode: DisconnectMode,
    ) -> PendingDisconnect {
        let skip_already_disconnected =
            !mode.bypass_cache() && self.peers.is_confirmed_disconnected(&peer_mac);
        let acl_epoch = self.peers.acl_epoch(&peer_mac);
        PendingDisconnect {
            peer_mac,
            mode,
            acl_epoch,
            skip_already_disconnected,
        }
    }

    /// Phase 1 of `Device1.PropertiesChanged(Connected=true / ServicesResolved=true)`: updates
    /// ACL state and returns `true` iff the signal should proceed to policy evaluation and wake.
    pub fn observe_device_connected(
        &mut self,
        peer_mac: Option<&str>,
        now: Instant,
        wifi_active: bool,
    ) -> bool {
        if let Some(mac) = peer_mac {
            self.peers.on_acl_connected(mac);
        }
        if wifi_active || self.active_rfcomm.is_some() {
            return false;
        }
        !self.pager.is_self_induced_connected_signal(now, peer_mac)
    }

    /// Phase 2 of `Device1.PropertiesChanged(Connected=true / ServicesResolved=true)` after
    /// `BtTransportPolicy::on_device_connected` approved the peer.
    pub fn apply_device_connected_wake(
        &mut self,
        peer_mac: Option<&str>,
        services_resolved: bool,
        now: Instant,
    ) -> bool {
        if !self
            .pause_paging
            .should_wake_on_device_connected(peer_mac, now)
        {
            return false;
        }
        let woken =
            self.pager
                .on_device_connected_signal_for_peer(now, peer_mac, services_resolved);
        if woken && let Some(mac) = peer_mac.and_then(normalize_mac) {
            self.last_connected_mac = Some(mac);
        }
        woken
    }

    /// Handles `Device1.PropertiesChanged(Connected=false)` for `peer_mac`, clearing stale
    /// `Connected` state (including `creds_tainted_acl`) when no worker currently owns `peer_mac`.
    pub fn on_device_disconnected(&mut self, peer_mac: &str) {
        let has_active = self.active_page_matches(peer_mac) || self.active_rfcomm_matches(peer_mac);
        self.peers.on_device_disconnected(peer_mac, has_active);
    }

    /// Atomically transitions pairing-start state: clears pre-pairing echo & stale-ACL tracking,
    /// bumps pager generation, and queues (or returns for immediate pre-BlueZ dispatch) a forced
    /// `CancelPendingPage` disconnect for every active or recently-launched outbound page target.
    pub fn on_pairing_started(
        &mut self,
        now: Instant,
        bluez_online: bool,
    ) -> Vec<PendingDisconnect> {
        let cancel_macs = self.collect_active_or_recent_paging_macs(now);
        self.pager.on_pairing_started();

        let mut immediate = Vec::new();
        self.enqueue_or_plan_cancel_pages(cancel_macs, bluez_online, &mut immediate);
        immediate
    }

    /// Tears down in-flight outbound pages, active RFCOMM hold, and active/known peer ACLs for
    /// `SetSuspended { suspended: true }` without clearing `last_connected_mac`, `last_bt_mac`,
    /// or `refused_rfcomm` peer caches.
    pub fn on_suspended(
        &mut self,
        active_peer_mac: Option<&str>,
        fallback_cached: Option<String>,
        bluez_online: bool,
        now: Instant,
    ) -> RequestDisconnectPlan {
        let cancel_macs = self.collect_active_or_recent_paging_macs(now);
        self.pager.on_pairing_started();
        self.pause_paging.clear();

        let mut disconnect_macs: Vec<String> = Vec::new();
        let mut push_disconnect = |mac: String| {
            let already_queued = cancel_macs
                .iter()
                .chain(disconnect_macs.iter())
                .any(|m| m.eq_ignore_ascii_case(&mac));
            if !already_queued {
                disconnect_macs.push(mac);
            }
        };
        if let Some(mac) = self
            .active_rfcomm
            .as_ref()
            .and_then(|r| normalize_mac(&r.peer_mac))
        {
            push_disconnect(mac);
        }
        if let Some(mac) = active_peer_mac.and_then(normalize_mac) {
            push_disconnect(mac);
        }
        if let Some(mac) = self.resolve_target_mac(None, fallback_cached) {
            push_disconnect(mac);
        }

        let mut immediate_disconnects = Vec::new();
        self.enqueue_or_plan_cancel_pages(cancel_macs, bluez_online, &mut immediate_disconnects);
        for mac in disconnect_macs {
            if bluez_online {
                self.enqueue_disconnect_req(DisconnectRequest {
                    target_mac: Some(mac),
                    clear_scope: None,
                    clear_cache: false,
                    mode: DisconnectMode::Cached,
                });
            } else {
                immediate_disconnects
                    .push(self.make_pending_disconnect(mac, DisconnectMode::Cached));
            }
        }
        RequestDisconnectPlan {
            cancel_rfcomm_hold: true,
            abort_pages: true,
            immediate_disconnects,
        }
    }

    pub fn request_disconnect(
        &mut self,
        norm_mac: Option<String>,
        fallback_cached: Option<String>,
        clear_cache: bool,
        bluez_online: bool,
        now: Instant,
    ) -> RequestDisconnectPlan {
        let targets_active_rfcomm = match norm_mac.as_deref() {
            None => true,
            Some(target) => self
                .active_rfcomm
                .as_ref()
                .map(|r| r.peer_mac.as_str())
                .or(self.last_connected_mac.as_deref())
                .is_none_or(|active| active.eq_ignore_ascii_case(target)),
        };
        let resolved = self.resolve_target_mac(norm_mac.as_deref(), fallback_cached);
        let paging_macs = if norm_mac.is_none() {
            self.collect_active_or_recent_paging_macs(now)
        } else {
            Vec::new()
        };
        let resolved_is_paging = resolved.as_deref().is_some_and(|target| {
            self.active_page_matches(target)
                || self.peers.is_paging_or_recent(target, now)
                || self
                    .pager
                    .active_or_recent_page_mac(now)
                    .is_some_and(|p| p.eq_ignore_ascii_case(target))
        });
        let extra_cancel_macs: Vec<String> = paging_macs
            .into_iter()
            .filter(|m| {
                resolved
                    .as_deref()
                    .is_none_or(|r| !r.eq_ignore_ascii_case(m))
            })
            .collect();
        let abort_pages = resolved_is_paging || !extra_cancel_macs.is_empty();
        let mode = if resolved_is_paging {
            if let Some(ref peer) = resolved {
                self.peers.clear_disconnected_latch(peer);
            }
            DisconnectMode::CancelPendingPage
        } else {
            DisconnectMode::Cached
        };
        if clear_cache {
            if let Some(ref peer) = resolved {
                self.refused_rfcomm.clear_peer(peer);
            }
            for peer in &extra_cancel_macs {
                self.refused_rfcomm.clear_peer(peer);
            }
            self.clear_last_connected_mac_if_matches(norm_mac.as_deref());
            self.pause_paging.pause_generic(now, Duration::from_secs(2));
        }
        let mut immediate_disconnects = Vec::new();
        if bluez_online {
            if resolved.is_some() || (clear_cache && extra_cancel_macs.is_empty()) {
                self.enqueue_disconnect_req(DisconnectRequest {
                    target_mac: resolved,
                    clear_scope: norm_mac,
                    clear_cache,
                    mode,
                });
            }
        } else if let Some(mac) = resolved {
            immediate_disconnects.push(self.make_pending_disconnect(mac, mode));
        }
        self.enqueue_or_plan_cancel_pages(
            extra_cancel_macs,
            bluez_online,
            &mut immediate_disconnects,
        );
        RequestDisconnectPlan {
            cancel_rfcomm_hold: targets_active_rfcomm,
            abort_pages,
            immediate_disconnects,
        }
    }

    pub fn take_pending_disconnects(
        &mut self,
        fallback_cached: Option<String>,
    ) -> Vec<PendingDisconnect> {
        let pending = std::mem::take(&mut self.disconnect_queue);
        let mut out = Vec::with_capacity(pending.len());
        for req in pending {
            let target_mac =
                self.resolve_target_mac(req.target_mac.as_deref(), fallback_cached.clone());
            if req.clear_cache {
                self.clear_last_connected_mac_if_matches(req.clear_scope.as_deref());
            }
            if let Some(mac) = target_mac {
                out.push(self.make_pending_disconnect(mac, req.mode));
            }
        }
        out
    }

    pub fn on_disconnect_finished(
        &mut self,
        peer_mac: &str,
        expected_epoch: Option<u32>,
        confirmed: bool,
        has_error: bool,
    ) {
        self.peers
            .on_disconnect_confirmed(peer_mac, expected_epoch, confirmed, has_error);
    }

    pub fn reset_for_cleared_pairings(
        &mut self,
        target_mac: Option<&str>,
        fallback_cached: Option<String>,
        bluez_online: bool,
        now: Instant,
    ) -> RequestDisconnectPlan {
        let paging_macs = self.collect_active_or_recent_paging_macs(now);
        let active_mac = self.resolve_target_mac(target_mac, fallback_cached);
        let active_is_paging = active_mac
            .as_deref()
            .is_some_and(|m| paging_macs.iter().any(|p| p.eq_ignore_ascii_case(m)));
        let extra_cancel_macs: Vec<String> = paging_macs
            .into_iter()
            .filter(|m| {
                active_mac
                    .as_deref()
                    .is_none_or(|r| !r.eq_ignore_ascii_case(m))
            })
            .collect();
        let abort_pages = active_is_paging || !extra_cancel_macs.is_empty();

        self.last_connected_mac = None;
        self.refused_rfcomm.clear_all();
        self.pause_paging.clear();
        self.pause_paging.pause_generic(now, Duration::from_secs(2));
        self.pager.reset_and_arm(now, Duration::from_secs(2));

        let mut immediate_disconnects = Vec::new();
        if let Some(mac) = active_mac {
            let mode = if active_is_paging {
                self.peers.clear_disconnected_latch(&mac);
                DisconnectMode::CancelPendingPage
            } else {
                DisconnectMode::Cached
            };
            if bluez_online {
                self.enqueue_disconnect_req(DisconnectRequest {
                    target_mac: Some(mac),
                    clear_scope: None,
                    clear_cache: true,
                    mode,
                });
            } else {
                immediate_disconnects.push(self.make_pending_disconnect(mac, mode));
            }
        }
        self.enqueue_or_plan_cancel_pages(
            extra_cancel_macs,
            bluez_online,
            &mut immediate_disconnects,
        );
        RequestDisconnectPlan {
            cancel_rfcomm_hold: true,
            abort_pages,
            immediate_disconnects,
        }
    }
}
