// SPDX-License-Identifier: GPL-3.0-or-later
//! `BtTransportPolicy` implementation for [`ConnectionPolicy`].
//!
//! Translates BlueZ transport queries (`is_explicit_pairing_active`, `is_paging_suppressed`,
//! `filter_paging_candidates`, `on_device_connected`, `on_inbound_profile_connection`) directly
//! against the single authoritative `ConnectionPolicy` state.

use super::{ConnectionPolicy, ConnectionPolicyInner, HoldMode};
use cprx_iap2::bluez::BtTransportPolicy;
use cprx_iap2::bt_cache::normalize_mac;
use std::time::Instant;

impl ConnectionPolicyInner {
    fn eval_held_peer_signal(
        &mut self,
        peer_up: &str,
        hold_scoped_to_mac: bool,
        allow_blank: bool,
        now: Instant,
    ) -> bool {
        if self.is_bt_mac_suppressed(peer_up, now) {
            return false;
        }
        if hold_scoped_to_mac {
            self.pin_displaced_peers_indefinitely();
            self.hold = HoldMode::Open;
            return true;
        }
        if allow_blank {
            self.hold = HoldMode::Open;
            return true;
        }
        false
    }

    fn on_bt_device_connected(
        &mut self,
        peer_mac: Option<&str>,
        now: Instant,
        external_pairing_active: bool,
    ) -> bool {
        if self.is_suspended() {
            return false;
        }
        let in_pairing = self.is_explicit_pairing_active(now) || external_pairing_active;
        let Some(up) = peer_mac.and_then(normalize_mac) else {
            return !self.is_paging_suppressed(now)
                && (in_pairing || self.active_connect_target(now).is_none());
        };
        match self.hold.clone() {
            HoldMode::TargetedConnect {
                target_mac,
                inbound_guard_until,
                ..
            } => {
                if now < inbound_guard_until {
                    up == target_mac
                } else {
                    !self.is_bt_mac_suppressed(&up, now)
                }
            }
            HoldMode::Open => !self.is_bt_mac_suppressed(&up, now),
            HoldMode::PairingWindow {
                until,
                scoped_to_mac,
                restore_user_disconnect,
            } => {
                if now < until {
                    self.eval_held_peer_signal(&up, scoped_to_mac, true, now)
                } else {
                    self.prune_expired(now);
                    match restore_user_disconnect {
                        None => !self.is_bt_mac_suppressed(&up, now),
                        Some(restored_scoped) => {
                            self.eval_held_peer_signal(&up, restored_scoped, in_pairing, now)
                        }
                    }
                }
            }
            HoldMode::UserDisconnected { scoped_to_mac } => {
                self.eval_held_peer_signal(&up, scoped_to_mac, in_pairing, now)
            }
        }
    }

    fn on_bt_inbound_profile_connection(
        &mut self,
        peer_mac: Option<&str>,
        now: Instant,
        external_pairing_active: bool,
    ) -> bool {
        if self.is_suspended() {
            return false;
        }
        let in_pairing = self.is_explicit_pairing_active(now) || external_pairing_active;
        let Some(up) = peer_mac.and_then(normalize_mac) else {
            return in_pairing
                || (self.active_connect_target(now).is_none()
                    && self.user_disconnected_scope() != Some(true));
        };
        // Never wipe an active `TargetedConnect` back to `HoldMode::Open` even if BlueZ's
        // lagging `Discoverable=true` edge is still settling after `ConnectSession(target)`.
        if let HoldMode::TargetedConnect {
            ref target_mac,
            inbound_guard_until,
            ..
        } = self.hold
            && now < inbound_guard_until
        {
            if up == *target_mac {
                self.release_peer(Some(&up), None);
                return true;
            }
            return false;
        }
        if in_pairing || self.is_pairing_hold_active(now) {
            self.release_peer(Some(&up), None);
            self.pin_displaced_peers_indefinitely();
            self.hold = HoldMode::Open;
            return true;
        }
        match self.hold.clone() {
            HoldMode::TargetedConnect { .. } | HoldMode::Open => {
                if self.is_bt_mac_cleared_only(&up, now) {
                    self.release_peer(Some(&up), None);
                    return true;
                }
                !self.is_bt_mac_suppressed(&up, now)
            }
            HoldMode::PairingWindow {
                restore_user_disconnect: None,
                ..
            } => {
                self.prune_expired(now);
                if self.is_bt_mac_cleared_only(&up, now) {
                    self.release_peer(Some(&up), None);
                    return true;
                }
                !self.is_bt_mac_suppressed(&up, now)
            }
            HoldMode::UserDisconnected { scoped_to_mac }
            | HoldMode::PairingWindow {
                restore_user_disconnect: Some(scoped_to_mac),
                ..
            } => self.eval_held_peer_signal(&up, scoped_to_mac, true, now),
        }
    }
}

impl BtTransportPolicy for ConnectionPolicy {
    fn is_explicit_pairing_active(&self, now: Instant) -> bool {
        self.lock().is_explicit_pairing_active(now)
    }

    fn is_paging_suppressed(&self, now: Instant) -> bool {
        self.lock().is_paging_suppressed(now)
    }

    fn filter_paging_candidates(&self, mut candidates: Vec<String>, now: Instant) -> Vec<String> {
        let st = self.lock();
        if st.is_suspended() {
            return Vec::new();
        }
        if let HoldMode::TargetedConnect { ref target_mac, .. } = st.hold {
            return vec![target_mac.clone()];
        }
        candidates.retain(|m| !st.is_bt_mac_suppressed(m, now));
        candidates
    }

    fn on_device_connected(
        &self,
        peer_mac: Option<&str>,
        now: Instant,
        external_pairing_active: bool,
    ) -> bool {
        self.lock()
            .on_bt_device_connected(peer_mac, now, external_pairing_active)
    }

    fn on_inbound_profile_connection(
        &self,
        peer_mac: Option<&str>,
        now: Instant,
        external_pairing_active: bool,
    ) -> bool {
        self.lock()
            .on_bt_inbound_profile_connection(peer_mac, now, external_pairing_active)
    }

    fn is_bootstrap_handoff_in_flight(&self) -> bool {
        self.is_bt_bootstrap_in_flight()
    }
}
