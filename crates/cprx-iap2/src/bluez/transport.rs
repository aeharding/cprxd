// SPDX-License-Identifier: GPL-3.0-or-later
//! Clean transport boundary traits separating BlueZ I/O (`cprx-iap2::bluez`) from daemon
//! connection/pairing policy and unified persistence (`cprxd`).

use crate::bt_cache::normalize_mac;
use std::time::Instant;

/// Authoritative connection/pairing policy queried by the BlueZ transport layer.
///
/// Implementations own all pairing-window, user-disconnect, target-pinning, and peer-suppression
/// decisions so `cprx-iap2::bluez` stays strictly a thin transport without duplicated state.
pub trait BtTransportPolicy: Send + Sync + 'static {
    /// Returns `true` while an explicit `SetPairingMode` window is active at `now`.
    fn is_explicit_pairing_active(&self, now: Instant) -> bool;

    /// Returns `true` when unprompted outbound BT paging must be suppressed at `now`.
    fn is_paging_suppressed(&self, now: Instant) -> bool;

    /// Filters outbound paging candidates according to active target pinning and peer suppression.
    fn filter_paging_candidates(&self, candidates: Vec<String>, now: Instant) -> Vec<String>;

    /// Evaluates an incoming `Device1.Connected=true` / `ServicesResolved=true` signal,
    /// returning `true` iff the peer is allowed to wake outbound paging.
    fn on_device_connected(
        &self,
        peer_mac: Option<&str>,
        now: Instant,
        external_pairing_active: bool,
    ) -> bool;

    /// Evaluates an inbound `Profile1.NewConnection` RFCOMM request, returning `true` iff
    /// the peer is allowed to start BT iAP2 bootstrap.
    fn on_inbound_profile_connection(
        &self,
        peer_mac: Option<&str>,
        now: Instant,
        external_pairing_active: bool,
    ) -> bool;

    /// Returns `true` when the daemon has armed a paired sequential BT bootstrap handoff
    /// (`pending_bootstrap_gen` in flight) and expects `cprx-iap2-bt` to fast-close RFCOMM and
    /// complete synchronous ACL teardown rather than entering a passive unpaired hold.
    fn is_bootstrap_handoff_in_flight(&self) -> bool {
        false
    }
}

/// Default permissive [`BtTransportPolicy`] for unit tests.
#[cfg(test)]
#[derive(Debug, Default, Clone, Copy)]
pub struct AllowAllBtPolicy;

#[cfg(test)]
impl BtTransportPolicy for AllowAllBtPolicy {
    fn is_explicit_pairing_active(&self, _now: Instant) -> bool {
        false
    }

    fn is_paging_suppressed(&self, _now: Instant) -> bool {
        false
    }

    fn filter_paging_candidates(&self, candidates: Vec<String>, _now: Instant) -> Vec<String> {
        candidates
    }

    fn on_device_connected(
        &self,
        _peer_mac: Option<&str>,
        _now: Instant,
        _external_pairing_active: bool,
    ) -> bool {
        true
    }

    fn on_inbound_profile_connection(
        &self,
        _peer_mac: Option<&str>,
        _now: Instant,
        _external_pairing_active: bool,
    ) -> bool {
        true
    }
}

/// Persistent cache abstraction for `last_bt_mac` and learned outbound iAP2 RFCOMM channels,
/// backed in production by `cprxd`'s unified JSON `PairingStore`.
pub trait BtPeerCache: Send + Sync + 'static {
    fn last_bt_mac(&self) -> Option<String>;

    fn set_last_bt_mac(&self, peer_mac: &str) -> Result<(), String>;

    fn clear_last_bt_mac(&self);

    /// Clears `last_bt_mac` when `target_mac` is `None` or matches the currently cached MAC.
    /// Malformed `Some(...)` targets are ignored fail-closed.
    fn clear_last_bt_mac_if_matches(&self, target_mac: Option<&str>) {
        match target_mac {
            None => self.clear_last_bt_mac(),
            Some(raw) => {
                let Some(target) = normalize_mac(raw) else {
                    return;
                };
                if self.last_bt_mac().as_deref() == Some(target.as_str()) {
                    self.clear_last_bt_mac();
                }
            }
        }
    }

    fn rfcomm_channel(&self, peer_mac: &str) -> Option<u8>;

    fn set_rfcomm_channel(&self, peer_mac: &str, channel: u8) -> Result<(), String>;

    fn remove_rfcomm_channel(&self, peer_mac: &str) -> Result<(), String>;

    fn clear_rfcomm_channels(&self);

    /// Returns `true` when `peer_mac` is already associated with a persisted HAP controller
    /// pairing (fast reconnect path). `cprxd`'s unified `PairingStore` overrides this per peer so
    /// first-time unpaired phones keep RFCOMM and the BR/EDR ACL alive while the user completes
    /// iOS's `"Use CarPlay?"` prompts.
    fn is_peer_hap_paired(&self, _peer_mac: &str) -> bool {
        true
    }
}
