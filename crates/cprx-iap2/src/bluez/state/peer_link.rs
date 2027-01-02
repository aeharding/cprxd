// SPDX-License-Identifier: GPL-3.0-or-later
//! Per-peer BR/EDR ACL lifecycle state tracker with monotonic epoch guards and post-`0x5703`
//! credential-taint tracking.

use super::super::SELF_CONNECTED_ECHO_WINDOW;
use crate::bt_cache::{format_mac, parse_mac};
use std::time::Instant;

/// Authoritative per-peer BR/EDR ACL lifecycle state tracked by [`super::BtTransportState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerAclState {
    /// Link state is unknown (initial state, after spawn abort, or after an explicit reconnect
    /// cleared a prior `Disconnected` latch). Cached disconnects execute rather than skipping.
    Unknown,
    /// Confirmed disconnected (`MGMT_OP_DISCONNECT` `0x00`/`0x02`/`0x0E`, BlueZ
    /// `Device1.Connected=false`, or confirmed D-Bus `Disconnect`). Cached disconnects may skip
    /// duplicate HCI commands until a new page or connection transition occurs.
    Disconnected,
    /// Outbound BR/EDR connection attempt (`HCI_OP_CREATE_CONN` up to 5.12 s via direct RFCOMM
    /// or BlueZ `ConnectProfile`) is in flight or recently finished within settlement window.
    /// Disconnects MUST NOT skip this peer and upgrade to `CancelPendingPage`.
    Paging { finished_at: Option<Instant> },
    /// BR/EDR ACL is established (`Device1.Connected=true`, `AclConnected`, active RFCOMM, or
    /// open post-`0x5703` ACL whose credential taint is tracked via `creds_tainted_acl`).
    Connected,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PeerLinkEntry {
    mac: [u8; 6],
    mac_str: String,
    acl: PeerAclState,
    /// `true` once `0x5703` was sent on the current BR/EDR ACL; cleared only when the ACL
    /// actually disconnects (`Device1.Connected=false` or confirmed disconnect).
    creds_tainted_acl: bool,
    acl_epoch: u32,
}

/// Bounded per-peer BR/EDR ACL state map (max 8 peers) owned by [`super::BtTransportState`].
///
/// Replaces separate disconnect caches with one truthful link state so:
/// - In-flight or recent outbound pages are never falsely skipped as `already_disconnected`.
/// - Stale async disconnect completions (`cprx-bt-disc`) cannot overwrite newer `Paging` or
///   `Connected` transitions thanks to per-peer `acl_epoch` guards.
/// - Post-`0x5703` ACLs remain marked `Connected` + tainted across early `PeerEof` until
///   `Connected=false` or confirmed ACL teardown clears them.
#[derive(Debug, Default, Clone)]
pub struct PeerLinkMap {
    entries: Vec<PeerLinkEntry>,
}

impl PeerLinkMap {
    const MAX_ENTRIES: usize = 8;

    fn normalize(mac: &str) -> Option<[u8; 6]> {
        let bytes = parse_mac(mac)?;
        (bytes != [0u8; 6]).then_some(bytes)
    }

    fn find(&self, mac: [u8; 6]) -> Option<&PeerLinkEntry> {
        self.entries.iter().find(|e| e.mac == mac)
    }

    fn is_state_paging_or_recent(acl: PeerAclState, now: Instant) -> bool {
        match acl {
            PeerAclState::Paging { finished_at: None } => true,
            PeerAclState::Paging {
                finished_at: Some(t),
            } => now.saturating_duration_since(t) < SELF_CONNECTED_ECHO_WINDOW,
            _ => false,
        }
    }

    fn upsert_mut(&mut self, mac: [u8; 6], initial_acl: PeerAclState) -> &mut PeerLinkEntry {
        if let Some(pos) = self.entries.iter().position(|e| e.mac == mac) {
            return &mut self.entries[pos];
        }
        if self.entries.len() >= Self::MAX_ENTRIES {
            let evict_idx = self
                .entries
                .iter()
                .position(|e| {
                    !e.creds_tainted_acl
                        && matches!(e.acl, PeerAclState::Disconnected | PeerAclState::Unknown)
                })
                .or_else(|| {
                    self.entries.iter().position(|e| {
                        matches!(e.acl, PeerAclState::Disconnected | PeerAclState::Unknown)
                    })
                })
                .unwrap_or(0);
            self.entries.remove(evict_idx);
        }
        self.entries.push(PeerLinkEntry {
            mac,
            mac_str: format_mac(&mac),
            acl: initial_acl,
            creds_tainted_acl: false,
            acl_epoch: 0,
        });
        let last = self.entries.len() - 1;
        &mut self.entries[last]
    }

    pub fn acl_state(&self, mac: &str) -> Option<PeerAclState> {
        let norm = Self::normalize(mac)?;
        self.find(norm).map(|e| e.acl)
    }

    pub fn acl_epoch(&self, mac: &str) -> u32 {
        let Some(norm) = Self::normalize(mac) else {
            return 0;
        };
        self.find(norm).map_or(0, |e| e.acl_epoch)
    }

    /// Returns `true` iff `mac` is confirmed disconnected and a `DisconnectMode::Cached` request
    /// may safely skip duplicate HCI commands.
    pub fn is_confirmed_disconnected(&self, mac: &str) -> bool {
        matches!(self.acl_state(mac), Some(PeerAclState::Disconnected))
    }

    /// Returns `true` iff `0x5703` was sent on this peer's current BR/EDR ACL and no ACL
    /// disconnect has been observed since.
    pub fn is_creds_tainted(&self, mac: &str) -> bool {
        let Some(norm) = Self::normalize(mac) else {
            return false;
        };
        self.find(norm).is_some_and(|e| e.creds_tainted_acl)
    }

    /// Returns `true` iff `mac` is actively being paged or finished paging within
    /// [`SELF_CONNECTED_ECHO_WINDOW`] while a `5.12 s` kernel page could still be settling.
    pub fn is_paging_or_recent(&self, mac: &str, now: Instant) -> bool {
        self.acl_state(mac)
            .is_some_and(|acl| Self::is_state_paging_or_recent(acl, now))
    }

    /// Returns canonical uppercase MACs of all peers currently in `Paging` or within the recent
    /// post-page settlement window.
    pub fn recent_paging_macs(&self, now: Instant) -> Vec<String> {
        self.entries
            .iter()
            .filter(|e| Self::is_state_paging_or_recent(e.acl, now))
            .map(|e| e.mac_str.clone())
            .collect()
    }

    /// Records that an outbound BR/EDR page (`direct RFCOMM` or `ConnectProfile`) started for
    /// `mac`, bumping `acl_epoch` while preserving any prior `creds_tainted_acl` flag until the
    /// ACL actually disconnects.
    pub fn on_page_started(&mut self, mac: &str) -> u32 {
        let Some(norm) = Self::normalize(mac) else {
            return 0;
        };
        let entry = self.upsert_mut(norm, PeerAclState::Paging { finished_at: None });
        entry.acl_epoch = entry.acl_epoch.wrapping_add(1);
        entry.acl = PeerAclState::Paging { finished_at: None };
        entry.acl_epoch
    }

    /// Marks an in-flight `Paging` entry finished at `now` without overwriting a peer that
    /// already transitioned to `Connected`.
    pub fn on_page_finished(&mut self, mac: &str, now: Instant) {
        let Some(norm) = Self::normalize(mac) else {
            return;
        };
        if let Some(entry) = self.entries.iter_mut().find(|e| e.mac == norm)
            && matches!(entry.acl, PeerAclState::Paging { finished_at: None })
        {
            entry.acl = PeerAclState::Paging {
                finished_at: Some(now),
            };
        }
    }

    /// Reverts a `Paging` entry when the worker thread failed to spawn before any Bluetooth page
    /// hit the wire (preserving `Connected` if the ACL was already open & tainted, otherwise
    /// `Unknown`, while bumping `acl_epoch` so stale async disconnects cannot clobber the peer).
    pub fn on_page_spawn_failed(&mut self, mac: &str) {
        let Some(norm) = Self::normalize(mac) else {
            return;
        };
        if let Some(entry) = self.entries.iter_mut().find(|e| e.mac == norm)
            && matches!(entry.acl, PeerAclState::Paging { .. })
        {
            entry.acl_epoch = entry.acl_epoch.wrapping_add(1);
            entry.acl = if entry.creds_tainted_acl {
                PeerAclState::Connected
            } else {
                PeerAclState::Unknown
            };
        }
    }

    /// Records an established ACL (`AclConnected`, `Device1.Connected=true`, or RFCOMM start),
    /// clearing any `Disconnected` latch while preserving `creds_tainted_acl`.
    pub fn on_acl_connected(&mut self, mac: &str) -> u32 {
        let Some(norm) = Self::normalize(mac) else {
            return 0;
        };
        let entry = self.upsert_mut(norm, PeerAclState::Connected);
        entry.acl_epoch = entry.acl_epoch.wrapping_add(1);
        entry.acl = PeerAclState::Connected;
        entry.acl_epoch
    }

    /// Marks `mac`'s open BR/EDR ACL as having received `0x5703 WiFiConfigurationInformation`.
    pub fn on_wifi_creds_sent(&mut self, mac: &str) -> u32 {
        let Some(norm) = Self::normalize(mac) else {
            return 0;
        };
        let entry = self.upsert_mut(norm, PeerAclState::Connected);
        entry.acl_epoch = entry.acl_epoch.wrapping_add(1);
        entry.acl = PeerAclState::Connected;
        entry.creds_tainted_acl = true;
        entry.acl_epoch
    }

    /// Clears a `Disconnected` latch ahead of an explicit reconnect (`ConnectSession`) or forced
    /// page cancel without falsely claiming an ACL is already connected.
    pub fn clear_disconnected_latch(&mut self, mac: &str) -> u32 {
        let Some(norm) = Self::normalize(mac) else {
            return 0;
        };
        if let Some(entry) = self.entries.iter_mut().find(|e| e.mac == norm) {
            entry.acl_epoch = entry.acl_epoch.wrapping_add(1);
            if entry.acl == PeerAclState::Disconnected {
                entry.acl = PeerAclState::Unknown;
            }
            entry.acl_epoch
        } else {
            0
        }
    }

    /// Handles BlueZ `Device1.PropertiesChanged(Connected=false)` for `mac`.
    /// Ignored while an active page or RFCOMM worker still owns `mac` so a stale disconnect signal
    /// from a prior link cannot clobber an active connection attempt.
    pub fn on_device_disconnected(&mut self, mac: &str, has_active_worker: bool) {
        if has_active_worker {
            return;
        }
        let Some(norm) = Self::normalize(mac) else {
            return;
        };
        let entry = self.upsert_mut(norm, PeerAclState::Disconnected);
        entry.acl_epoch = entry.acl_epoch.wrapping_add(1);
        entry.acl = PeerAclState::Disconnected;
        entry.creds_tainted_acl = false;
    }

    /// Records the result of a synchronous or asynchronous ACL disconnect.
    ///
    /// Ignores unconfirmed/errored results AND ignores stale async completions whose
    /// `expected_epoch` no longer matches the peer's current `acl_epoch` (preventing a late
    /// `cprx-bt-disc` from clobbering a newer `Paging` or `Connected` transition).
    pub fn on_disconnect_confirmed(
        &mut self,
        mac: &str,
        expected_epoch: Option<u32>,
        confirmed: bool,
        has_error: bool,
    ) {
        if !confirmed || has_error {
            return;
        }
        let Some(norm) = Self::normalize(mac) else {
            return;
        };
        if let Some(entry) = self.entries.iter_mut().find(|e| e.mac == norm) {
            if expected_epoch.is_some_and(|ep| entry.acl_epoch != ep) {
                return;
            }
            entry.acl = PeerAclState::Disconnected;
            entry.creds_tainted_acl = false;
        } else if expected_epoch.is_none_or(|ep| ep == 0) {
            let entry = self.upsert_mut(norm, PeerAclState::Disconnected);
            entry.acl_epoch = entry.acl_epoch.wrapping_add(1);
            entry.acl = PeerAclState::Disconnected;
            entry.creds_tainted_acl = false;
        }
    }

    /// Clears all `Disconnected` latches across tracked peers while preserving active `Paging`,
    /// `Connected`, `creds_tainted_acl`, and monotonic `acl_epoch` guards.
    pub fn clear_all_disconnected_latches(&mut self) {
        for entry in &mut self.entries {
            entry.acl_epoch = entry.acl_epoch.wrapping_add(1);
            if entry.acl == PeerAclState::Disconnected {
                entry.acl = PeerAclState::Unknown;
            }
        }
    }
}
