// SPDX-License-Identifier: GPL-3.0-or-later
//! Atomic single-peer forget and clear-all-pairings operations on [`PairingStore`].

use super::PairingStore;
use super::format::normalize_bt_mac;
use crate::HapError;

/// How `forget_peer()` resolved the target HAP controller to delete.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForgetMatchSource {
    None,
    ExplicitId,
    PeerMap,
    SingleControllerFallback,
    OtherPhoneMapped,
    Unmapped,
}

impl ForgetMatchSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::ExplicitId => "explicit_id",
            Self::PeerMap => "bt_map",
            Self::SingleControllerFallback => "single_controller_fallback",
            Self::OtherPhoneMapped => "other_phone_mapped",
            Self::Unmapped => "unmapped",
        }
    }
}

/// Result summary of an atomic `PairingStore::forget_peer()` operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForgetPeerOutcome {
    pub resolved_bt_mac: Option<String>,
    pub removed_controller_id: Option<String>,
    pub matched: ForgetMatchSource,
    pub removed_controller: bool,
    pub removed_peer_metadata: bool,
    pub cleared_last_bt_mac: bool,
    pub remaining_controllers: usize,
}

impl PairingStore {
    fn resolve_forget_target(
        &self,
        norm_mac: Option<&str>,
        req_cid: Option<&str>,
    ) -> (Option<String>, ForgetMatchSource) {
        if let Some(cid) = req_cid {
            return (Some(cid.to_string()), ForgetMatchSource::ExplicitId);
        }
        let Some(mac) = norm_mac else {
            return (None, ForgetMatchSource::None);
        };
        if let Some(mapped) = self.controller_for_mac(mac).map(ToOwned::to_owned) {
            return (Some(mapped), ForgetMatchSource::PeerMap);
        }
        if let Some(sole) = self.single_controller_id().map(ToOwned::to_owned) {
            let sole_owner = self.mac_for_controller(&sole);
            if sole_owner.is_none() || sole_owner == Some(mac) {
                return (Some(sole), ForgetMatchSource::SingleControllerFallback);
            }
            return (None, ForgetMatchSource::OtherPhoneMapped);
        }
        let source = if self.controllers.is_empty() {
            ForgetMatchSource::None
        } else {
            ForgetMatchSource::Unmapped
        };
        (None, source)
    }

    fn prune_forgotten_bt_peers(
        &mut self,
        resolved_bt_mac: Option<&str>,
        cid_match_target: Option<&str>,
    ) -> bool {
        let before_peers = self.bt_peers.clone();
        if let Some(mac) = resolved_bt_mac {
            self.bt_peers.retain(|p| {
                let is_mac = p.bt_mac == mac;
                let is_cid = cid_match_target.is_some_and(|cid| {
                    p.controller_id
                        .as_deref()
                        .is_some_and(|c| c.eq_ignore_ascii_case(cid))
                });
                !(is_mac || is_cid)
            });
        } else if let Some(cid) = cid_match_target {
            // Targeted forget by unmapped controller_id: drop matching controller peers and clear
            // cached RFCOMM channels only on unmapped peers, preserving unrelated mapped peers.
            self.bt_peers.retain(|p| {
                !p.controller_id
                    .as_deref()
                    .is_some_and(|c| c.eq_ignore_ascii_case(cid))
            });
            for peer in &mut self.bt_peers {
                if peer.controller_id.is_none() {
                    peer.rfcomm_channel = None;
                }
            }
            self.prune_empty_peers();
        } else {
            // Unqualified forget (no MAC or controller_id): clear all cached RFCOMM channels so
            // no stale direct-dial entry survives.
            for peer in &mut self.bt_peers {
                peer.rfcomm_channel = None;
            }
            self.prune_empty_peers();
        }
        self.bt_peers != before_peers
    }

    /// Atomically removes a single forgotten peer's HAP controller key, Bluetooth MAC mapping,
    /// cached RFCOMM channel, and `last_bt_mac` (if pointing to the forgotten peer) in ONE
    /// single durable write, leaving all other paired phones untouched.
    pub fn forget_peer(
        &mut self,
        bt_mac: Option<&str>,
        controller_id: Option<&str>,
    ) -> Result<ForgetPeerOutcome, HapError> {
        let (outcome, err) = self.forget_peer_with_persist_status(bt_mac, controller_id);
        match err {
            Some(e) => Err(e),
            None => Ok(outcome),
        }
    }

    /// Removes a forgotten peer in memory and attempts atomic durable persistence, always
    /// returning the in-memory [`ForgetPeerOutcome`] alongside any persistence error (e.g.
    /// early-boot `EROFS`, where `self.dirty` remains `true` for deferred `try_flush_pending`).
    pub fn forget_peer_with_persist_status(
        &mut self,
        bt_mac: Option<&str>,
        controller_id: Option<&str>,
    ) -> (ForgetPeerOutcome, Option<HapError>) {
        let raw_mac_supplied = bt_mac.map(str::trim).is_some_and(|m| !m.is_empty());
        let norm_mac = bt_mac.and_then(normalize_bt_mac);
        let req_cid = controller_id.map(str::trim).filter(|c| !c.is_empty());
        if raw_mac_supplied && norm_mac.is_none() && req_cid.is_none() {
            return (
                ForgetPeerOutcome {
                    resolved_bt_mac: None,
                    removed_controller_id: None,
                    matched: ForgetMatchSource::None,
                    removed_controller: false,
                    removed_peer_metadata: false,
                    cleared_last_bt_mac: false,
                    remaining_controllers: self.controllers.len(),
                },
                None,
            );
        }

        let (target_cid, matched) = self.resolve_forget_target(norm_mac.as_deref(), req_cid);
        let resolved_bt_mac = norm_mac.or_else(|| {
            target_cid
                .as_deref()
                .and_then(|cid| self.mac_for_controller(cid).map(ToOwned::to_owned))
        });

        let mut removed_controller = false;
        let mut removed_controller_id = None;
        if let Some(cid) = target_cid {
            let before = self.controllers.len();
            self.controllers
                .retain(|(id, _)| !id.eq_ignore_ascii_case(&cid));
            if self.controllers.len() != before {
                removed_controller = true;
                removed_controller_id = Some(cid);
            }
        }

        let cid_match_target = removed_controller_id.as_deref().or(req_cid);
        let removed_peer_metadata =
            self.prune_forgotten_bt_peers(resolved_bt_mac.as_deref(), cid_match_target);

        let mut cleared_last_bt_mac = false;
        let should_clear_last_bt_mac =
            match (self.last_bt_mac.as_deref(), resolved_bt_mac.as_deref()) {
                (None, _) => false,
                (Some(last), Some(mac)) => last == mac,
                (Some(last), None) => match cid_match_target {
                    Some(_) => self.controller_for_mac(last).is_none(),
                    None => true,
                },
            };
        if should_clear_last_bt_mac {
            self.last_bt_mac = None;
            cleared_last_bt_mac = true;
        }

        let persist_err =
            if removed_controller || removed_peer_metadata || cleared_last_bt_mac || self.dirty {
                self.save_and_finalize().err()
            } else {
                None
            };

        (
            ForgetPeerOutcome {
                resolved_bt_mac,
                removed_controller_id,
                matched,
                removed_controller,
                removed_peer_metadata,
                cleared_last_bt_mac,
                remaining_controllers: self.controllers.len(),
            },
            persist_err,
        )
    }

    /// Atomically clears all paired HAP controllers, Bluetooth peer mappings, RFCOMM channels,
    /// and `last_bt_mac` in ONE single durable write.
    pub fn clear_all_pairings(&mut self) -> Result<bool, HapError> {
        let changed =
            !self.controllers.is_empty() || !self.bt_peers.is_empty() || self.last_bt_mac.is_some();
        self.controllers.clear();
        self.bt_peers.clear();
        self.last_bt_mac = None;
        if changed || self.dirty {
            self.save_and_finalize()?;
        }
        Ok(changed)
    }
}
