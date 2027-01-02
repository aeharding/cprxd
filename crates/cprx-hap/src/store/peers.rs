// SPDX-License-Identifier: GPL-3.0-or-later
//! Unified Bluetooth peer metadata (MAC <-> controller mapping, last BT MAC, cached
//! RFCOMM server channels) on `PairingStore`.

use super::format::{is_valid_controller_id, normalize_bt_mac};
use super::{MAX_PAIRED_CONTROLLERS, MAX_RFCOMM_CHANNEL, MIN_RFCOMM_CHANNEL, PairingStore};
use crate::HapError;
use serde::{Deserialize, Serialize};

fn is_false(v: &bool) -> bool {
    !*v
}

/// Cryptographically or protocol-authoritative provenance for a `controller_id <-> bt_mac`
/// binding (never constructed from ambient Bluetooth recency heuristics).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthoritativeBtProof {
    /// Peer's own `POST /command disableBluetooth { deviceID: "<bt_mac>" }` inside an active
    /// HAP-encrypted RTSP session authenticated as `controller_id`.
    VerifiedSessionDisableBluetooth,
}

/// Outcome of [`PairingStore::bind_unmapped_controller_mac`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindControllerMacOutcome {
    /// New unverified `bt_mac <-> controller_id` mapping was written and persisted.
    Bound,
    /// Mapping already existed with the exact same `(bt_mac, controller_id)` pair.
    Unchanged,
    /// Refused without mutating the store because either `bt_mac` or `controller_id` is already
    /// bound to a different peer.
    Conflict {
        existing_controller_for_mac: bool,
        existing_mac_for_controller: bool,
    },
    /// Rejected because `bt_mac` is malformed, `controller_id` is invalid, or `controller_id` is
    /// not currently paired in the store.
    Invalid,
}

/// Outcome of [`PairingStore::reconcile_authoritative_controller_mac`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReconcileControllerMacOutcome {
    pub changed: bool,
    pub healed_prev_mac_for_controller: Option<String>,
    pub displaced_controller_from_mac: Option<String>,
}

/// Unified per-peer Bluetooth metadata persisted atomically alongside HAP pairings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtPeerRecord {
    pub bt_mac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controller_id: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub bt_mac_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rfcomm_channel: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_used_seq: Option<u64>,
}

impl PairingStore {
    pub fn bt_peers(&self) -> &[BtPeerRecord] {
        &self.bt_peers
    }

    pub fn last_bt_mac(&self) -> Option<&str> {
        self.last_bt_mac.as_deref()
    }

    pub fn rfcomm_channel(&self, bt_mac: &str) -> Option<u8> {
        let norm = normalize_bt_mac(bt_mac)?;
        self.bt_peers
            .iter()
            .find(|p| p.bt_mac == norm)
            .and_then(|p| p.rfcomm_channel)
    }

    pub fn controller_for_mac(&self, bt_mac: &str) -> Option<&str> {
        let norm = normalize_bt_mac(bt_mac)?;
        self.bt_peers
            .iter()
            .find(|p| p.bt_mac == norm)
            .and_then(|p| p.controller_id.as_deref())
    }

    pub fn mac_for_controller(&self, controller_id: &str) -> Option<&str> {
        self.bt_peers
            .iter()
            .find(|p| {
                p.controller_id
                    .as_deref()
                    .is_some_and(|cid| cid.eq_ignore_ascii_case(controller_id))
            })
            .map(|p| p.bt_mac.as_str())
    }

    pub fn is_controller_mac_verified(&self, controller_id: &str) -> bool {
        self.bt_peers.iter().any(|p| {
            p.bt_mac_verified
                && p.controller_id
                    .as_deref()
                    .is_some_and(|cid| cid.eq_ignore_ascii_case(controller_id))
        })
    }

    pub(super) fn clear_peer_controller_binding(&mut self, id: &str) {
        for peer in &mut self.bt_peers {
            if peer
                .controller_id
                .as_deref()
                .is_some_and(|cid| cid.eq_ignore_ascii_case(id))
            {
                peer.controller_id = None;
                peer.bt_mac_verified = false;
            }
        }
        self.prune_empty_peers();
    }

    #[cfg(test)]
    pub(super) fn clear_all_peer_controller_bindings(&mut self) {
        for peer in &mut self.bt_peers {
            peer.controller_id = None;
            peer.bt_mac_verified = false;
        }
        self.prune_empty_peers();
    }

    pub(super) fn next_last_used_seq(&self) -> u64 {
        self.bt_peers
            .iter()
            .filter_map(|p| p.last_used_seq)
            .max()
            .unwrap_or(0)
            .saturating_add(1)
    }

    pub(super) fn ensure_peer_slot(&mut self, norm_mac: &str) -> &mut BtPeerRecord {
        if let Some(pos) = self.bt_peers.iter().position(|p| p.bt_mac == norm_mac) {
            return &mut self.bt_peers[pos];
        }
        if self.bt_peers.len() >= MAX_PAIRED_CONTROLLERS {
            // Evict the oldest unmapped peer first, else lowest `last_used_seq` / first entry.
            let evict_idx = self
                .bt_peers
                .iter()
                .enumerate()
                .min_by_key(|(_, p)| {
                    (
                        p.controller_id.is_some(),
                        p.last_used_seq.unwrap_or(0),
                        p.bt_mac.as_str(),
                    )
                })
                .map(|(i, _)| i)
                .unwrap_or(0);
            self.bt_peers.remove(evict_idx);
        }
        self.bt_peers.push(BtPeerRecord {
            bt_mac: norm_mac.to_string(),
            controller_id: None,
            bt_mac_verified: false,
            rfcomm_channel: None,
            last_used_seq: None,
        });
        self.bt_peers.sort_by(|a, b| a.bt_mac.cmp(&b.bt_mac));
        let pos = self
            .bt_peers
            .iter()
            .position(|p| p.bt_mac == norm_mac)
            .unwrap_or(0);
        &mut self.bt_peers[pos]
    }

    pub(super) fn prune_empty_peers(&mut self) {
        self.bt_peers.retain(|p| {
            p.controller_id.is_some() || p.rfcomm_channel.is_some() || p.last_used_seq.is_some()
        });
        self.bt_peers.sort_by(|a, b| a.bt_mac.cmp(&b.bt_mac));
    }

    pub(super) fn bind_unmapped_controller_mac_in_mem(
        &mut self,
        bt_mac: &str,
        controller_id: &str,
    ) -> BindControllerMacOutcome {
        let Some(norm_mac) = normalize_bt_mac(bt_mac) else {
            return BindControllerMacOutcome::Invalid;
        };
        let cid = controller_id.trim();
        if !is_valid_controller_id(cid) || self.find_controller(cid).is_none() {
            return BindControllerMacOutcome::Invalid;
        }
        let existing_cid_for_mac = self.controller_for_mac(&norm_mac);
        if existing_cid_for_mac.is_some_and(|existing| existing.eq_ignore_ascii_case(cid)) {
            return BindControllerMacOutcome::Unchanged;
        }
        let existing_mac_for_cid = self.mac_for_controller(cid);
        if existing_cid_for_mac.is_some() || existing_mac_for_cid.is_some() {
            return BindControllerMacOutcome::Conflict {
                existing_controller_for_mac: existing_cid_for_mac.is_some(),
                existing_mac_for_controller: existing_mac_for_cid.is_some(),
            };
        }
        let slot = self.ensure_peer_slot(&norm_mac);
        slot.controller_id = Some(cid.to_string());
        slot.bt_mac_verified = false;
        self.prune_empty_peers();
        BindControllerMacOutcome::Bound
    }

    pub(super) fn set_rfcomm_channel_in_mem(&mut self, bt_mac: &str, channel: u8) -> bool {
        let Some(norm_mac) = normalize_bt_mac(bt_mac) else {
            return false;
        };
        if !(MIN_RFCOMM_CHANNEL..=MAX_RFCOMM_CHANNEL).contains(&channel) {
            return false;
        }
        if self.rfcomm_channel(&norm_mac) == Some(channel) {
            return false;
        }
        let slot = self.ensure_peer_slot(&norm_mac);
        slot.rfcomm_channel = Some(channel);
        true
    }

    /// Persists the most recently used Bluetooth peer MAC (`AA:BB:CC:DD:EE:FF`).
    /// Skips touching disk completely (returning `Ok(false)`) when unchanged.
    pub fn set_last_bt_mac(&mut self, bt_mac: &str) -> Result<bool, HapError> {
        let norm = normalize_bt_mac(bt_mac)
            .ok_or_else(|| HapError::InvalidFormat("invalid Bluetooth MAC".into()))?;
        if self.last_bt_mac.as_deref() == Some(norm.as_str()) {
            return Ok(false);
        }
        let seq = self.next_last_used_seq();
        self.last_bt_mac = Some(norm.clone());
        let slot = self.ensure_peer_slot(&norm);
        slot.last_used_seq = Some(seq);
        self.save_and_finalize()?;
        Ok(true)
    }

    /// Clears `last_bt_mac` atomically. Skips writing when already `None`.
    pub fn clear_last_bt_mac(&mut self) -> Result<bool, HapError> {
        self.clear_last_bt_mac_if_matches(None)
    }

    /// Clears `last_bt_mac` atomically when `target_mac` is `None` or matches the currently
    /// stored MAC. Skips touching disk completely (returning `Ok(false)`) when already `None`,
    /// pointing to a different peer, or given a malformed MAC.
    pub fn clear_last_bt_mac_if_matches(
        &mut self,
        target_mac: Option<&str>,
    ) -> Result<bool, HapError> {
        let Some(ref current) = self.last_bt_mac else {
            return Ok(false);
        };
        let should_clear = match target_mac {
            None => true,
            Some(raw) => normalize_bt_mac(raw).as_deref() == Some(current.as_str()),
        };
        if !should_clear {
            return Ok(false);
        }
        self.last_bt_mac = None;
        self.save_and_finalize()?;
        Ok(true)
    }

    /// Persists the learned outbound iAP2 RFCOMM server channel (`1..=30`) for `bt_mac`.
    /// Skips touching disk completely (returning `Ok(false)`) when unchanged.
    pub fn set_rfcomm_channel(&mut self, bt_mac: &str, channel: u8) -> Result<bool, HapError> {
        let norm = normalize_bt_mac(bt_mac)
            .ok_or_else(|| HapError::InvalidFormat("invalid Bluetooth MAC".into()))?;
        if !(MIN_RFCOMM_CHANNEL..=MAX_RFCOMM_CHANNEL).contains(&channel) {
            return Err(HapError::InvalidFormat(
                "RFCOMM channel out of range (1..=30)".into(),
            ));
        }
        if !self.set_rfcomm_channel_in_mem(&norm, channel) {
            return Ok(false);
        }
        self.save_and_finalize()?;
        Ok(true)
    }

    /// Removes a stale cached RFCOMM channel for `bt_mac` (e.g., on `ECONNREFUSED`).
    /// Skips touching disk completely (returning `Ok(false)`) when absent.
    pub fn remove_rfcomm_channel(&mut self, bt_mac: &str) -> Result<bool, HapError> {
        let norm = normalize_bt_mac(bt_mac)
            .ok_or_else(|| HapError::InvalidFormat("invalid Bluetooth MAC".into()))?;
        let mut changed = false;
        if let Some(peer) = self.bt_peers.iter_mut().find(|p| p.bt_mac == norm)
            && peer.rfcomm_channel.take().is_some()
        {
            changed = true;
        }
        if !changed {
            return Ok(false);
        }
        self.prune_empty_peers();
        self.save_and_finalize()?;
        Ok(true)
    }

    /// Clears all cached outbound RFCOMM channels atomically in ONE single durable write.
    /// Skips touching disk completely (returning `Ok(false)`) when no peer holds a channel.
    pub fn clear_rfcomm_channels(&mut self) -> Result<bool, HapError> {
        let mut changed = false;
        for peer in &mut self.bt_peers {
            if peer.rfcomm_channel.take().is_some() {
                changed = true;
            }
        }
        if !changed {
            return Ok(false);
        }
        self.prune_empty_peers();
        self.save_and_finalize()?;
        Ok(true)
    }

    /// Binds a paired `controller_id` to `bt_mac` ONLY when neither side already has a different
    /// mapping (strict 1:1 non-overwriting bind). Never steals or overwrites an existing mapping.
    pub fn bind_unmapped_controller_mac(
        &mut self,
        bt_mac: &str,
        controller_id: &str,
    ) -> Result<BindControllerMacOutcome, HapError> {
        let outcome = self.bind_unmapped_controller_mac_in_mem(bt_mac, controller_id);
        if outcome != BindControllerMacOutcome::Bound {
            return Ok(outcome);
        }
        self.save_and_finalize()?;
        Ok(outcome)
    }

    /// Authoritatively reconciles `bt_mac <-> controller_id` using cryptographic/protocol proof
    /// (such as `POST /command disableBluetooth { deviceID }` inside an active HAP-encrypted
    /// session), maintaining strict 1:1 bijection, marking `bt_mac_verified = true`, and
    /// automatically self-healing any previously misattributed mapping.
    ///
    /// Skips touching disk completely (`changed = false`) when already identically verified.
    pub fn reconcile_authoritative_controller_mac(
        &mut self,
        bt_mac: &str,
        controller_id: &str,
        _proof: AuthoritativeBtProof,
    ) -> Result<ReconcileControllerMacOutcome, HapError> {
        let Some(norm_mac) = normalize_bt_mac(bt_mac) else {
            return Ok(ReconcileControllerMacOutcome::default());
        };
        let cid = controller_id.trim();
        if !is_valid_controller_id(cid) || self.find_controller(cid).is_none() {
            return Ok(ReconcileControllerMacOutcome::default());
        }
        let already_verified = self.bt_peers.iter().any(|p| {
            p.bt_mac == norm_mac
                && p.bt_mac_verified
                && p.controller_id
                    .as_deref()
                    .is_some_and(|existing| existing.eq_ignore_ascii_case(cid))
        }) && !self.bt_peers.iter().any(|p| {
            p.bt_mac != norm_mac
                && p.controller_id
                    .as_deref()
                    .is_some_and(|existing| existing.eq_ignore_ascii_case(cid))
        });
        if already_verified {
            return Ok(ReconcileControllerMacOutcome::default());
        }

        let mut healed_prev_mac_for_controller = None;
        for peer in &mut self.bt_peers {
            if peer.bt_mac != norm_mac
                && peer
                    .controller_id
                    .as_deref()
                    .is_some_and(|existing| existing.eq_ignore_ascii_case(cid))
            {
                if healed_prev_mac_for_controller.is_none() {
                    healed_prev_mac_for_controller = Some(peer.bt_mac.clone());
                }
                peer.controller_id = None;
                peer.bt_mac_verified = false;
            }
        }
        let displaced_controller_from_mac = self
            .bt_peers
            .iter()
            .find(|p| p.bt_mac == norm_mac)
            .and_then(|p| p.controller_id.as_deref())
            .filter(|existing| !existing.eq_ignore_ascii_case(cid))
            .map(ToOwned::to_owned);

        let slot = self.ensure_peer_slot(&norm_mac);
        slot.controller_id = Some(cid.to_string());
        slot.bt_mac_verified = true;
        self.prune_empty_peers();
        self.save_and_finalize()?;
        Ok(ReconcileControllerMacOutcome {
            changed: true,
            healed_prev_mac_for_controller,
            displaced_controller_from_mac,
        })
    }
}
