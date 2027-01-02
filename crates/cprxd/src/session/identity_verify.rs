// SPDX-License-Identifier: GPL-3.0-or-later
//! Per-session verified peer identity (`ActiveSessionPeer`) and authoritative
//! `POST /command disableBluetooth` identity verification / self-heal logic.

use super::SharedRuntimeState;
use super::policy::{DisableBtPolicyVerdict, RevokedProvisional};
use crate::ipc::ContinuityEvent;
use crate::{cprx_err, cprx_life};
use cprx_hap::store::{AuthoritativeBtProof, is_read_only_fs_error};
use cprx_iap2::bt_cache::normalize_mac;
use cprx_rtsp::rtsp_wire::normalize_ip;
use cprx_rtsp::server::DisableBluetoothAction;
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// Immutable-per-session authenticated peer identity owning `SessionState` peer fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveSessionPeer {
    pub session_id: u64,
    pub controller_id: String,
    pub peer_ip: IpAddr,
    pub bt_mac: Option<String>,
    pub device_name: Option<String>,
    pub live: bool,
}

/// Monotonic session-ID-guarded active peer tracker (prevents stale `on_session_ended` or
/// `on_disable_bluetooth` callbacks from mutating a newer session's identity).
#[derive(Default)]
pub(super) struct ActiveSessionTracker {
    latest_session_id: u64,
    active: Option<ActiveSessionPeer>,
}

impl ActiveSessionTracker {
    pub(super) fn on_verified(
        &mut self,
        session_id: u64,
        controller_id: String,
        peer_ip: IpAddr,
        bt_mac: Option<String>,
    ) {
        if session_id != 0 && session_id < self.latest_session_id {
            return;
        }
        if session_id != 0 {
            self.latest_session_id = session_id;
        }
        self.active = Some(ActiveSessionPeer {
            session_id,
            controller_id,
            peer_ip,
            bt_mac,
            device_name: None,
            live: false,
        });
    }

    pub(super) fn on_live(
        &mut self,
        session_id: u64,
        device_name: Option<String>,
    ) -> Option<ActiveSessionPeer> {
        let active = self.active.as_mut()?;
        if session_id != 0 && active.session_id != 0 && active.session_id != session_id {
            return None;
        }
        active.device_name = device_name;
        active.live = true;
        Some(active.clone())
    }

    pub(super) fn update_verified_bt_mac(
        &mut self,
        session_id: u64,
        norm_mac: &str,
    ) -> Option<(ActiveSessionPeer, bool)> {
        let active = self.active.as_mut()?;
        if session_id != 0 && active.session_id != 0 && active.session_id != session_id {
            return None;
        }
        let changed = active.bt_mac.as_deref() != Some(norm_mac);
        active.bt_mac = Some(norm_mac.to_string());
        Some((active.clone(), changed))
    }

    pub(super) fn is_stale(&self, session_id: u64) -> bool {
        if session_id == 0 {
            return false;
        }
        session_id < self.latest_session_id
            || self
                .active
                .as_ref()
                .is_some_and(|a| a.session_id != 0 && a.session_id != session_id)
    }

    pub(super) fn on_ended(&mut self, session_id: u64) -> bool {
        if self.is_stale(session_id) {
            return false;
        }
        self.active = None;
        true
    }

    pub(super) fn current(&self) -> Option<ActiveSessionPeer> {
        self.active.clone()
    }
}

impl SharedRuntimeState {
    pub fn revoke_provisional_controller(&self, item: &RevokedProvisional, reason: &str) {
        if item.controller_id.is_empty() {
            return;
        }
        let (mutated, action) = if let Ok(mut store) = self.store.lock() {
            if let Some(prev_ltpk) = item.previous_ltpk {
                if store.find_controller(&item.controller_id).is_none() {
                    // Never resurrect a controller already deleted by ForgetDevice / ClearPairings.
                    (false, "already_deleted")
                } else {
                    match store.upsert_controller(item.controller_id.clone(), prev_ltpk) {
                        Ok(()) => (true, "restored_prev_ltpk"),
                        Err(e) if is_read_only_fs_error(&e) => (true, "restored_prev_ltpk"),
                        Err(e) => {
                            cprx_err!(
                                "PAIR_SETUP_PROVISIONAL_RESTORE failed ({}): {e}",
                                store.path().display()
                            );
                            (false, "error")
                        }
                    }
                }
            } else {
                match store.remove_controller(&item.controller_id) {
                    Ok(removed) => (removed, "removed"),
                    Err(e) if is_read_only_fs_error(&e) => (true, "removed"),
                    Err(e) => {
                        cprx_err!(
                            "PAIR_SETUP_PROVISIONAL_REVOKE failed ({}): {e}",
                            store.path().display()
                        );
                        (false, "error")
                    }
                }
            }
        } else {
            (false, "error")
        };
        if mutated {
            self.info.invalidate_cache();
            cprx_life!(
                "PAIR_SETUP_PROVISIONAL_REVOKED",
                "controller_id={} action={action} reason={reason}",
                item.controller_id
            );
        }
    }

    pub fn drain_revoked_provisional_controllers(&self, reason: &str) {
        for item in self.policy.drain_revoked_provisional_cids() {
            self.revoke_provisional_controller(&item, reason);
        }
    }

    /// Authorizes `POST /pair-setup` M5 strictly before `PairingStore` is mutated and consumes
    /// the single-use `PendingFirstPair` token.
    pub fn authorize_pair_setup(
        &self,
        controller_id: &str,
        existing_mapped_mac: Option<&str>,
        previous_ltpk: Option<[u8; 32]>,
        peer_ip: IpAddr,
    ) -> bool {
        let accepted = self.policy.on_pair_setup_authorized(
            Instant::now(),
            controller_id,
            existing_mapped_mac,
            previous_ltpk,
        );
        self.drain_revoked_provisional_controllers("expired_or_superseded");
        if accepted {
            cprx_life!(
                "PAIR_SETUP_PROVISIONAL_ARMED",
                "controller_id={controller_id} peer_ip={} had_prev_key={}",
                normalize_ip(peer_ip),
                previous_ltpk.is_some()
            );
        } else {
            cprx_life!(
                "PAIR_SETUP_AUTHORIZE_REJECTED",
                "controller_id={controller_id} existing_mapped_mac={existing_mapped_mac:?} peer_ip={}",
                normalize_ip(peer_ip)
            );
        }
        accepted
    }

    /// Rolls back `PairingStore` and releases the `PendingFirstPair` token if M6 commit or socket
    /// write fails after `authorize_pair_setup` already consumed the token.
    pub fn handle_pair_setup_aborted(&self, controller_id: &str, previous_ltpk: Option<[u8; 32]>) {
        let released = self
            .policy
            .on_pair_setup_aborted(Instant::now(), controller_id);
        self.drain_revoked_provisional_controllers("m6_aborted_expired");
        if released {
            self.revoke_provisional_controller(
                &RevokedProvisional {
                    controller_id: controller_id.to_string(),
                    previous_ltpk,
                },
                "m6_commit_or_write_failed",
            );
        }
        cprx_life!(
            "PAIR_SETUP_M6_ABORTED",
            "controller_id={controller_id} released={released} restored_prev_key={}",
            previous_ltpk.is_some()
        );
    }

    /// Records the authenticated peer for `session_id` on HAP Pair-Verify M4 success.
    ///
    /// Never uses ambient Bluetooth recency heuristics: already-paired peers inherit only their
    /// stored 1:1 `PairingStore` mapping, while freshly paired provisional controllers start with
    /// `bt_mac = None` until verified by encrypted `POST /command disableBluetooth`.
    pub fn record_verified_session_peer(
        &self,
        session_id: u64,
        controller_id: &str,
        peer_ip: IpAddr,
    ) {
        let norm_ip = normalize_ip(peer_ip);
        let is_provisional =
            self.policy
                .on_pair_verify_accepted(Instant::now(), session_id, controller_id);
        self.drain_revoked_provisional_controllers("pair_verify_superseded");
        let bt_mac = if is_provisional {
            None
        } else {
            self.store
                .lock()
                .ok()
                .and_then(|s| s.mac_for_controller(controller_id).map(ToOwned::to_owned))
        };
        if let Ok(mut g) = self.active_session.lock() {
            g.on_verified(session_id, controller_id.to_string(), norm_ip, bt_mac);
        }
    }

    /// Marks `session_id` live with `device_name` and returns `(peer_ip, bt_mac)` for `SESSION_CONNECTED`.
    pub fn mark_active_session_live(
        &self,
        session_id: u64,
        device_name: Option<String>,
    ) -> (Option<String>, Option<String>) {
        let peer = self
            .active_session
            .lock()
            .ok()
            .and_then(|mut g| g.on_live(session_id, device_name));
        match peer {
            Some(p) => (Some(p.peer_ip.to_string()), p.bt_mac),
            None => self.active_session_peer_meta(),
        }
    }

    /// Returns `true` iff `session_id` is still the current session (and clears it); returns
    /// `false` when a newer verified session has already superseded `session_id`.
    pub fn finish_active_session(&self, session_id: u64) -> bool {
        self.active_session
            .lock()
            .map(|mut g| g.on_ended(session_id))
            .unwrap_or(true)
    }

    pub fn is_stale_session(&self, session_id: u64) -> bool {
        self.active_session
            .lock()
            .map(|g| g.is_stale(session_id))
            .unwrap_or(false)
    }

    fn reconcile_authoritative_bt_mac(
        &self,
        session_id: u64,
        controller_id: &str,
        norm_mac: &str,
        action_label: &str,
    ) {
        if let Ok(mut store) = self.store.lock() {
            match store.reconcile_authoritative_controller_mac(
                norm_mac,
                controller_id,
                AuthoritativeBtProof::VerifiedSessionDisableBluetooth,
            ) {
                Ok(out) if out.changed => {
                    cprx_life!(
                        "BT_CONTROLLER_MAP",
                        "action={action_label} bt_mac={norm_mac} controller_id={controller_id} healed_prev_mac={:?} displaced_cid={:?}",
                        out.healed_prev_mac_for_controller,
                        out.displaced_controller_from_mac
                    );
                }
                Ok(_) => {}
                Err(e) if is_read_only_fs_error(&e) => {}
                Err(e) => cprx_err!(
                    "BT_CONTROLLER_MAP reconcile failed ({}): {e}",
                    store.path().display()
                ),
            }
        }
        let updated = self
            .active_session
            .lock()
            .ok()
            .and_then(|mut g| g.update_verified_bt_mac(session_id, norm_mac));
        if let Some((peer, true)) = updated
            && peer.live
        {
            cprx_life!(
                "SESSION_IDENTITY_UPDATED",
                "session_id={} controller_id={} peer_ip={} bt_mac={:?}",
                peer.session_id,
                peer.controller_id,
                peer.peer_ip,
                peer.bt_mac
            );
            self.continuity_out.push(ContinuityEvent::SessionState {
                connected: true,
                device_name: peer.device_name,
                wireless: true,
                peer_ip: Some(peer.peer_ip.to_string()),
                bt_mac: peer.bt_mac,
                session_id: peer.session_id,
            });
        }
    }

    /// Processes HAP-encrypted `POST /command disableBluetooth { deviceID }` as the authoritative
    /// Bluetooth identity proof:
    /// - Rejects and purges provisional first-pair imposters whose `deviceID != expected_bt_mac`.
    /// - Reconciles & self-heals `PairingStore` (`bt_mac_verified = true`) and `ActiveSessionPeer`.
    /// - Dispatches Bluetooth paging pause / ACL disconnect and forwards `ContinuityEvent`.
    pub fn handle_disable_bluetooth(
        &self,
        session_id: u64,
        controller_id: Option<&str>,
        peer_ip: IpAddr,
        device_id: &str,
    ) -> DisableBluetoothAction {
        if self.is_stale_session(session_id) {
            cprx_life!(
                "DISABLE_BLUETOOTH_STALE",
                "session_id={session_id} controller_id={controller_id:?}"
            );
            return DisableBluetoothAction::Continue;
        }
        let effective_cid = controller_id
            .map(ToOwned::to_owned)
            .or_else(|| self.active_session_peer().map(|p| p.controller_id));
        let norm_dev_mac = normalize_mac(device_id);
        let verdict = self.policy.evaluate_disable_bluetooth(
            Instant::now(),
            session_id,
            effective_cid.as_deref(),
            peer_ip,
            norm_dev_mac.as_deref(),
        );
        match verdict {
            DisableBtPolicyVerdict::ProvisionalImposterRejected {
                expected_bt_mac,
                imposter_bt_mac,
                provisional,
            } => {
                cprx_life!(
                    "PAIR_SETUP_IMPOSTER_REJECTED",
                    "session_id={session_id} controller_id={} peer_ip={} claimed_bt_mac={imposter_bt_mac} expected_bt_mac={expected_bt_mac} restored_prev_key={}",
                    provisional.controller_id,
                    normalize_ip(peer_ip),
                    provisional.previous_ltpk.is_some()
                );
                self.revoke_provisional_controller(&provisional, "imposter_bt_mismatch");
                if !self.is_bt_bootstrap_in_flight() {
                    self.restore_bt_coex("imposter_rejected");
                }
                return DisableBluetoothAction::RejectImposter;
            }
            DisableBtPolicyVerdict::ProvisionalInvalidDeviceId { expected_bt_mac } => {
                cprx_life!(
                    "DISABLE_BLUETOOTH_UNVERIFIED",
                    "session_id={session_id} expected_bt_mac={expected_bt_mac} reason=invalid_device_id"
                );
                self.pause_bt_paging(Duration::from_secs(10));
                return DisableBluetoothAction::Continue;
            }
            DisableBtPolicyVerdict::ProvisionalConfirmed { expected_bt_mac } => {
                if let Some(ref cid) = effective_cid {
                    self.reconcile_authoritative_bt_mac(
                        session_id,
                        cid,
                        &expected_bt_mac,
                        "verified_first_pair",
                    );
                }
            }
            DisableBtPolicyVerdict::Normal => {
                if let (Some(dev_mac), Some(cid)) =
                    (norm_dev_mac.as_deref(), effective_cid.as_deref())
                {
                    self.reconcile_authoritative_bt_mac(
                        session_id,
                        cid,
                        dev_mac,
                        "verified_disable_bt",
                    );
                }
            }
        }
        let disconnect_acl = self.cfg.options.bt_disable_on_iap2;
        let action = if disconnect_acl {
            "disconnect_acl_and_suppress_paging"
        } else {
            "suppress_paging_only"
        };
        let safe_id: String = device_id
            .chars()
            .take(64)
            .map(|c| if c.is_ascii_graphic() { c } else { '.' })
            .collect();
        cprx_life!("DISABLE_BLUETOOTH", "device_id={safe_id} action={action}");
        self.pause_bt_paging(Duration::from_secs(10));
        self.disable_bt_for_session(norm_dev_mac, disconnect_acl);
        self.continuity_out.push(ContinuityEvent::DisableBluetooth {
            device_id: device_id.to_string(),
        });
        DisableBluetoothAction::Continue
    }
}
