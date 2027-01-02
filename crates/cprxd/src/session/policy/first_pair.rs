// SPDX-License-Identifier: GPL-3.0-or-later
//! Single-use Bluetooth-backed first-pair authorization token (`PendingFirstPair`) and
//! `POST /command disableBluetooth` cryptographic peer-identity verification gate.

use super::super::{BT_HANDOFF_AUTH_WINDOW, CONNECT_TARGET_WINDOW};
use super::{ConnectionPolicy, ConnectionPolicyInner, HoldMode, SuppressionKind};
use cprx_iap2::bt_cache::normalize_mac;
use cprx_rtsp::rtsp_wire::normalize_ip;
use std::net::IpAddr;
use std::time::{Duration, Instant};

/// Unconfirmed provisional Pair-Setup controller queued for rollback (`previous_ltpk = Some`) or
/// removal (`previous_ltpk = None`) outside the `ConnectionPolicy` lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokedProvisional {
    pub controller_id: String,
    pub previous_ltpk: Option<[u8; 32]>,
}

/// Single-use first-time Bluetooth->Wi-Fi pairing authorization token armed strictly on
/// `0x5703 WiFiConfigurationInformation` (`WifiCredentialsSent`), never on bare `AclConnected`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PendingFirstPair {
    pub(super) expected_bt_mac: String,
    pub(super) expires_at: Instant,
    pub(super) provisional_cid: Option<String>,
    pub(super) provisional_prev_ltpk: Option<[u8; 32]>,
    pub(super) provisional_session_id: Option<u64>,
}

/// Disposition computed by [`ConnectionPolicy::evaluate_disable_bluetooth`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DisableBtPolicyVerdict {
    /// Normal already-paired session (not constrained by a provisional first-pair window).
    Normal,
    /// Provisional first-pair session confirmed (`deviceID == expected_bt_mac`).
    ProvisionalConfirmed { expected_bt_mac: String },
    /// Provisional first-pair session sent an empty or malformed `deviceID`: leave unconfirmed.
    ProvisionalInvalidDeviceId { expected_bt_mac: String },
    /// Provisional first-pair imposter detected (`deviceID != expected_bt_mac`): imposter has been
    /// suppressed and `PendingFirstPair` + `TargetedConnect` restored for the real target phone.
    ProvisionalImposterRejected {
        expected_bt_mac: String,
        imposter_bt_mac: String,
        provisional: RevokedProvisional,
    },
}

/// Outcome of [`ConnectionPolicy::on_session_ended`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionEndedPolicyOutcome {
    pub from_disconnect_cmd: bool,
    pub restore_bt_coex: bool,
    pub clear_carplay_incoming: bool,
    pub revoked_provisional: Option<(RevokedProvisional, String)>,
}

impl ConnectionPolicyInner {
    pub(super) fn queue_revoked_provisional(&mut self, item: RevokedProvisional) {
        if let Some(existing) = self.revoked_provisional_cids.iter_mut().find(|existing| {
            existing
                .controller_id
                .eq_ignore_ascii_case(&item.controller_id)
        }) {
            if existing.previous_ltpk.is_none() {
                existing.previous_ltpk = item.previous_ltpk;
            }
            return;
        }
        while self.revoked_provisional_cids.len() >= 16 {
            self.revoked_provisional_cids.remove(0);
        }
        self.revoked_provisional_cids.push(item);
    }

    /// Clears any active `PendingFirstPair` token, queueing an unconfirmed provisional controller
    /// ID (plus its prior LTPK snapshot, if any) for rollback/removal outside `ConnectionPolicy`.
    pub(super) fn clear_pending_first_pair(&mut self) {
        if let Some(pending) = self.pending_first_pair.take()
            && let Some(controller_id) = pending.provisional_cid
        {
            self.queue_revoked_provisional(RevokedProvisional {
                controller_id,
                previous_ltpk: pending.provisional_prev_ltpk,
            });
        }
    }

    /// Arms a fresh single-use `PendingFirstPair` token for `expected_bt_mac` strictly upon
    /// `WifiCredentialsSent`. If a provisional controller for the exact same `expected_bt_mac`
    /// already completed `/pair-setup` M6 (awaiting either Pair-Verify or `disableBluetooth`),
    /// extends its watchdog without revoking it.
    pub(super) fn arm_pending_first_pair(
        &mut self,
        expected_bt_mac: String,
        now: Instant,
        window: Duration,
    ) {
        if let Some(ref mut existing) = self.pending_first_pair
            && existing.expected_bt_mac == expected_bt_mac
            && existing.provisional_cid.is_some()
        {
            existing.expires_at = existing.expires_at.max(now + window);
            return;
        }
        self.clear_pending_first_pair();
        self.pending_first_pair = Some(PendingFirstPair {
            expected_bt_mac,
            expires_at: now + window,
            provisional_cid: None,
            provisional_prev_ltpk: None,
            provisional_session_id: None,
        });
    }

    pub(super) fn prune_expired_first_pair(&mut self, now: Instant) {
        // Keep a provisional token alive while its verified RTSP session is actively running
        // (covers slow iOS `disableBluetooth` delivery); expire only idle/pre-verify tokens.
        if self
            .pending_first_pair
            .as_ref()
            .is_some_and(|p| p.provisional_session_id.is_none() && now >= p.expires_at)
        {
            self.clear_pending_first_pair();
        }
    }

    /// Returns `true` iff a fresh `POST /pair-setup` may consume an unspent `PendingFirstPair` token.
    pub(super) fn has_open_pair_setup_token(&self, now: Instant) -> bool {
        self.pending_first_pair
            .as_ref()
            .is_some_and(|p| now < p.expires_at && p.provisional_cid.is_none())
    }

    /// Returns `true` iff a `PendingFirstPair` window is active (either awaiting `/pair-setup`
    /// or awaiting `/pair-verify` after `/pair-setup`).
    pub(super) fn has_active_first_pair_window(&self, now: Instant) -> bool {
        self.pending_first_pair
            .as_ref()
            .is_some_and(|p| p.provisional_session_id.is_some() || now < p.expires_at)
    }

    pub(super) fn pending_first_pair_expected_mac(&self, now: Instant) -> Option<&str> {
        self.pending_first_pair
            .as_ref()
            .filter(|p| p.provisional_session_id.is_some() || now < p.expires_at)
            .map(|p| p.expected_bt_mac.as_str())
    }
}

impl ConnectionPolicy {
    /// Authorizes `POST /pair-setup` M5 strictly BEFORE `PairingStore` is mutated and consumes
    /// the single-use `PendingFirstPair` token.
    ///
    /// Rejects (without burning the token or touching `PairingStore`) when:
    /// - autoconnect is suppressed,
    /// - no open unexpired token exists (or another peer already consumed it), OR
    /// - `controller_id` is already mapped in `PairingStore` to a DIFFERENT Bluetooth MAC than
    ///   `PendingFirstPair::expected_bt_mac`.
    pub fn on_pair_setup_authorized(
        &self,
        now: Instant,
        controller_id: &str,
        existing_mapped_mac: Option<&str>,
        previous_ltpk: Option<[u8; 32]>,
    ) -> bool {
        let mut st = self.lock();
        st.prune_expired(now);
        if st.is_autoconnect_suppressed(now) {
            return false;
        }
        let Some(ref mut pending) = st.pending_first_pair else {
            return false;
        };
        if now >= pending.expires_at || pending.provisional_cid.is_some() {
            return false;
        }
        if let Some(mapped) = existing_mapped_mac.and_then(normalize_mac)
            && mapped != pending.expected_bt_mac
        {
            return false;
        }
        pending.provisional_cid = Some(controller_id.to_string());
        pending.provisional_prev_ltpk = previous_ltpk;
        pending.provisional_session_id = None;
        true
    }

    /// Releases a `PendingFirstPair` token that was consumed by `on_pair_setup_authorized` when
    /// committing or writing M6 failed, so the real target phone can retry immediately.
    ///
    /// Returns `true` iff `controller_id` still owned the unverified `PendingFirstPair` slot and
    /// was released (so the caller should immediately roll back `PairingStore`).
    pub fn on_pair_setup_aborted(&self, now: Instant, controller_id: &str) -> bool {
        let mut st = self.lock();
        st.prune_expired(now);
        if let Some(ref mut pending) = st.pending_first_pair
            && pending.provisional_session_id.is_none()
            && pending
                .provisional_cid
                .as_deref()
                .is_some_and(|cid| cid.eq_ignore_ascii_case(controller_id))
        {
            pending.provisional_cid = None;
            pending.provisional_prev_ltpk = None;
            return true;
        }
        false
    }

    /// Binds a verified RTSP `session_id` into policy (enforcing strict monotonic `session_id`
    /// ordering), attaching it to `PendingFirstPair` when `controller_id` is the unconfirmed
    /// provisional controller from `POST /pair-setup`.
    /// Returns `true` iff this session is awaiting `disableBluetooth` identity confirmation.
    pub fn on_pair_verify_accepted(
        &self,
        now: Instant,
        session_id: u64,
        controller_id: &str,
    ) -> bool {
        let mut st = self.lock();
        st.prune_expired(now);
        if session_id != 0 && session_id < st.latest_session_id {
            return false;
        }
        if session_id != 0 {
            st.latest_session_id = session_id;
        }
        st.active_session_id = Some(session_id);
        if let Some(ref mut pending) = st.pending_first_pair {
            if pending
                .provisional_cid
                .as_deref()
                .is_some_and(|cid| cid.eq_ignore_ascii_case(controller_id))
            {
                pending.provisional_session_id = Some(session_id);
                return true;
            }
            if pending.provisional_session_id.is_some() {
                // Another verified peer replaced an unconfirmed provisional session before
                // `disableBluetooth` confirmed it -> revoke the abandoned provisional controller.
                st.clear_pending_first_pair();
            }
        }
        false
    }

    /// Evaluates `POST /command disableBluetooth { deviceID }` against any active provisional
    /// first-pair session.
    pub fn evaluate_disable_bluetooth(
        &self,
        now: Instant,
        session_id: u64,
        controller_id: Option<&str>,
        peer_ip: IpAddr,
        norm_dev_mac: Option<&str>,
    ) -> DisableBtPolicyVerdict {
        let mut st = self.lock();
        st.prune_expired(now);
        let matches_pending = st.pending_first_pair.as_ref().is_some_and(|p| {
            p.provisional_session_id == Some(session_id)
                || (p.provisional_session_id.is_none()
                    && controller_id.is_some_and(|cid| {
                        p.provisional_cid
                            .as_deref()
                            .is_some_and(|pc| pc.eq_ignore_ascii_case(cid))
                    }))
        });
        if !matches_pending {
            return DisableBtPolicyVerdict::Normal;
        }
        let expected_bt_mac = st
            .pending_first_pair
            .as_ref()
            .map(|p| p.expected_bt_mac.clone())
            .unwrap_or_default();
        let Some(dev_mac) = norm_dev_mac else {
            return DisableBtPolicyVerdict::ProvisionalInvalidDeviceId { expected_bt_mac };
        };
        if dev_mac == expected_bt_mac {
            st.pending_first_pair = None;
            st.explicit_pairing_until = None;
            st.hold = HoldMode::Open;
            st.suppressed_peers.retain(|p| {
                matches!(
                    p.kind,
                    SuppressionKind::Forgotten | SuppressionKind::Cleared
                )
            });
            return DisableBtPolicyVerdict::ProvisionalConfirmed { expected_bt_mac };
        }
        let pending = st.pending_first_pair.take();
        let (prev_expires_at, prov_cid, prov_prev_ltpk) = match pending {
            Some(p) => (
                p.expires_at,
                p.provisional_cid
                    .or_else(|| controller_id.map(ToOwned::to_owned))
                    .unwrap_or_default(),
                p.provisional_prev_ltpk,
            ),
            None => (
                now + BT_HANDOFF_AUTH_WINDOW,
                controller_id.map(ToOwned::to_owned).unwrap_or_default(),
                None,
            ),
        };
        st.record_suppressed(
            Some(dev_mac.to_string()),
            (prov_prev_ltpk.is_none() && !prov_cid.is_empty()).then(|| prov_cid.clone()),
            Some(normalize_ip(peer_ip)),
            SuppressionKind::Forgotten,
        );
        let restored_expires = prev_expires_at.max(now + BT_HANDOFF_AUTH_WINDOW);
        st.pending_first_pair = Some(PendingFirstPair {
            expected_bt_mac: expected_bt_mac.clone(),
            expires_at: restored_expires,
            provisional_cid: None,
            provisional_prev_ltpk: None,
            provisional_session_id: None,
        });
        st.hold = HoldMode::TargetedConnect {
            target_mac: expected_bt_mac.clone(),
            inbound_guard_until: restored_expires.max(now + CONNECT_TARGET_WINDOW),
            wifi_creds_sent: true,
        };
        if st.active_session_id == Some(session_id) {
            st.active_session_id = None;
        }
        DisableBtPolicyVerdict::ProvisionalImposterRejected {
            expected_bt_mac,
            imposter_bt_mac: dev_mac.to_string(),
            provisional: RevokedProvisional {
                controller_id: prov_cid,
                previous_ltpk: prov_prev_ltpk,
            },
        }
    }

    /// Drains any unconfirmed provisional controllers queued for rollback or removal from
    /// `PairingStore` when a `PendingFirstPair` token expired or was superseded before confirmation.
    pub fn drain_revoked_provisional_cids(&self) -> Vec<RevokedProvisional> {
        let mut st = self.lock();
        st.prune_expired(Instant::now());
        std::mem::take(&mut st.revoked_provisional_cids)
    }

    /// Handles RTSP session teardown for `session_id`: revokes/restores any unconfirmed provisional
    /// controller bound to `session_id` (reopening the token for the real target phone if
    /// unexpired) and independently computes whether BT coex and `carplay-incoming` should be
    /// restored without clobbering an active peer handoff.
    pub fn on_session_ended(&self, now: Instant, session_id: u64) -> SessionEndedPolicyOutcome {
        let mut st = self.lock();
        st.prune_expired(now);
        let mut revoked_provisional = None;
        let matches_pending = st
            .pending_first_pair
            .as_ref()
            .is_some_and(|p| p.provisional_session_id == Some(session_id));
        if matches_pending && let Some(mut pending) = st.pending_first_pair.take() {
            let prev_ltpk = pending.provisional_prev_ltpk.take();
            if let Some(controller_id) = pending.provisional_cid.take() {
                revoked_provisional = Some((
                    RevokedProvisional {
                        controller_id,
                        previous_ltpk: prev_ltpk,
                    },
                    pending.expected_bt_mac.clone(),
                ));
            }
            pending.provisional_session_id = None;
            if now < pending.expires_at {
                let target_mac = pending.expected_bt_mac.clone();
                let guard_until = pending.expires_at.max(now + CONNECT_TARGET_WINDOW);
                st.pending_first_pair = Some(pending);
                if matches!(st.hold, HoldMode::Open) {
                    st.hold = HoldMode::TargetedConnect {
                        target_mac,
                        inbound_guard_until: guard_until,
                        wifi_creds_sent: true,
                    };
                }
            }
        }
        let is_stale_session = session_id != 0
            && (session_id < st.latest_session_id
                || st
                    .active_session_id
                    .is_some_and(|cur| cur != 0 && cur != session_id));
        let from_disconnect_cmd = if is_stale_session {
            false
        } else {
            std::mem::replace(&mut st.disconnect_cmd_active, false)
        };
        let owned_active = !is_stale_session && st.active_session_id == Some(session_id);
        if owned_active {
            st.active_session_id = None;
        }
        let handoff_active =
            matches!(st.hold, HoldMode::TargetedConnect { .. }) || st.pending_first_pair.is_some();
        let restore_bt_coex = if is_stale_session || st.coex.is_bootstrap_in_flight() {
            false
        } else if owned_active {
            true
        } else {
            st.active_session_id.is_none() && !handoff_active
        };
        let clear_carplay_incoming = if is_stale_session || handoff_active {
            false
        } else {
            owned_active || st.active_session_id.is_none()
        };
        SessionEndedPolicyOutcome {
            from_disconnect_cmd,
            restore_bt_coex,
            clear_carplay_incoming,
            revoked_provisional,
        }
    }
}
