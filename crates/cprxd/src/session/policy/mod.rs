// SPDX-License-Identifier: GPL-3.0-or-later
//! Authoritative single-lock `ConnectionPolicy` unifying pairing windows, user-disconnect holds,
//! target-pinning, per-peer suppression, call-hijack deferral, and logical radio priority across
//! Bluetooth, mDNS, `_carplay-ctrl`, and RTSP.

mod bt_transport;
mod coex_transitions;
mod first_pair;
#[cfg(test)]
mod forget_tests;
mod queries;
mod suppressed;
#[cfg(test)]
mod tests;
mod transitions;

pub use first_pair::{DisableBtPolicyVerdict, RevokedProvisional};
#[cfg(test)]
pub use transitions::ForgetPolicyOutcome;
pub use transitions::{
    BtAclRejectReason, ForgetSessionRelation, PostCredsRejectReason, SetSuspendedOutcome,
};

use self::first_pair::PendingFirstPair;
use self::suppressed::{SuppressedPeer, SuppressionKind};

use super::coex::RadioCoexState;
use std::net::IpAddr;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Mutually exclusive global hold / targeting state for CarPlay auto-reconnect and BT paging.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum HoldMode {
    #[default]
    Open,
    /// Bounded explicit pairing window (`SetPairingMode { active: true }`), optionally remembering
    /// an underlying indefinite `UserDisconnected` hold (`Some(scoped_to_mac)`) to restore on exit
    /// or expiry.
    PairingWindow {
        until: Instant,
        scoped_to_mac: bool,
        restore_user_disconnect: Option<bool>,
    },
    /// Indefinite explicit user disconnect (`DisconnectSession` / `ForgetDevice` with remaining peers).
    /// `scoped_to_mac = true` indicates this hold targets a specific suppressed BT MAC (so a
    /// *different* unsuppressed peer connecting over BT may legitimately clear the hold);
    /// `scoped_to_mac = false` is a blank/unscoped disconnect where background `Device1.Connected`
    /// signals must never auto-clear the hold, even when unrelated `Forgotten` peers remain.
    UserDisconnected { scoped_to_mac: bool },
    /// Explicit targeted connect (`ConnectSession { bt_mac: Some(target_mac) }` or post-creds
    /// handoff pin): pins outbound BT paging to `target_mac` and guards inbound BT/mDNS/RTSP
    /// against non-target peers until `inbound_guard_until`.
    TargetedConnect {
        target_mac: String,
        inbound_guard_until: Instant,
        wifi_creds_sent: bool,
    },
}

/// Edge transition of pre-ACC call-hijack deferral (`!audio_output_ready && bt_call_active`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallHijackEdge {
    Unchanged,
    Deferred,
    Released,
}

impl CallHijackEdge {
    pub(super) const fn from_flags(was_deferred: bool, now_deferred: bool) -> Self {
        match (was_deferred, now_deferred) {
            (false, true) => Self::Deferred,
            (true, false) => Self::Released,
            _ => Self::Unchanged,
        }
    }
}

/// Atomic state snapshot emitted on `audio_output_ready` / `bt_call_active` transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallHijackTransition {
    pub audio_ready_changed: bool,
    pub audio_ready: bool,
    pub bt_call_active: bool,
    pub edge: CallHijackEdge,
}

/// Peer displaced when entering explicit Bluetooth pairing mode (`SetPairingMode { active: true }`)
/// or tearing down a session via `DisconnectSession`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplacedPeer {
    pub bt_mac: Option<String>,
    pub controller_id: Option<String>,
    pub peer_ip: Option<IpAddr>,
    pub persist_after_pairing_exit: bool,
}

/// Resolved peers for `DisconnectSession` ensuring an explicit target `bt_mac` is never blended
/// with a different active Wi-Fi CarPlay session's `controller_id` or `peer_ip`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisconnectTargets {
    pub primary: Option<DisplacedPeer>,
    pub displaced_active: Option<DisplacedPeer>,
    pub effective_bt_mac: Option<String>,
}

pub fn resolve_disconnect_targets(
    norm_mac: Option<String>,
    mapped_cid: Option<String>,
    active_peer: Option<(String, IpAddr)>,
    active_mapped_mac: Option<String>,
) -> DisconnectTargets {
    let active_cid = active_peer.as_ref().map(|(cid, _)| cid.clone());
    let active_ip = active_peer.as_ref().map(|(_, ip)| *ip);
    let active_matches_target = active_peer.is_some()
        && match norm_mac.as_deref() {
            None => true,
            Some(target_mac) => {
                active_mapped_mac.as_deref() == Some(target_mac)
                    || (active_mapped_mac.is_none()
                        && mapped_cid
                            .as_deref()
                            .zip(active_cid.as_deref())
                            .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b)))
            }
        };
    if active_matches_target {
        let eff_mac = norm_mac.or(active_mapped_mac);
        let eff_cid = mapped_cid.or(active_cid);
        return DisconnectTargets {
            effective_bt_mac: eff_mac.clone(),
            primary: Some(DisplacedPeer {
                bt_mac: eff_mac,
                controller_id: eff_cid,
                peer_ip: active_ip,
                persist_after_pairing_exit: true,
            }),
            displaced_active: None,
        };
    }
    let primary = if norm_mac.is_some() || mapped_cid.is_some() {
        Some(DisplacedPeer {
            bt_mac: norm_mac.clone(),
            controller_id: mapped_cid,
            peer_ip: None,
            persist_after_pairing_exit: true,
        })
    } else {
        None
    };
    let displaced_active = active_peer.map(|(cid, ip)| DisplacedPeer {
        bt_mac: active_mapped_mac,
        controller_id: Some(cid),
        peer_ip: Some(ip),
        persist_after_pairing_exit: true,
    });
    DisconnectTargets {
        effective_bt_mac: norm_mac,
        primary,
        displaced_active,
    }
}

/// Outcome of attempting `enter_coex_off_if_needed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoexEnterOutcome {
    DeferredForBootstrap,
    Unchanged,
    Entered { watchdog_gen: Option<u32> },
}

/// Outcome of `on_bt_bootstrap_complete`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BootstrapCompleteOutcome {
    pub call_transition: CallHijackTransition,
    pub coex_transitioned_to_true: bool,
    pub watchdog_gen: Option<u32>,
}

/// Disposition when a HAP Pair-Verify authenticated controller is rejected by policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifiedRejectReason {
    Suspended,
    PeerSuppressed {
        target_mac: Option<String>,
        mismatch_target: bool,
        suppressed_cid: bool,
        suppressed_mac: bool,
    },
}

/// Orthogonal power/lifecycle suspend state (`SetSuspended { suspended: bool }`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(super) enum SuspendState {
    #[default]
    Active,
    Suspended,
}

#[derive(Default)]
pub(super) struct ConnectionPolicyInner {
    pub(super) hold: HoldMode,
    /// Orthogonal power/lifecycle suspend gate (`SetSuspended { suspended: true }`): suppresses
    /// all inbound/outbound reconnects without latching `UserDisconnected` or wiping underlying
    /// hold / paired-peer state.
    pub(super) suspend: SuspendState,
    /// Orthogonal explicit pairing deadline: cleared ONLY by explicit transitions or natural
    /// expiry (never by incidental `Device1.Connected` / `Profile1.NewConnection` signals).
    pub(super) explicit_pairing_until: Option<Instant>,
    pub(super) adapter_pairing: bool,
    pending_first_pair: Option<PendingFirstPair>,
    revoked_provisional_cids: Vec<RevokedProvisional>,
    latest_session_id: u64,
    active_session_id: Option<u64>,
    suppressed_peers: Vec<SuppressedPeer>,
    pub(super) bt_call_active: bool,
    pub(super) disconnect_cmd_active: bool,
    pub(super) coex: RadioCoexState,
}

impl ConnectionPolicyInner {
    pub(super) fn prune_expired(&mut self, now: Instant) {
        if self.explicit_pairing_until.is_some_and(|u| now >= u) {
            self.explicit_pairing_until = None;
        }
        self.prune_expired_first_pair(now);
        self.suppressed_peers.retain(|p| p.is_active_at(now));
        if let HoldMode::PairingWindow {
            until,
            restore_user_disconnect,
            ..
        } = self.hold
            && now >= until
        {
            self.hold = match restore_user_disconnect {
                Some(scoped_to_mac) => HoldMode::UserDisconnected { scoped_to_mac },
                None => HoldMode::Open,
            };
        }
    }

    pub(super) fn is_explicit_pairing_active(&self, now: Instant) -> bool {
        self.explicit_pairing_until.is_some_and(|u| now < u)
    }

    pub(super) fn is_suspended(&self) -> bool {
        self.suspend == SuspendState::Suspended
    }

    pub(super) fn is_bt_pairing(&self, now: Instant) -> bool {
        self.adapter_pairing || self.is_explicit_pairing_active(now)
    }

    pub(super) fn is_coex_suppressed(&self, now: Instant) -> bool {
        self.is_suspended() || self.is_bt_pairing(now)
    }

    pub(super) fn is_pairing_hold_active(&self, now: Instant) -> bool {
        matches!(self.hold, HoldMode::PairingWindow { until, .. } if now < until)
    }

    pub(super) fn user_disconnected_scope(&self) -> Option<bool> {
        match self.hold {
            HoldMode::UserDisconnected { scoped_to_mac } => Some(scoped_to_mac),
            HoldMode::PairingWindow {
                restore_user_disconnect,
                ..
            } => restore_user_disconnect,
            HoldMode::Open | HoldMode::TargetedConnect { .. } => None,
        }
    }

    pub(super) fn is_user_disconnected(&self) -> bool {
        self.user_disconnected_scope().is_some()
    }

    pub(super) fn is_paging_suppressed(&self, now: Instant) -> bool {
        self.is_suspended() || self.is_user_disconnected() || self.is_pairing_hold_active(now)
    }

    pub(super) fn is_autoconnect_suppressed(&self, now: Instant) -> bool {
        self.is_suspended() || self.is_bt_pairing(now) || self.is_user_disconnected()
    }

    pub(super) fn active_connect_target(&self, now: Instant) -> Option<(&str, bool)> {
        match &self.hold {
            HoldMode::TargetedConnect {
                target_mac,
                inbound_guard_until,
                wifi_creds_sent,
            } if now < *inbound_guard_until => Some((target_mac.as_str(), *wifi_creds_sent)),
            _ => None,
        }
    }
}

/// Single-lock authoritative connection, pairing, call-hijack, and radio-priority policy.
///
/// Passed directly as `Arc<dyn BtTransportPolicy>` to `cprx-iap2::bluez` and queried by mDNS,
/// `_carplay-ctrl`, RTSP, and `control.sock` IPC — guaranteeing zero split-brain policy state.
pub struct ConnectionPolicy {
    pub(super) inner: Mutex<ConnectionPolicyInner>,
    pub(super) audio_output_ready: Arc<AtomicBool>,
}

impl ConnectionPolicy {
    pub fn new(initial_audio_output_ready: bool) -> Self {
        Self {
            inner: Mutex::new(ConnectionPolicyInner::default()),
            audio_output_ready: Arc::new(AtomicBool::new(initial_audio_output_ready)),
        }
    }

    #[allow(dead_code)]
    pub fn audio_output_ready_handle(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.audio_output_ready)
    }

    pub(super) fn lock(&self) -> std::sync::MutexGuard<'_, ConnectionPolicyInner> {
        self.inner.lock().unwrap_or_else(|p| p.into_inner())
    }
}
