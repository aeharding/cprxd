// SPDX-License-Identifier: GPL-3.0-or-later
//! Mutating lifecycle, pairing, disconnect, forget, and targeted-connect transitions on
//! [`ConnectionPolicy`].

use super::super::{BT_HANDOFF_AUTH_WINDOW, CONNECT_TARGET_WINDOW};
use super::{
    ConnectionPolicy, ConnectionPolicyInner, DisplacedPeer, HoldMode, SuppressionKind, SuspendState,
};
use cprx_iap2::bt_cache::normalize_mac;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Relation between a `ForgetDevice` command and any currently active CarPlay session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForgetSessionRelation {
    Idle,
    MatchesActive,
    UnrelatedActive,
}

/// Transport and session teardown actions computed atomically by
/// [`ConnectionPolicy::on_forget_device`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForgetPolicyOutcome {
    pub teardown_session: bool,
    pub teardown_transport: bool,
}

/// Outcome of [`ConnectionPolicy::enter_pairing_mode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EnterPairingOutcome {
    pub entered: bool,
    pub wifi_priority_transition: Option<bool>,
}

/// Outcome of [`ConnectionPolicy::begin_connect`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BeginConnectOutcome {
    pub accepted: bool,
    pub wifi_priority_transition: Option<bool>,
    pub exited_pairing: bool,
}

/// Outcome of [`ConnectionPolicy::set_suspended`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SetSuspendedOutcome {
    Suspended {
        changed: bool,
        wifi_priority_restored: bool,
    },
    Resumed {
        changed: bool,
        can_resume_autoconnect: bool,
    },
}

/// Reason [`ConnectionPolicy::on_bt_acl_connected`] rejected an inbound Bluetooth ACL event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BtAclRejectReason {
    Suspended,
    TargetMismatch(String),
}

/// Reason [`ConnectionPolicy::begin_post_creds_handoff`] rejected a Bluetooth Wi-Fi handoff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PostCredsRejectReason {
    Suspended,
    TargetMismatch(String),
}

fn target_matches_forget(
    hold: &HoldMode,
    norm_mac: Option<&str>,
    controller_id: Option<&str>,
    remaining_controllers: usize,
) -> bool {
    let HoldMode::TargetedConnect { target_mac, .. } = hold else {
        return false;
    };
    remaining_controllers == 0
        || (norm_mac.is_none() && controller_id.is_none())
        || norm_mac == Some(target_mac.as_str())
}

fn apply_forget_hold(
    st: &mut ConnectionPolicyInner,
    now: Instant,
    has_mac: bool,
    remaining_controllers: usize,
) {
    if remaining_controllers == 0 {
        st.explicit_pairing_until = None;
        st.hold = HoldMode::Open;
    } else if let HoldMode::PairingWindow {
        until,
        scoped_to_mac,
        ..
    } = st.hold
        && now < until
    {
        st.hold = HoldMode::PairingWindow {
            until,
            scoped_to_mac: scoped_to_mac || has_mac,
            restore_user_disconnect: Some(has_mac),
        };
    } else {
        st.hold = HoldMode::UserDisconnected {
            scoped_to_mac: has_mac,
        };
    }
}

impl ConnectionPolicy {
    pub fn set_suspended(
        &self,
        now: Instant,
        suspended: bool,
        session_active: bool,
    ) -> SetSuspendedOutcome {
        let mut st = self.lock();
        st.prune_expired(now);
        if suspended {
            let changed = !st.is_suspended();
            st.suspend = SuspendState::Suspended;
            st.explicit_pairing_until = None;
            st.clear_pending_first_pair();
            st.bt_call_active = false;
            if session_active {
                st.disconnect_cmd_active = true;
            }
            match st.hold {
                HoldMode::UserDisconnected { .. } => {}
                HoldMode::PairingWindow {
                    restore_user_disconnect: Some(scoped_to_mac),
                    ..
                } => {
                    st.suppressed_peers.retain(|p| match p.kind {
                        SuppressionKind::Forgotten | SuppressionKind::Cleared => true,
                        SuppressionKind::Displaced {
                            persist_after_pairing_exit,
                            ..
                        } => persist_after_pairing_exit,
                    });
                    st.pin_displaced_peers_indefinitely();
                    st.hold = HoldMode::UserDisconnected { scoped_to_mac };
                }
                HoldMode::Open
                | HoldMode::PairingWindow {
                    restore_user_disconnect: None,
                    ..
                }
                | HoldMode::TargetedConnect { .. } => {
                    st.suppressed_peers.retain(|p| {
                        matches!(
                            p.kind,
                            SuppressionKind::Forgotten | SuppressionKind::Cleared
                        )
                    });
                    st.hold = HoldMode::Open;
                }
            }
            let wifi_priority_restored = st.coex.restore_unconditional("set_suspended");
            SetSuspendedOutcome::Suspended {
                changed,
                wifi_priority_restored,
            }
        } else {
            let changed = st.is_suspended();
            st.suspend = SuspendState::Active;
            let call_deferred =
                !self.audio_output_ready.load(Ordering::Acquire) && st.bt_call_active;
            let can_resume_autoconnect = !st.is_autoconnect_suppressed(now) && !call_deferred;
            if can_resume_autoconnect {
                st.disconnect_cmd_active = false;
            }
            SetSuspendedOutcome::Resumed {
                changed,
                can_resume_autoconnect,
            }
        }
    }

    pub fn enter_pairing_mode(
        &self,
        now: Instant,
        timeout: Duration,
        displaced: Option<DisplacedPeer>,
        session_active: bool,
        stop: &AtomicBool,
    ) -> EnterPairingOutcome {
        let mut st = self.lock();
        st.prune_expired(now);
        if st.is_suspended() {
            return EnterPairingOutcome {
                entered: false,
                wifi_priority_transition: None,
            };
        }
        let restore_user_disconnect = st.user_disconnected_scope();
        let prev_scoped = match st.hold {
            HoldMode::PairingWindow { scoped_to_mac, .. } => scoped_to_mac,
            _ => false,
        };
        let displaced_has_mac = displaced
            .as_ref()
            .is_some_and(|p| p.bt_mac.as_deref().and_then(normalize_mac).is_some());
        let next_until = now + timeout;
        let until = match st.hold {
            HoldMode::PairingWindow { until, .. } if until > next_until => until,
            _ => next_until,
        };
        st.explicit_pairing_until = Some(until);
        st.clear_pending_first_pair();
        st.bt_call_active = false;
        if session_active {
            st.disconnect_cmd_active = true;
        }
        st.hold = HoldMode::PairingWindow {
            until,
            scoped_to_mac: prev_scoped || displaced_has_mac,
            restore_user_disconnect,
        };
        if let Some(peer) = displaced {
            st.record_suppressed(
                peer.bt_mac,
                peer.controller_id,
                peer.peer_ip,
                SuppressionKind::Displaced {
                    expires_with_pairing_until: Some(until),
                    persist_after_pairing_exit: peer.persist_after_pairing_exit,
                },
            );
        }
        EnterPairingOutcome {
            entered: true,
            wifi_priority_transition: st.coex.on_pairing_changed(true, true, stop),
        }
    }

    pub fn exit_pairing_mode(&self, stop: &AtomicBool) -> Option<bool> {
        let now = Instant::now();
        let mut st = self.lock();
        st.explicit_pairing_until = None;
        if let HoldMode::PairingWindow {
            restore_user_disconnect,
            ..
        } = st.hold
        {
            st.suppressed_peers.retain(|p| match p.kind {
                SuppressionKind::Forgotten | SuppressionKind::Cleared => true,
                SuppressionKind::Displaced {
                    persist_after_pairing_exit,
                    ..
                } => persist_after_pairing_exit,
            });
            st.pin_displaced_peers_indefinitely();
            st.hold = match restore_user_disconnect {
                Some(scoped_to_mac) => HoldMode::UserDisconnected { scoped_to_mac },
                None => HoldMode::Open,
            };
        }
        let coex_suppressed = st.is_coex_suppressed(now);
        st.coex.on_pairing_changed(coex_suppressed, false, stop)
    }

    pub fn on_disconnect_session_peers(
        &self,
        now: Instant,
        primary: Option<DisplacedPeer>,
        displaced_active: Option<DisplacedPeer>,
        session_active: bool,
    ) -> bool {
        let mut st = self.lock();
        st.prune_expired(now);
        let in_pairing = st.is_bt_pairing(now);
        st.clear_pending_first_pair();
        st.bt_call_active = false;
        if session_active {
            st.disconnect_cmd_active = true;
        }
        let kind = match st.hold {
            HoldMode::PairingWindow { until, .. } if now < until => SuppressionKind::Displaced {
                expires_with_pairing_until: Some(until),
                persist_after_pairing_exit: true,
            },
            _ => SuppressionKind::Displaced {
                expires_with_pairing_until: None,
                persist_after_pairing_exit: true,
            },
        };
        let has_mac = [&primary, &displaced_active].into_iter().any(|peer| {
            peer.as_ref()
                .is_some_and(|p| p.bt_mac.as_deref().and_then(normalize_mac).is_some())
        });
        if let Some(peer) = primary {
            st.record_suppressed(peer.bt_mac, peer.controller_id, peer.peer_ip, kind);
        }
        if let Some(peer) = displaced_active {
            st.record_suppressed(peer.bt_mac, peer.controller_id, peer.peer_ip, kind);
        }
        if let HoldMode::PairingWindow {
            until,
            scoped_to_mac,
            restore_user_disconnect,
        } = st.hold
            && now < until
        {
            st.hold = HoldMode::PairingWindow {
                until,
                scoped_to_mac: scoped_to_mac || has_mac,
                restore_user_disconnect,
            };
        } else {
            st.hold = HoldMode::UserDisconnected {
                scoped_to_mac: has_mac,
            };
        }
        in_pairing
    }

    pub fn on_forget_device(
        &self,
        now: Instant,
        bt_mac: Option<String>,
        controller_id: Option<String>,
        peer_ip: Option<IpAddr>,
        remaining_controllers: usize,
        session_relation: ForgetSessionRelation,
    ) -> ForgetPolicyOutcome {
        let mut st = self.lock();
        st.prune_expired(now);
        let norm_mac = bt_mac.as_deref().and_then(normalize_mac);
        let has_mac = norm_mac.is_some();
        let matches_target = target_matches_forget(
            &st.hold,
            norm_mac.as_deref(),
            controller_id.as_deref(),
            remaining_controllers,
        );
        let preserving_unrelated_target = remaining_controllers > 0
            && matches!(st.hold, HoldMode::TargetedConnect { .. })
            && !matches_target;

        let forgot_cid = controller_id.clone();
        st.record_suppressed(norm_mac, controller_id, peer_ip, SuppressionKind::Forgotten);
        let clear_pending_after_forget = |st: &mut ConnectionPolicyInner| {
            let forgotten_matches_pending = remaining_controllers == 0
                || st.pending_first_pair.as_ref().is_some_and(|p| {
                    p.provisional_cid.as_deref().is_some_and(|pc| {
                        forgot_cid
                            .as_deref()
                            .is_some_and(|fc| fc.eq_ignore_ascii_case(pc))
                    })
                });
            if forgotten_matches_pending {
                st.pending_first_pair = None;
            } else {
                st.clear_pending_first_pair();
            }
            if remaining_controllers == 0 {
                st.revoked_provisional_cids.clear();
            } else if let Some(ref fc) = forgot_cid {
                st.revoked_provisional_cids
                    .retain(|item| !item.controller_id.eq_ignore_ascii_case(fc));
            }
        };

        match session_relation {
            ForgetSessionRelation::UnrelatedActive => {
                if matches_target {
                    st.hold = HoldMode::Open;
                }
                if !preserving_unrelated_target {
                    clear_pending_after_forget(&mut st);
                }
                ForgetPolicyOutcome {
                    teardown_session: false,
                    teardown_transport: false,
                }
            }
            ForgetSessionRelation::MatchesActive => {
                clear_pending_after_forget(&mut st);
                st.bt_call_active = false;
                st.disconnect_cmd_active = true;
                apply_forget_hold(&mut st, now, has_mac, remaining_controllers);
                ForgetPolicyOutcome {
                    teardown_session: true,
                    teardown_transport: true,
                }
            }
            ForgetSessionRelation::Idle => {
                if preserving_unrelated_target {
                    return ForgetPolicyOutcome {
                        teardown_session: false,
                        teardown_transport: false,
                    };
                }
                clear_pending_after_forget(&mut st);
                st.bt_call_active = false;
                apply_forget_hold(&mut st, now, has_mac, remaining_controllers);
                ForgetPolicyOutcome {
                    teardown_session: false,
                    teardown_transport: true,
                }
            }
        }
    }

    pub fn on_clear_pairings(&self, session_active: bool, cleared_peers: Vec<DisplacedPeer>) {
        let mut st = self.lock();
        st.hold = HoldMode::Open;
        st.explicit_pairing_until = None;
        st.pending_first_pair = None;
        st.revoked_provisional_cids.clear();
        st.active_session_id = None;
        for peer in &mut st.suppressed_peers {
            peer.kind = SuppressionKind::Cleared;
        }
        for peer in cleared_peers {
            st.record_suppressed(
                peer.bt_mac,
                peer.controller_id,
                peer.peer_ip,
                SuppressionKind::Cleared,
            );
        }
        st.bt_call_active = false;
        if session_active {
            st.disconnect_cmd_active = true;
        }
    }

    pub fn begin_connect(
        &self,
        now: Instant,
        target_mac: Option<&str>,
        mapped_cid: Option<&str>,
        stop: &AtomicBool,
    ) -> BeginConnectOutcome {
        let mut st = self.lock();
        st.prune_expired(now);
        if st.is_suspended() {
            return BeginConnectOutcome {
                accepted: false,
                wifi_priority_transition: None,
                exited_pairing: false,
            };
        }
        let exited_pairing = st.is_bt_pairing(now);
        st.explicit_pairing_until = None;
        st.disconnect_cmd_active = false;
        st.active_session_id = None;
        if let Some(norm) = target_mac.and_then(normalize_mac) {
            if st
                .pending_first_pair
                .as_ref()
                .is_some_and(|p| p.expected_bt_mac != norm)
            {
                st.clear_pending_first_pair();
            }
            st.release_peer(Some(&norm), mapped_cid);
            st.pin_displaced_peers_indefinitely();
            st.hold = HoldMode::TargetedConnect {
                target_mac: norm,
                inbound_guard_until: now + CONNECT_TARGET_WINDOW,
                wifi_creds_sent: false,
            };
        } else {
            st.clear_pending_first_pair();
            st.suppressed_peers.clear();
            st.hold = HoldMode::Open;
        }
        let coex_suppressed = st.is_coex_suppressed(now);
        let wifi_priority_transition = st.coex.on_pairing_changed(coex_suppressed, false, stop);
        BeginConnectOutcome {
            accepted: true,
            wifi_priority_transition,
            exited_pairing,
        }
    }

    pub fn on_bt_acl_connected(
        &self,
        now: Instant,
        norm_mac: &str,
        mapped_cid: Option<&str>,
    ) -> Result<(), BtAclRejectReason> {
        let mut st = self.lock();
        st.prune_expired(now);
        if st.is_suspended() {
            return Err(BtAclRejectReason::Suspended);
        }
        if let Some((target_mac, _)) = st.active_connect_target(now)
            && target_mac != norm_mac
        {
            return Err(BtAclRejectReason::TargetMismatch(target_mac.to_string()));
        }
        st.release_peer(Some(norm_mac), mapped_cid);
        if let HoldMode::TargetedConnect {
            ref target_mac,
            ref mut inbound_guard_until,
            ..
        } = st.hold
            && target_mac == norm_mac
        {
            *inbound_guard_until = (*inbound_guard_until).max(now + CONNECT_TARGET_WINDOW);
        }
        Ok(())
    }

    pub fn begin_post_creds_handoff(
        &self,
        now: Instant,
        norm_mac: Option<&str>,
        mapped_cid: Option<&str>,
        arm_coex_handoff: bool,
    ) -> Result<Option<u32>, PostCredsRejectReason> {
        let mut st = self.lock();
        st.prune_expired(now);
        if st.is_suspended() {
            return Err(PostCredsRejectReason::Suspended);
        }
        if !st.is_bt_pairing(now)
            && let Some(m) = norm_mac
            && let Some((target_mac, _)) = st.active_connect_target(now)
            && target_mac != m
        {
            return Err(PostCredsRejectReason::TargetMismatch(
                target_mac.to_string(),
            ));
        }
        st.explicit_pairing_until = None;
        st.adapter_pairing = false;
        st.disconnect_cmd_active = false;
        st.bt_call_active = false;
        let same_provisional_peer = norm_mac.is_some_and(|m| {
            st.pending_first_pair
                .as_ref()
                .is_some_and(|p| p.expected_bt_mac == m && p.provisional_session_id.is_some())
        });
        if !same_provisional_peer {
            // Detach any lagging prior session ID so its late `on_session_ended` cannot tear down
            // this new peer's `pending_bootstrap_gen` or `carplay-incoming` prewarm.
            st.active_session_id = None;
        }
        if let Some(m) = norm_mac {
            st.arm_pending_first_pair(m.to_string(), now, BT_HANDOFF_AUTH_WINDOW);
            st.release_peer(Some(m), mapped_cid);
            st.pin_displaced_peers_indefinitely();
            let prev_deadline = match &st.hold {
                HoldMode::TargetedConnect {
                    target_mac,
                    inbound_guard_until,
                    ..
                } if target_mac == m => Some(*inbound_guard_until),
                _ => None,
            };
            let next_until = now + CONNECT_TARGET_WINDOW;
            st.hold = HoldMode::TargetedConnect {
                target_mac: m.to_string(),
                inbound_guard_until: prev_deadline.map_or(next_until, |p| p.max(next_until)),
                wifi_creds_sent: true,
            };
        } else if !matches!(st.hold, HoldMode::TargetedConnect { .. }) {
            st.hold = HoldMode::Open;
        }
        if arm_coex_handoff {
            Ok(Some(st.coex.begin_bootstrap_handoff()))
        } else {
            st.coex.clear_pending_bootstrap();
            Ok(None)
        }
    }

    /// Marks `session_id` live under policy and returns `true` iff radio priority transitioned
    /// to live Wi-Fi coex (`wifi_priority = true`).
    pub fn on_session_live(&self, session_id: u64, stop: &AtomicBool) -> bool {
        let now = Instant::now();
        let mut st = self.lock();
        st.prune_expired(now);
        if st.is_suspended() {
            return false;
        }
        if session_id != 0 && session_id < st.latest_session_id {
            return false;
        }
        if session_id != 0 {
            st.latest_session_id = session_id;
        }
        let awaiting_provisional = st
            .pending_first_pair
            .as_ref()
            .is_some_and(|p| p.provisional_session_id == Some(session_id));
        st.active_session_id = Some(session_id);
        st.explicit_pairing_until = None;
        st.bt_call_active = false;
        st.disconnect_cmd_active = false;
        if !awaiting_provisional {
            st.clear_pending_first_pair();
            st.hold = HoldMode::Open;
            st.suppressed_peers.retain(|p| {
                matches!(
                    p.kind,
                    SuppressionKind::Forgotten | SuppressionKind::Cleared
                )
            });
        }
        let coex_suppressed = st.is_coex_suppressed(now);
        st.coex.enter_session_live(coex_suppressed, stop)
    }
}
