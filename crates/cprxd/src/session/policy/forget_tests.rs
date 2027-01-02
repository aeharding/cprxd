// SPDX-License-Identifier: GPL-3.0-or-later
//! Targeted `ForgetDevice` state-machine tests for [`ConnectionPolicy::on_forget_device`].

use super::*;
use cprx_iap2::bluez::BtTransportPolicy;
use std::net::IpAddr;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

#[test]
fn forget_unrelated_active_session_preserves_hold_call_and_cancels_matching_target() {
    let stop = AtomicBool::new(false);
    let policy = ConnectionPolicy::new(false);
    let t0 = Instant::now();
    let phone_b = "02:AA:BB:CC:DD:02";
    let phone_c = "02:AA:BB:CC:DD:03";
    let cid_b = "22222222-2222-4222-8222-222222222222";
    let ip_b: IpAddr = "198.51.100.22".parse().unwrap();

    // 1) Phone A is live with an active BT call; forgetting unrelated Phone B must preserve
    //    Open hold, preserve bt_call_active, keep disconnect_cmd_active false, clear any
    //    lingering PendingFirstPair token, and record Phone B as Forgotten.
    assert!(policy.on_session_live(1, &stop));
    assert!(
        policy
            .begin_post_creds_handoff(t0, Some(phone_b), Some(cid_b), false)
            .is_ok()
    );
    let _ = policy.set_bt_call_active(true);
    assert!(policy.is_pair_setup_allowed());

    let out = policy.on_forget_device(
        t0 + Duration::from_secs(1),
        Some(phone_b.into()),
        Some(cid_b.into()),
        None,
        1,
        ForgetSessionRelation::UnrelatedActive,
    );
    assert_eq!(
        out,
        ForgetPolicyOutcome {
            teardown_session: false,
            teardown_transport: false,
        }
    );
    assert!(!policy.is_user_disconnected());
    assert!(!policy.take_disconnect_cmd_active());
    assert!(policy.is_bt_call_active());
    assert!(!policy.is_pair_setup_allowed());
    assert!(
        policy
            .should_allow_verified_controller(cid_b, Some(phone_b), ip_b)
            .is_err()
    );

    // 2) If TargetedConnect was targeting Phone B while Phone A is active, forgetting Phone B
    //    cancels TargetedConnect back to Open without entering UserDisconnected or tearing down.
    policy.begin_connect(
        t0 + Duration::from_secs(2),
        Some(phone_b),
        Some(cid_b),
        &stop,
    );
    assert_eq!(
        policy.active_connect_target_bt_mac().as_deref(),
        Some(phone_b)
    );
    let out_target_b = policy.on_forget_device(
        t0 + Duration::from_secs(3),
        Some(phone_b.into()),
        Some(cid_b.into()),
        None,
        1,
        ForgetSessionRelation::UnrelatedActive,
    );
    assert_eq!(
        out_target_b,
        ForgetPolicyOutcome {
            teardown_session: false,
            teardown_transport: false,
        }
    );
    assert_eq!(policy.active_connect_target_bt_mac(), None);
    assert!(!policy.is_user_disconnected());
    assert!(!policy.take_disconnect_cmd_active());

    // 3) If TargetedConnect targets Phone C while Phone A is active, forgetting Phone B preserves
    //    TargetedConnect(Phone C) and its PendingFirstPair token.
    policy.begin_connect(t0 + Duration::from_secs(4), Some(phone_c), None, &stop);
    assert!(
        policy
            .begin_post_creds_handoff(t0 + Duration::from_secs(4), Some(phone_c), None, false)
            .is_ok()
    );
    let out_target_c = policy.on_forget_device(
        t0 + Duration::from_secs(5),
        Some(phone_b.into()),
        Some(cid_b.into()),
        None,
        2,
        ForgetSessionRelation::UnrelatedActive,
    );
    assert_eq!(
        out_target_c,
        ForgetPolicyOutcome {
            teardown_session: false,
            teardown_transport: false,
        }
    );
    assert_eq!(
        policy.active_connect_target_bt_mac().as_deref(),
        Some(phone_c)
    );
    assert!(policy.is_pair_setup_allowed());
    assert!(!policy.is_user_disconnected());
}

#[test]
fn forget_idle_preserves_unrelated_targeted_connect_and_cancels_matching_target() {
    let stop = AtomicBool::new(false);
    let policy = ConnectionPolicy::new(false);
    let t0 = Instant::now();
    let phone_a = "02:AA:BB:CC:DD:01";
    let phone_b = "02:AA:BB:CC:DD:02";
    let cid_a = "11111111-1111-4111-8111-111111111111";
    let cid_b = "22222222-2222-4222-8222-222222222222";

    // TargetedConnect(Phone A) with active PendingFirstPair + BT call state.
    policy.begin_connect(t0, Some(phone_a), Some(cid_a), &stop);
    assert!(
        policy
            .begin_post_creds_handoff(t0, Some(phone_a), Some(cid_a), false)
            .is_ok()
    );
    let _ = policy.set_bt_call_active(true);

    // 1) Forgetting unrelated Phone B preserves TargetedConnect(Phone A), handoff auth, and call.
    let out_b = policy.on_forget_device(
        t0 + Duration::from_secs(1),
        Some(phone_b.into()),
        Some(cid_b.into()),
        None,
        1,
        ForgetSessionRelation::Idle,
    );
    assert_eq!(
        out_b,
        ForgetPolicyOutcome {
            teardown_session: false,
            teardown_transport: false,
        }
    );
    assert_eq!(
        policy.active_connect_target_bt_mac().as_deref(),
        Some(phone_a)
    );
    assert!(policy.is_pair_setup_allowed());
    assert!(policy.is_bt_call_active());
    assert!(!policy.is_user_disconnected());
    assert!(!policy.on_device_connected(Some(phone_b), t0 + Duration::from_secs(2), false));

    // 2) Forgetting target Phone A itself cancels TargetedConnect, clears handoff/call, and
    //    requests transport teardown (entering UserDisconnected while remaining_controllers > 0).
    let out_a = policy.on_forget_device(
        t0 + Duration::from_secs(3),
        Some(phone_a.into()),
        Some(cid_a.into()),
        None,
        1,
        ForgetSessionRelation::Idle,
    );
    assert_eq!(
        out_a,
        ForgetPolicyOutcome {
            teardown_session: false,
            teardown_transport: true,
        }
    );
    assert_eq!(policy.active_connect_target_bt_mac(), None);
    assert!(!policy.is_pair_setup_allowed());
    assert!(!policy.is_bt_call_active());
    assert!(policy.is_user_disconnected());
}

#[test]
fn forget_matches_active_session_arms_disconnect_and_clears_zero_controller_hold() {
    let policy = ConnectionPolicy::new(true);
    let t0 = Instant::now();
    let phone_a = "02:AA:BB:CC:DD:01";
    let cid_a = "11111111-1111-4111-8111-111111111111";
    let ip_a: IpAddr = "198.51.100.41".parse().unwrap();

    // 1) Active session matches forgotten peer with another controller remaining -> UserDisconnected.
    let out_rem = policy.on_forget_device(
        t0,
        Some(phone_a.into()),
        Some(cid_a.into()),
        Some(ip_a),
        1,
        ForgetSessionRelation::MatchesActive,
    );
    assert_eq!(
        out_rem,
        ForgetPolicyOutcome {
            teardown_session: true,
            teardown_transport: true,
        }
    );
    assert!(policy.take_disconnect_cmd_active());
    assert!(policy.is_user_disconnected());
    assert!(policy.is_peer_ip_suppressed(ip_a));

    // 2) Active session matches last remaining controller -> HoldMode::Open (no stale hold).
    let out_zero = policy.on_forget_device(
        t0 + Duration::from_secs(1),
        Some(phone_a.into()),
        Some(cid_a.into()),
        Some(ip_a),
        0,
        ForgetSessionRelation::MatchesActive,
    );
    assert_eq!(
        out_zero,
        ForgetPolicyOutcome {
            teardown_session: true,
            teardown_transport: true,
        }
    );
    assert!(policy.take_disconnect_cmd_active());
    assert!(!policy.is_user_disconnected());
}
