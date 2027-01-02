// SPDX-License-Identifier: GPL-3.0-or-later
//! Scoped `ForgetDevice` session-preservation and targeted-connect regression tests.

use super::make_test_state_with;
use crate::ipc::ContinuityCommand;
use crate::session::SharedRuntimeState;
use cprx_hap::store::PairingStore;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

const CID_A: &str = "11111111-1111-4111-8111-111111111111";
const CID_B: &str = "22222222-2222-4222-8222-222222222222";
const CID_C: &str = "33333333-3333-4333-8333-333333333333";
const CID_D: &str = "44444444-4444-4444-8444-444444444444";
const MAC_A: &str = "AA:BB:CC:DD:EE:01";
const MAC_B: &str = "AA:BB:CC:DD:EE:02";
const MAC_C: &str = "AA:BB:CC:DD:EE:03";
const MAC_BT_ONLY: &str = "AA:BB:CC:DD:EE:99";

fn make_multi_peer_state(tag: &str) -> (PathBuf, Arc<SharedRuntimeState>, Arc<AtomicBool>) {
    make_test_state_with(tag, |dir, _cfg, store| {
        for (i, cid) in [CID_A, CID_B, CID_C, CID_D].iter().enumerate() {
            let pk = PairingStore::generate_fresh(dir.join(format!("k{i}.bin")))
                .unwrap()
                .public_key_bytes();
            store.upsert_controller((*cid).into(), pk).unwrap();
        }
        store.bind_unmapped_controller_mac(MAC_A, CID_A).unwrap();
        store.bind_unmapped_controller_mac(MAC_B, CID_B).unwrap();
        store.bind_unmapped_controller_mac(MAC_C, CID_C).unwrap();
        store.set_rfcomm_channel(MAC_A, 7).unwrap();
        store.set_rfcomm_channel(MAC_B, 9).unwrap();
        store.set_last_bt_mac(MAC_A).unwrap();
    })
}

fn activate_peer_a(st: &SharedRuntimeState, stop: &AtomicBool, ip_a: IpAddr) {
    st.mock_session_active.store(true, Ordering::Release);
    st.record_verified_session_peer(1, CID_A, ip_a);
    assert!(st.policy.on_session_live(1, stop));
    assert!(st.policy.is_wifi_priority());
    st.touch_carplay_incoming();
    assert!(st.cfg.run_dir.join("carplay-incoming").exists());
}

fn assert_peer_a_uninterrupted(st: &SharedRuntimeState, ip_a: IpAddr) {
    assert!(st.is_session_active());
    assert_eq!(st.disconnect_active_count.load(Ordering::Relaxed), 0);
    assert_eq!(st.mdns_goodbye_count.load(Ordering::Relaxed), 0);
    assert_eq!(st.ctrl_inviter_clear_count.load(Ordering::Relaxed), 0);
    assert_eq!(st.ctrl_inviter_pause_count.load(Ordering::Relaxed), 0);
    assert!(!st.policy.take_disconnect_cmd_active());
    assert!(!st.is_user_disconnected());
    assert!(st.policy.is_wifi_priority());
    assert!(st.cfg.run_dir.join("carplay-incoming").exists());
    assert!(!st.is_peer_ip_suppressed(ip_a));
    assert_eq!(
        st.active_session_peer().and_then(|p| p.bt_mac).as_deref(),
        Some(MAC_A)
    );
    let s = st.store.lock().unwrap();
    assert!(s.find_controller(CID_A).is_some());
    assert_eq!(s.last_bt_mac(), Some(MAC_A));
    assert_eq!(s.rfcomm_channel(MAC_A), Some(7));
}

#[test]
fn forget_unrelated_peer_by_mac_and_cid_preserves_active_session() {
    let ip_a: IpAddr = "198.51.100.10".parse().unwrap();
    let ip_b: IpAddr = "198.51.100.20".parse().unwrap();
    let (dir, st, stop) = make_multi_peer_state("forget-unrelated-mac-cid");
    activate_peer_a(&st, &stop, ip_a);

    // 1) Forget unrelated Peer B by lowercase bt_mac.
    st.handle_continuity_command(ContinuityCommand::ForgetDevice {
        bt_mac: Some(MAC_B.to_ascii_lowercase()),
        controller_id: None,
    });
    assert_peer_a_uninterrupted(&st, ip_a);
    assert!(st.store.lock().unwrap().find_controller(CID_B).is_none());
    assert!(
        st.policy
            .should_allow_verified_controller(CID_B, Some(MAC_B), ip_b)
            .is_err()
    );

    // 2) Forget unrelated mapped Peer C by uppercase controller_id only.
    st.handle_continuity_command(ContinuityCommand::ForgetDevice {
        bt_mac: None,
        controller_id: Some(CID_C.to_ascii_uppercase()),
    });
    assert_peer_a_uninterrupted(&st, ip_a);
    assert!(st.store.lock().unwrap().find_controller(CID_C).is_none());

    // 3) Forget unrelated unmapped Peer D by controller_id only.
    st.handle_continuity_command(ContinuityCommand::ForgetDevice {
        bt_mac: None,
        controller_id: Some(CID_D.into()),
    });
    assert_peer_a_uninterrupted(&st, ip_a);
    assert!(st.store.lock().unwrap().find_controller(CID_D).is_none());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn forget_unpaired_bt_mac_and_malformed_mac_preserve_sole_active_session() {
    let ip_a: IpAddr = "198.51.100.11".parse().unwrap();
    let (dir, st, stop) = make_test_state_with("forget-unrelated-bt-only", |dir, _cfg, store| {
        let pk_a = PairingStore::generate_fresh(dir.join("ka.bin"))
            .unwrap()
            .public_key_bytes();
        store.upsert_controller(CID_A.into(), pk_a).unwrap();
        store.bind_unmapped_controller_mac(MAC_A, CID_A).unwrap();
        store.set_rfcomm_channel(MAC_A, 7).unwrap();
        store.set_last_bt_mac(MAC_A).unwrap();
    });
    activate_peer_a(&st, &stop, ip_a);

    // 1) Forgetting an unpaired BT-only MAC while Peer A is the sole controller preserves Peer A.
    st.handle_continuity_command(ContinuityCommand::ForgetDevice {
        bt_mac: Some(MAC_BT_ONLY.into()),
        controller_id: None,
    });
    assert_peer_a_uninterrupted(&st, ip_a);
    assert_eq!(st.store.lock().unwrap().paired_count(), 1);

    // 2) Malformed bt_mac without controller_id is ignored safely while Peer A stays live.
    st.handle_continuity_command(ContinuityCommand::ForgetDevice {
        bt_mac: Some("not-a-mac".into()),
        controller_id: None,
    });
    assert_peer_a_uninterrupted(&st, ip_a);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn forget_active_peer_disconnects_and_preserves_remaining_peers() {
    let ip_a: IpAddr = "198.51.100.31".parse().unwrap();
    let (dir, st, stop) = make_test_state_with("forget-active-by-mac", |dir, _cfg, store| {
        let pk_a = PairingStore::generate_fresh(dir.join("ka.bin"))
            .unwrap()
            .public_key_bytes();
        let pk_b = PairingStore::generate_fresh(dir.join("kb.bin"))
            .unwrap()
            .public_key_bytes();
        store.upsert_controller(CID_A.into(), pk_a).unwrap();
        store.upsert_controller(CID_B.into(), pk_b).unwrap();
        store.bind_unmapped_controller_mac(MAC_A, CID_A).unwrap();
        store.bind_unmapped_controller_mac(MAC_B, CID_B).unwrap();
    });
    activate_peer_a(&st, &stop, ip_a);

    st.handle_continuity_command(ContinuityCommand::ForgetDevice {
        bt_mac: Some(MAC_A.to_ascii_lowercase()),
        controller_id: None,
    });
    assert!(!st.is_session_active());
    assert_eq!(st.disconnect_active_count.load(Ordering::Relaxed), 1);
    assert_eq!(st.mdns_goodbye_count.load(Ordering::Relaxed), 1);
    assert_eq!(st.ctrl_inviter_clear_count.load(Ordering::Relaxed), 1);
    assert_eq!(st.ctrl_inviter_pause_count.load(Ordering::Relaxed), 0);
    assert!(st.policy.take_disconnect_cmd_active());
    assert!(st.is_user_disconnected());
    assert!(!st.policy.is_wifi_priority());
    assert!(!st.cfg.run_dir.join("carplay-incoming").exists());
    assert!(st.is_peer_ip_suppressed(ip_a));
    assert!(st.store.lock().unwrap().find_controller(CID_A).is_none());
    assert!(st.store.lock().unwrap().find_controller(CID_B).is_some());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn forget_last_active_peer_by_case_insensitive_cid_pauses_inviter_and_opens_hold() {
    let ip_a: IpAddr = "198.51.100.32".parse().unwrap();
    let (dir, st, stop) = make_test_state_with("forget-last-active", |dir, _cfg, store| {
        let pk_a = PairingStore::generate_fresh(dir.join("ka.bin"))
            .unwrap()
            .public_key_bytes();
        store.upsert_controller(CID_A.into(), pk_a).unwrap();
        store.bind_unmapped_controller_mac(MAC_A, CID_A).unwrap();
    });
    activate_peer_a(&st, &stop, ip_a);

    st.handle_continuity_command(ContinuityCommand::ForgetDevice {
        bt_mac: None,
        controller_id: Some(CID_A.to_ascii_uppercase()),
    });
    assert!(!st.is_session_active());
    assert_eq!(st.disconnect_active_count.load(Ordering::Relaxed), 1);
    assert_eq!(st.mdns_goodbye_count.load(Ordering::Relaxed), 1);
    assert_eq!(st.ctrl_inviter_clear_count.load(Ordering::Relaxed), 1);
    assert_eq!(st.ctrl_inviter_pause_count.load(Ordering::Relaxed), 1);
    assert!(st.policy.take_disconnect_cmd_active());
    assert!(!st.is_user_disconnected());
    assert!(!st.policy.is_wifi_priority());
    assert!(!st.cfg.run_dir.join("carplay-incoming").exists());
    assert!(st.is_peer_ip_suppressed(ip_a));
    assert_eq!(st.store.lock().unwrap().paired_count(), 0);
    assert!(!st.is_pair_setup_allowed());
    assert!(!st.can_advertise_mdns());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn forget_unqualified_while_active_fails_safe_and_disconnects() {
    let ip_a: IpAddr = "198.51.100.33".parse().unwrap();
    let (dir, st, stop) = make_multi_peer_state("forget-unqualified-active");
    activate_peer_a(&st, &stop, ip_a);

    st.handle_continuity_command(ContinuityCommand::ForgetDevice {
        bt_mac: None,
        controller_id: None,
    });
    assert!(!st.is_session_active());
    assert_eq!(st.disconnect_active_count.load(Ordering::Relaxed), 1);
    assert_eq!(st.mdns_goodbye_count.load(Ordering::Relaxed), 1);
    assert!(st.policy.take_disconnect_cmd_active());
    assert!(!st.policy.is_wifi_priority());
    assert!(!st.cfg.run_dir.join("carplay-incoming").exists());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn forget_idle_targeted_connect_preserves_unrelated_target_and_cancels_self() {
    let (dir, st, _stop) = make_multi_peer_state("forget-idle-targeted");
    let incoming_path = st.cfg.run_dir.join("carplay-incoming");

    st.begin_targeted_connect(MAC_A, Some(CID_A));
    assert!(st.begin_post_creds_handoff(Some(MAC_A.into())).is_paired());
    st.on_bt_bootstrap_complete(false);
    st.touch_carplay_incoming();
    st.enter_wifi_coex_off("targeted_connect_test");
    assert!(st.policy.is_wifi_priority());
    assert!(st.is_pair_setup_allowed());

    // 1) Forgetting unrelated Peer B preserves TargetedConnect(Peer A) and transport state.
    st.handle_continuity_command(ContinuityCommand::ForgetDevice {
        bt_mac: Some(MAC_B.into()),
        controller_id: None,
    });
    assert_eq!(st.active_connect_target_bt_mac().as_deref(), Some(MAC_A));
    assert!(st.is_pair_setup_allowed());
    assert!(!st.is_user_disconnected());
    assert!(st.policy.is_wifi_priority());
    assert!(incoming_path.exists());
    assert_eq!(st.mdns_goodbye_count.load(Ordering::Relaxed), 0);
    assert_eq!(st.ctrl_inviter_clear_count.load(Ordering::Relaxed), 0);
    assert!(st.store.lock().unwrap().find_controller(CID_B).is_none());

    // 2) Forgetting target Peer A cancels TargetedConnect and tears down idle transport.
    st.handle_continuity_command(ContinuityCommand::ForgetDevice {
        bt_mac: Some(MAC_A.into()),
        controller_id: None,
    });
    assert_eq!(st.active_connect_target_bt_mac(), None);
    assert!(!st.is_pair_setup_allowed());
    assert!(st.is_user_disconnected());
    assert!(!st.policy.is_wifi_priority());
    assert!(!incoming_path.exists());
    assert_eq!(st.mdns_goodbye_count.load(Ordering::Relaxed), 1);
    assert_eq!(st.ctrl_inviter_clear_count.load(Ordering::Relaxed), 1);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn forget_targeted_peer_while_different_peer_active_cancels_target_only() {
    let ip_a: IpAddr = "198.51.100.41".parse().unwrap();
    let (dir, st, stop) = make_multi_peer_state("forget-target-while-other-active");
    activate_peer_a(&st, &stop, ip_a);
    st.begin_targeted_connect(MAC_C, Some(CID_C));
    assert_eq!(st.active_connect_target_bt_mac().as_deref(), Some(MAC_C));

    st.handle_continuity_command(ContinuityCommand::ForgetDevice {
        bt_mac: Some(MAC_C.into()),
        controller_id: None,
    });
    assert_peer_a_uninterrupted(&st, ip_a);
    assert_eq!(st.active_connect_target_bt_mac(), None);
    assert!(st.store.lock().unwrap().find_controller(CID_C).is_none());

    let _ = std::fs::remove_dir_all(&dir);
}
