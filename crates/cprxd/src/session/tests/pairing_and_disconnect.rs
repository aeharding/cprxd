// SPDX-License-Identifier: GPL-3.0-or-later
//! Pairing-mode hold, explicit disconnect suppression, unified PairingStore migration, and ForgetDevice tests.

use super::{make_test_state, make_test_state_with};
use crate::ipc::{ContinuityCommand, ContinuityEvent};
use crate::log;
use crate::session::{DaemonRtspCallbacks, SharedRuntimeState};
use cprx_hap::store::PairingStore;
use cprx_rtsp::carplay_ctrl::CarPlayCtrlInviter;
use cprx_rtsp::mdns::CarPlayCtrlPeer;
use cprx_rtsp::server::{DisableBluetoothAction, RtspCallbacks};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::thread;
use std::time::Duration;

fn spawn_mock_ctrl_http_listener(stop: Arc<AtomicBool>) -> (u16, Arc<AtomicU32>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let hits = Arc::new(AtomicU32::new(0));
    let hits_t = Arc::clone(&hits);
    thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    hits_t.fetch_add(1, Ordering::SeqCst);
                    let mut b = [0u8; 256];
                    let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
                    let _ = s.read(&mut b);
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                }
                Err(_) => thread::sleep(Duration::from_millis(10)),
            }
        }
    });
    (port, hits)
}

fn spawn_test_rtsp_server(st: &Arc<SharedRuntimeState>, stop: &Arc<AtomicBool>) -> u16 {
    let rtsp_cb = Arc::new(DaemonRtspCallbacks {
        state: Arc::clone(st),
    });
    let port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    cprx_rtsp::server::spawn_rtsp_server(
        port,
        0,
        Arc::clone(&st.store),
        None,
        rtsp_cb as Arc<dyn RtspCallbacks>,
        st.session_ctl.clone(),
        Arc::clone(stop),
    )
    .unwrap();
    port
}

fn assert_rtsp_options_refused(port: u16, msg: &str) {
    let mut peer = TcpStream::connect(("127.0.0.1", port)).unwrap();
    peer.set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let _ = peer.write_all(b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n");
    let mut buf = [0u8; 64];
    let closed = matches!(peer.read(&mut buf), Ok(0) | Err(_));
    assert!(closed, "{msg}");
}

fn assert_rtsp_options_ok(port: u16, msg: &str) {
    let mut peer = TcpStream::connect(("127.0.0.1", port)).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    peer.write_all(b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n")
        .unwrap();
    let mut buf = [0u8; 64];
    let n = peer.read(&mut buf).unwrap();
    assert!(
        std::str::from_utf8(&buf[..n])
            .unwrap_or("")
            .starts_with("RTSP/1.0 200 OK"),
        "{msg}"
    );
}

#[test]
fn explicit_disconnect_suppresses_indefinitely_until_connect_session_while_pairing_stays_bounded() {
    let (dir, st, _stop) = make_test_state("disc-bounds");

    // 1) Standalone explicit DisconnectSession arms indefinite user_disconnected suppression
    assert!(!st.is_mdns_autoconnect_suppressed());
    st.handle_continuity_command(ContinuityCommand::DisconnectSession {
        clear_bt_last: false,
        bt_mac: Some("02:11:22:33:44:99".into()),
    });
    assert!(st.is_user_disconnected());
    assert!(st.is_mdns_autoconnect_suppressed());

    // Opening and canceling SetPairingMode afterward MUST NOT drop user_disconnected!
    st.set_pairing_mode_for(true, Duration::from_secs(60));
    assert!(st.is_mdns_autoconnect_suppressed());
    st.handle_continuity_command(ContinuityCommand::SetPairingMode { active: false });
    assert!(st.is_user_disconnected());
    assert!(st.is_mdns_autoconnect_suppressed());

    // Explicit ConnectSession clears user_disconnected immediately!
    st.handle_continuity_command(ContinuityCommand::ConnectSession {
        bt_mac: Some("02:11:22:33:44:99".into()),
    });
    assert!(!st.is_user_disconnected());
    assert!(!st.is_mdns_autoconnect_suppressed());

    // 2) Pair New Phone sequence: SetPairingMode(true) -> DisconnectSession -> SetPairingMode(false)
    //    MUST stay a bounded pairing hold and clear cleanly when pairing exits!
    st.set_pairing_mode_for(true, Duration::from_secs(60));
    st.handle_continuity_command(ContinuityCommand::DisconnectSession {
        clear_bt_last: false,
        bt_mac: Some("02:11:22:33:44:99".into()),
    });
    assert!(!st.is_user_disconnected());
    assert!(st.is_mdns_autoconnect_suppressed());
    st.handle_continuity_command(ContinuityCommand::SetPairingMode { active: false });
    assert!(!st.is_mdns_autoconnect_suppressed());

    // 3) Clear via fresh WifiCredentialsSent helper
    st.handle_continuity_command(ContinuityCommand::DisconnectSession {
        clear_bt_last: false,
        bt_mac: None,
    });
    assert!(st.is_user_disconnected());
    st.clear_mdns_autoconnect_suppression();
    assert!(!st.is_mdns_autoconnect_suppressed());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn set_pairing_mode_suppresses_rtsp_tcp_reconnect_expires_on_timeout_and_logs() {
    let (dir, st, stop) = make_test_state("pair-hold");
    let rtsp_cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };
    assert!(!rtsp_cb.should_suppress_incoming_session());
    let free_port = spawn_test_rtsp_server(&st, &stop);

    // 1) Simulate live Wi-Fi priority, then enter SetPairingMode(true) with short 120 ms timeout
    assert!(st.policy.enter_coex_session_live_for_test(&stop));
    st.set_pairing_mode_for(true, Duration::from_millis(120));

    assert!(st.is_mdns_autoconnect_suppressed());
    assert!(rtsp_cb.should_suppress_incoming_session());
    let evs = st.continuity_out.drain_all();
    assert!(evs.contains(&ContinuityEvent::RadioPriority {
        wifi_priority: false
    }));

    // 2) Real TCP reconnect to RTSP port MUST be dropped immediately while pairing_mode=true
    assert_rtsp_options_refused(
        free_port,
        "incoming RTSP TCP MUST be refused during pairing_mode=true",
    );

    let diag = log::snapshot_diag(0, 0);
    assert!(
        diag.lines.iter().any(
            |l| l.contains("pairing_mode=true: suppressing CarPlay auto-reconnect source=rtsp")
        ),
        "expected RTSP suppression marker in flight recorder: {:?}",
        diag.lines
    );

    // 3) After bounded pairing timeout expires, suppression MUST clear and OPTIONS returns 200 OK
    thread::sleep(Duration::from_millis(150));
    assert!(!st.is_mdns_autoconnect_suppressed());
    assert!(!rtsp_cb.should_suppress_incoming_session());
    assert_rtsp_options_ok(
        free_port,
        "RTSP server MUST accept connections again after pairing timeout expires",
    );

    stop.store(true, Ordering::SeqCst);
    st.signal_shutdown_wakes();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn explicit_disconnect_refuses_rtsp_and_clears_ctrl_inviter_until_connect_session() {
    let (dir, st, stop) = make_test_state("disc-e2e");
    let (ctrl_port, invite_hits) = spawn_mock_ctrl_http_listener(Arc::clone(&stop));

    let st_sup = Arc::clone(&st);
    let inviter = CarPlayCtrlInviter::spawn(
        [2, 0x11, 0x22, 0x33, 0x44, 0x56],
        0,
        st.session_ctl.clone(),
        Arc::clone(&stop),
        move || st_sup.is_mdns_autoconnect_suppressed(),
        |_| {},
    );
    st.set_ctrl_inviter(inviter.clone());
    let rtsp_port = spawn_test_rtsp_server(&st, &stop);

    let peer = CarPlayCtrlPeer {
        instance: "BenchSE._carplay-ctrl._tcp.local".into(),
        bt_id: None,
        port: ctrl_port,
        addrs: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    };

    // 1) Explicit DisconnectSession wipes cached peers and suppresses BOTH RTSP and Inviter.
    inviter.pause_for(Duration::from_millis(50));
    inviter.on_peer(peer.clone());
    st.handle_continuity_command(ContinuityCommand::DisconnectSession {
        clear_bt_last: false,
        bt_mac: Some("02:11:22:33:44:99".into()),
    });
    thread::sleep(Duration::from_millis(120));
    assert_eq!(
        invite_hits.load(Ordering::SeqCst),
        0,
        "CarPlayCtrlInviter must not invite cached peer after DisconnectSession"
    );
    inviter.on_peer(peer.clone());
    thread::sleep(Duration::from_millis(150));
    assert_eq!(
        invite_hits.load(Ordering::SeqCst),
        0,
        "CarPlayCtrlInviter must stay suppressed while user_disconnected=true"
    );
    st.handle_continuity_command(ContinuityCommand::DisconnectSession {
        clear_bt_last: false,
        bt_mac: Some("02:11:22:33:44:99".into()),
    });

    assert_rtsp_options_refused(
        rtsp_port,
        "RTSP must refuse reconnect while user_disconnected",
    );
    let diag = log::snapshot_diag(0, 0);
    assert!(
        diag.lines
            .iter()
            .any(|l| l.contains("user_disconnected=true: suppressing CarPlay auto-reconnect")),
        "expected user_disconnected suppression marker in flight recorder: {:?}",
        diag.lines
    );

    // 2) ConnectSession clears suppression without firing stale pre-disconnect cache;
    //    RTSP returns 200 OK & new peer discovery invites immediately after probe closes!
    st.handle_continuity_command(ContinuityCommand::ConnectSession { bt_mac: None });
    thread::sleep(Duration::from_millis(120));
    assert_eq!(
        invite_hits.load(Ordering::SeqCst),
        0,
        "stale pre-disconnect peer must have been cleared by DisconnectSession"
    );
    assert_rtsp_options_ok(rtsp_port, "RTSP must accept OPTIONS after ConnectSession");

    inviter.on_peer(peer);
    for _ in 0..40 {
        if invite_hits.load(Ordering::SeqCst) > 0 {
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    assert!(
        invite_hits.load(Ordering::SeqCst) > 0,
        "CarPlayCtrlInviter must invite again after ConnectSession"
    );

    stop.store(true, Ordering::SeqCst);
    st.signal_shutdown_wakes();
    let _ = std::fs::remove_dir_all(&dir);
}

fn assert_pair_verify_mapping_and_multi_phone_forget(
    st: &Arc<SharedRuntimeState>,
    homekit_path: &std::path::Path,
    cid_a: &str,
    cid_b: &str,
    mac_a: &str,
    mac_b: &str,
) {
    let rtsp_cb = DaemonRtspCallbacks {
        state: Arc::clone(st),
    };
    let ip_a: IpAddr = "198.51.100.10".parse().unwrap();
    let ip_b: IpAddr = "198.51.100.20".parse().unwrap();
    rtsp_cb.on_verified_session_peer(1, cid_a, ip_a);
    rtsp_cb.on_pair_verify_ok(1, cid_a, ip_a);
    assert_eq!(
        rtsp_cb.on_disable_bluetooth(1, Some(cid_a), ip_a, mac_a),
        DisableBluetoothAction::Continue
    );
    rtsp_cb.on_verified_session_peer(2, cid_b, ip_b);
    rtsp_cb.on_pair_verify_ok(2, cid_b, ip_b);
    assert_eq!(
        rtsp_cb.on_disable_bluetooth(2, Some(cid_b), ip_b, mac_b),
        DisableBluetoothAction::Continue
    );
    assert!(
        !homekit_path
            .parent()
            .unwrap()
            .join("bt-controller-map.txt")
            .exists()
    );
    let reloaded_1 = PairingStore::load_existing(homekit_path).unwrap();
    assert_eq!(reloaded_1.controller_for_mac(mac_a), Some(cid_a));
    assert_eq!(reloaded_1.controller_for_mac(mac_b), Some(cid_b));

    // Direct Wi-Fi reconnect from Phone A without fresh BT ACL must NOT overwrite Phone B's mapping!
    st.store.lock().unwrap().set_last_bt_mac(mac_b).unwrap();
    rtsp_cb.on_verified_session_peer(3, cid_a, ip_a);
    rtsp_cb.on_pair_verify_ok(3, cid_a, ip_a);
    let reloaded_2 = PairingStore::load_existing(homekit_path).unwrap();
    assert_eq!(reloaded_2.controller_for_mac(mac_a), Some(cid_a));
    assert_eq!(reloaded_2.controller_for_mac(mac_b), Some(cid_b));

    // ForgetDevice(Phone A) prunes ONLY Phone A atomically, keeps Phone B intact across reload.
    st.handle_continuity_command(ContinuityCommand::ForgetDevice {
        bt_mac: Some(mac_a.to_ascii_lowercase()),
        controller_id: None,
    });
    assert_eq!(st.store.lock().unwrap().paired_count(), 1);
    assert!(st.store.lock().unwrap().find_controller(cid_a).is_none());
    assert!(st.store.lock().unwrap().find_controller(cid_b).is_some());
    assert!(st.is_user_disconnected());
    let reloaded_a = PairingStore::load_existing(homekit_path).unwrap();
    assert_eq!(reloaded_a.controller_for_mac(mac_a), None);
    assert_eq!(reloaded_a.controller_for_mac(mac_b), Some(cid_b));
}

#[test]
fn forget_device_prunes_hap_controller_via_unified_store_and_single_controller_fallback() {
    let cid_a = "11111111-1111-4111-8111-111111111111";
    let cid_b = "22222222-2222-4222-8222-222222222222";
    let mac_a = "AA:BB:CC:DD:EE:01";
    let mac_b = "AA:BB:CC:DD:EE:02";
    let mac_unpaired = "AA:BB:CC:DD:EE:99";
    let mut pk_a_saved = [0u8; 32];

    let (dir, st, _stop) = make_test_state_with("forget-hap-map", |dir, _cfg, store| {
        let pk_a = PairingStore::generate_fresh(dir.join("ka.bin"))
            .unwrap()
            .public_key_bytes();
        let pk_b = PairingStore::generate_fresh(dir.join("kb.bin"))
            .unwrap()
            .public_key_bytes();
        pk_a_saved = pk_a;
        store.upsert_controller(cid_a.into(), pk_a).unwrap();
        store.upsert_controller(cid_b.into(), pk_b).unwrap();
    });
    let homekit_path = st.cfg.homekit_path.clone();
    let rtsp_cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };

    assert_pair_verify_mapping_and_multi_phone_forget(
        &st,
        &homekit_path,
        cid_a,
        cid_b,
        mac_a,
        mac_b,
    );

    // Forgetting an unrelated BT-only phone must NOT wipe Phone B's HAP key!
    st.handle_continuity_command(ContinuityCommand::ForgetDevice {
        bt_mac: Some(mac_unpaired.into()),
        controller_id: None,
    });
    assert_eq!(st.store.lock().unwrap().paired_count(), 1);
    assert!(st.store.lock().unwrap().find_controller(cid_b).is_some());

    // Forgetting Phone B removes last HAP controller and clears user_disconnected!
    st.handle_continuity_command(ContinuityCommand::ForgetDevice {
        bt_mac: Some(mac_b.into()),
        controller_id: None,
    });
    assert_eq!(st.store.lock().unwrap().paired_count(), 0);
    assert!(!st.is_user_disconnected());
    assert!(!st.is_mdns_autoconnect_suppressed());

    // Legacy pre-map single-controller fallback: 1 controller with zero MAC mapping.
    st.store
        .lock()
        .unwrap()
        .upsert_controller(cid_a.into(), pk_a_saved)
        .unwrap();
    st.handle_continuity_command(ContinuityCommand::ForgetDevice {
        bt_mac: Some(mac_a.into()),
        controller_id: None,
    });
    assert_eq!(st.store.lock().unwrap().paired_count(), 0);
    assert!(!st.is_user_disconnected());
    assert!(!st.is_mdns_autoconnect_suppressed());
    assert_eq!(
        PairingStore::load_existing(&homekit_path)
            .unwrap()
            .paired_count(),
        0
    );

    // ClearPairings wipes controllers, BT peer mappings, and last_bt_mac atomically.
    let ip_a: IpAddr = "198.51.100.10".parse().unwrap();
    st.store
        .lock()
        .unwrap()
        .upsert_controller(cid_a.into(), pk_a_saved)
        .unwrap();
    rtsp_cb.on_verified_session_peer(4, cid_a, ip_a);
    assert_eq!(
        rtsp_cb.on_disable_bluetooth(4, Some(cid_a), ip_a, mac_a),
        DisableBluetoothAction::Continue
    );
    st.handle_continuity_command(ContinuityCommand::ClearPairings);
    assert_eq!(st.lookup_controller_for_mac(mac_a), None);
    assert_eq!(st.lookup_mac_for_controller(cid_a), None);
    assert_eq!(st.store.lock().unwrap().paired_count(), 0);
    let after_clear = PairingStore::load_existing(&homekit_path).unwrap();
    assert_eq!(after_clear.paired_count(), 0);
    assert!(after_clear.bt_peers().is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unified_store_serves_lookups_in_memory_and_syncs_mutations() {
    let cid_a = "11111111-1111-4111-8111-111111111111";
    let cid_b = "22222222-2222-4222-8222-222222222222";
    let mac_a = "AA:BB:CC:DD:EE:01";
    let mac_b = "AA:BB:CC:DD:EE:02";

    let (dir, st, _stop) = make_test_state_with("bt-map-cache", |dir, _cfg, store| {
        let pk_a = PairingStore::generate_fresh(dir.join("ka.bin"))
            .unwrap()
            .public_key_bytes();
        let pk_b = PairingStore::generate_fresh(dir.join("kb.bin"))
            .unwrap()
            .public_key_bytes();
        store.upsert_controller(cid_a.into(), pk_a).unwrap();
        store.upsert_controller(cid_b.into(), pk_b).unwrap();
        store.bind_unmapped_controller_mac(mac_a, cid_a).unwrap();
        store.set_last_bt_mac(mac_a).unwrap();
        store.set_rfcomm_channel(mac_a, 19).unwrap();
    });
    let homekit_path = st.cfg.homekit_path.clone();

    // 1) Lookups are pure in-memory (0 disk I/O even if homekit.bin is temporarily absent).
    let backup = std::fs::read(&homekit_path).unwrap();
    std::fs::remove_file(&homekit_path).unwrap();
    assert_eq!(st.lookup_controller_for_mac(mac_a).as_deref(), Some(cid_a));
    assert_eq!(st.lookup_mac_for_controller(cid_a).as_deref(), Some(mac_a));
    assert_eq!(st.lookup_controller_for_mac(mac_b), None);
    std::fs::write(&homekit_path, &backup).unwrap();

    // 2) Authoritative disableBluetooth updates BOTH in-memory store and disk atomically.
    let ip_b: IpAddr = "198.51.100.20".parse().unwrap();
    let rtsp_cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };
    rtsp_cb.on_verified_session_peer(1, cid_b, ip_b);
    assert_eq!(
        rtsp_cb.on_disable_bluetooth(1, Some(cid_b), ip_b, mac_b),
        DisableBluetoothAction::Continue
    );
    assert_eq!(st.lookup_controller_for_mac(mac_a).as_deref(), Some(cid_a));
    assert_eq!(st.lookup_controller_for_mac(mac_b).as_deref(), Some(cid_b));
    let persisted = PairingStore::load_existing(&homekit_path).unwrap();
    assert_eq!(persisted.controller_for_mac(mac_a), Some(cid_a));
    assert_eq!(persisted.controller_for_mac(mac_b), Some(cid_b));
    assert_eq!(persisted.rfcomm_channel(mac_a), Some(19));

    // 3) ForgetDevice mutates BOTH in-memory store and disk atomically.
    st.handle_continuity_command(ContinuityCommand::ForgetDevice {
        bt_mac: Some(mac_a.into()),
        controller_id: None,
    });
    assert_eq!(st.lookup_controller_for_mac(mac_a), None);
    assert_eq!(st.lookup_controller_for_mac(mac_b).as_deref(), Some(cid_b));
    let after_forget = PairingStore::load_existing(&homekit_path).unwrap();
    assert_eq!(after_forget.controller_for_mac(mac_a), None);
    assert_eq!(after_forget.controller_for_mac(mac_b), Some(cid_b));
    assert_eq!(after_forget.rfcomm_channel(mac_a), None);

    // 4) ClearPairings clears all peers and controllers atomically.
    st.handle_continuity_command(ContinuityCommand::ClearPairings);
    assert_eq!(st.lookup_controller_for_mac(mac_b), None);
    let after_clear = PairingStore::load_existing(&homekit_path).unwrap();
    assert_eq!(after_clear.paired_count(), 0);
    assert!(after_clear.bt_peers().is_empty());

    let _ = std::fs::remove_dir_all(&dir);
}

fn assert_suspended_runtime_suppression(
    st: &Arc<SharedRuntimeState>,
    dir: &std::path::Path,
    mac_a: &str,
    rtsp_port: u16,
    inviter: &CarPlayCtrlInviter,
    peer: &CarPlayCtrlPeer,
    invite_hits: &AtomicU32,
) {
    assert!(st.is_suspended());
    assert!(!st.is_user_disconnected());
    assert!(st.is_mdns_autoconnect_suppressed());
    assert!(!st.can_advertise_mdns());
    assert!(!dir.join("carplay-incoming").exists());
    assert_eq!(st.mdns_goodbye_count.load(Ordering::Relaxed), 1);
    assert_eq!(st.ctrl_inviter_clear_count.load(Ordering::Relaxed), 1);
    assert_eq!(st.disconnect_active_count.load(Ordering::Relaxed), 1);
    let evs = st.continuity_out.drain_all();
    assert!(evs.contains(&ContinuityEvent::RadioPriority {
        wifi_priority: false
    }));

    // PairingStore + BT peer hints MUST stay completely intact across suspend.
    {
        let store = st.store.lock().unwrap();
        assert_eq!(store.paired_count(), 1);
        assert_eq!(store.last_bt_mac(), Some(mac_a));
        assert_eq!(store.rfcomm_channel(mac_a), Some(19));
    }

    // Duplicate SetSuspended(true) is idempotent; ConnectSession & SetPairingMode(true) ignored.
    st.handle_continuity_command(ContinuityCommand::SetSuspended { suspended: true });
    assert_eq!(st.mdns_goodbye_count.load(Ordering::Relaxed), 1);
    assert_eq!(st.disconnect_active_count.load(Ordering::Relaxed), 1);
    st.handle_continuity_command(ContinuityCommand::ConnectSession {
        bt_mac: Some(mac_a.into()),
    });
    st.handle_continuity_command(ContinuityCommand::SetPairingMode { active: true });
    assert!(st.is_suspended());
    assert!(!st.policy.is_bt_pairing());

    // Racing BT WifiCredentialsSent while suspended is rejected and cancels RFCOMM hold.
    let before_cancel = st.bt_rfcomm_hold_cancel_count.load(Ordering::Relaxed);
    assert_eq!(
        st.on_bt_wifi_credentials_sent(mac_a),
        crate::session::PostCredsHandoffOutcome::Suspended
    );
    assert_eq!(
        st.bt_rfcomm_hold_cancel_count.load(Ordering::Relaxed),
        before_cancel + 1
    );
    assert!(!dir.join("carplay-incoming").exists());

    // Real RTSP TCP and CarPlayCtrlInviter are suppressed while suspended.
    inviter.on_peer(peer.clone());
    assert_rtsp_options_refused(rtsp_port, "RTSP must refuse reconnect while suspended");
    assert_eq!(invite_hits.load(Ordering::SeqCst), 0);
    let diag = log::snapshot_diag(0, 0);
    assert!(
        diag.lines
            .iter()
            .any(|l| l.contains("suspended=true: suppressing CarPlay auto-reconnect source=rtsp")),
        "expected SUSPEND_SUPPRESS marker in flight recorder: {:?}",
        diag.lines
    );
}

#[test]
fn set_suspended_tears_down_rtsp_and_inviter_preserves_store_and_respects_user_disconnect() {
    let cid_a = "11111111-1111-4111-8111-111111111111";
    let mac_a = "02:AA:BB:CC:DD:01";
    let (dir, st, stop) = make_test_state_with("set-suspended-e2e", |dir, _cfg, store| {
        let pk_a = PairingStore::generate_fresh(dir.join("ka.bin"))
            .unwrap()
            .public_key_bytes();
        store.upsert_controller(cid_a.into(), pk_a).unwrap();
        store.bind_unmapped_controller_mac(mac_a, cid_a).unwrap();
        store.set_last_bt_mac(mac_a).unwrap();
        store.set_rfcomm_channel(mac_a, 19).unwrap();
    });

    let (ctrl_port, invite_hits) = spawn_mock_ctrl_http_listener(Arc::clone(&stop));
    let st_sup = Arc::clone(&st);
    let inviter = CarPlayCtrlInviter::spawn(
        [2, 0x11, 0x22, 0x33, 0x44, 0x57],
        0,
        st.session_ctl.clone(),
        Arc::clone(&stop),
        move || st_sup.should_suppress_ctrl_invite(),
        |_| {},
    );
    st.set_ctrl_inviter(inviter.clone());
    let rtsp_port = spawn_test_rtsp_server(&st, &stop);

    let peer = CarPlayCtrlPeer {
        instance: "PhoneA._carplay-ctrl._tcp.local".into(),
        bt_id: Some(mac_a.into()),
        port: ctrl_port,
        addrs: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    };

    assert!(st.policy.enter_coex_session_live_for_test(&stop));
    st.touch_carplay_incoming();
    assert!(dir.join("carplay-incoming").exists());
    inviter.pause_for(Duration::from_millis(50));
    inviter.on_peer(peer.clone());

    // 1) SetSuspended(true): tears down discovery, restores coex, preserves PairingStore.
    st.handle_continuity_command(ContinuityCommand::SetSuspended { suspended: true });
    assert_suspended_runtime_suppression(
        &st,
        &dir,
        mac_a,
        rtsp_port,
        &inviter,
        &peer,
        &invite_hits,
    );

    // 2) SetSuspended(false): resumes auto-connect, boosts mDNS, accepts RTSP, invites peer!
    let boosts_before = st.mdns_boost_count.load(Ordering::Relaxed);
    st.handle_continuity_command(ContinuityCommand::SetSuspended { suspended: false });
    assert!(!st.is_suspended());
    assert!(!st.is_user_disconnected());
    assert!(!st.is_mdns_autoconnect_suppressed());
    assert!(st.can_advertise_mdns());
    assert_eq!(
        st.mdns_boost_count.load(Ordering::Relaxed),
        boosts_before + 1
    );
    assert_rtsp_options_ok(rtsp_port, "RTSP must accept OPTIONS after resume");

    inviter.on_peer(peer);
    for _ in 0..40 {
        if invite_hits.load(Ordering::SeqCst) > 0 {
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    assert!(
        invite_hits.load(Ordering::SeqCst) > 0,
        "CarPlayCtrlInviter must resume inviting after SetSuspended(false)"
    );

    // 3) Pre-existing explicit DisconnectSession MUST be respected across SetSuspended(true -> false)!
    st.handle_continuity_command(ContinuityCommand::DisconnectSession {
        clear_bt_last: false,
        bt_mac: Some(mac_a.into()),
    });
    assert!(st.is_user_disconnected());
    st.handle_continuity_command(ContinuityCommand::SetSuspended { suspended: true });
    let boosts_while_held = st.mdns_boost_count.load(Ordering::Relaxed);
    st.handle_continuity_command(ContinuityCommand::SetSuspended { suspended: false });
    assert!(!st.is_suspended());
    assert!(st.is_user_disconnected());
    assert!(st.is_mdns_autoconnect_suppressed());
    assert_eq!(
        st.mdns_boost_count.load(Ordering::Relaxed),
        boosts_while_held,
        "resume MUST NOT boost mDNS when pre-existing UserDisconnected hold is active"
    );
    assert_rtsp_options_refused(
        rtsp_port,
        "RTSP must remain suppressed after resume when UserDisconnected was set before suspend",
    );

    stop.store(true, Ordering::SeqCst);
    st.signal_shutdown_wakes();
    let _ = std::fs::remove_dir_all(&dir);
}
