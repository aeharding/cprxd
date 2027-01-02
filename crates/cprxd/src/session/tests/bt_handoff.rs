// SPDX-License-Identifier: GPL-3.0-or-later
//! Post-creds BT->Wi-Fi handoff, mDNS re-boost, session peer metadata, and pre-ACC call-hijack tests.

use super::{make_test_state, make_test_state_with};
use crate::ipc::{ContinuityCommand, ContinuityEvent};
use crate::session::{
    BT_HANDOFF_AUTH_WINDOW, CONNECT_TARGET_WINDOW, DaemonRtspCallbacks, PostCredsHandoffOutcome,
    post_creds_paging_pause_duration,
};
use cprx_hap::store::PairingStore;
use cprx_rtsp::carplay_ctrl::CarPlayCtrlInviter;
use cprx_rtsp::events::ReverseEventSender;
use cprx_rtsp::mdns::CarPlayCtrlPeer;
use cprx_rtsp::server::{DisableBluetoothAction, RtspCallbacks};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::Duration;

#[test]
fn mdns_ctrl_found_defers_coex_and_duplicate_disconnect_during_post_creds_detach_then_proceeds() {
    let cid_a = "11111111-1111-4111-8111-111111111111";
    let mac_a = "02:AA:BB:CC:DD:01";
    let (dir, st, stop) = make_test_state_with("detach-guard", |dir, cfg, store| {
        cfg.options.bt_disable_on_iap2 = true;
        let pk_a = PairingStore::generate_fresh(dir.join("ka.bin"))
            .unwrap()
            .public_key_bytes();
        store.upsert_controller(cid_a.into(), pk_a).unwrap();
        store.bind_unmapped_controller_mac(mac_a, cid_a).unwrap();
    });
    let rtsp_cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };
    let peer = CarPlayCtrlPeer {
        instance: "TestPhone._carplay-ctrl._tcp.local".into(),
        bt_id: Some("02:aa:bb:cc:dd:01".into()),
        port: 51325,
        addrs: vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 120))],
    };

    let PostCredsHandoffOutcome::PairedCoexGen(my_gen) =
        st.begin_post_creds_handoff(Some(mac_a.into()))
    else {
        panic!("paired phone must arm coex handoff gen");
    };
    assert!(st.is_bt_bootstrap_in_flight());
    let _ = st.continuity_out.drain_all();

    let deferred = st.prepare_mdns_ctrl_handoff(&peer);
    assert!(deferred.deferred_for_post_creds_detach);
    assert_eq!(deferred.bt_acl_disconnect_dispatched, None);
    assert!(!st.policy.is_wifi_priority());
    assert_eq!(st.policy.coex_gen(), my_gen);
    assert!(!st.continuity_out.drain_all().into_iter().any(|e| matches!(
        e,
        ContinuityEvent::RadioPriority {
            wifi_priority: true
        }
    )));

    rtsp_cb.on_rtsp_accepted("198.51.100.120:51325");
    rtsp_cb.on_verified_session_peer(1, cid_a, peer.addrs[0]);
    rtsp_cb.on_pair_verify_ok(1, cid_a, peer.addrs[0]);
    assert!(!st.policy.is_wifi_priority());
    assert_eq!(st.policy.coex_gen(), my_gen);

    st.on_bt_bootstrap_complete(true);
    assert!(!st.is_bt_bootstrap_in_flight());
    assert!(st.policy.is_wifi_priority());
    assert!(st.continuity_out.drain_all().into_iter().any(|e| matches!(
        e,
        ContinuityEvent::RadioPriority {
            wifi_priority: true
        }
    )));

    let proceeded = st.prepare_mdns_ctrl_handoff(&peer);
    assert!(!proceeded.deferred_for_post_creds_detach);
    assert_eq!(
        proceeded.bt_acl_disconnect_dispatched,
        Some(Some(mac_a.to_string()))
    );

    let throttled = st.prepare_mdns_ctrl_handoff(&peer);
    assert!(!throttled.deferred_for_post_creds_detach);
    assert_eq!(throttled.bt_acl_disconnect_dispatched, None);

    stop.store(true, Ordering::SeqCst);
    st.signal_shutdown_wakes();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn post_creds_handoff_completes_after_deferred_mdns_and_rtsp_and_session_live_overrides() {
    let cid_a = "11111111-1111-4111-8111-111111111111";
    let mac_a = "02:AA:BB:CC:DD:01";
    let (dir, st, stop) = make_test_state_with("detach-handoff", |dir, cfg, store| {
        cfg.iap2.wifi_iap2 = false;
        let pk_a = PairingStore::generate_fresh(dir.join("ka.bin"))
            .unwrap()
            .public_key_bytes();
        store.upsert_controller(cid_a.into(), pk_a).unwrap();
        store.bind_unmapped_controller_mac(mac_a, cid_a).unwrap();
    });
    let rtsp_cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };
    let peer = CarPlayCtrlPeer {
        instance: "TestPhone._carplay-ctrl._tcp.local".into(),
        bt_id: Some(mac_a.into()),
        port: 51325,
        addrs: vec![IpAddr::V6(Ipv6Addr::new(
            0xfe80, 0, 0, 0, 0x0011, 0x0022, 0x0033, 0x0055,
        ))],
    };

    let PostCredsHandoffOutcome::PairedCoexGen(my_gen) =
        st.begin_post_creds_handoff(Some(mac_a.into()))
    else {
        panic!("paired phone must arm coex handoff gen");
    };
    assert!(
        st.prepare_mdns_ctrl_handoff(&peer)
            .deferred_for_post_creds_detach
    );
    rtsp_cb.on_rtsp_accepted("[fe80::11:22:33:55]:51325");
    rtsp_cb.on_verified_session_peer(1, cid_a, peer.addrs[0]);
    rtsp_cb.on_pair_verify_ok(1, cid_a, peer.addrs[0]);
    assert!(!st.policy.is_wifi_priority());
    assert_eq!(st.policy.coex_gen(), my_gen);

    st.on_bt_bootstrap_complete(true);
    assert!(st.policy.is_wifi_priority());
    assert!(st.next_timer_deadline().is_some());

    st.restore_bt_coex("test_reset");
    assert!(!st.policy.is_wifi_priority());
    assert!(matches!(
        st.begin_post_creds_handoff(Some(mac_a.into())),
        PostCredsHandoffOutcome::PairedCoexGen(_)
    ));
    rtsp_cb.on_session_live(1, Some("TestPhone".into()), ReverseEventSender::new());
    assert!(st.policy.is_wifi_priority());
    st.on_bt_bootstrap_complete(true);
    assert!(st.policy.is_wifi_priority());

    stop.store(true, Ordering::SeqCst);
    st.signal_shutdown_wakes();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pair_verify_during_post_creds_detach_immediately_applies_wifi_coex_on_bootstrap_complete() {
    let cid_a = "11111111-1111-4111-8111-111111111111";
    let mac_a = "AA:BB:CC:DD:EE:01";
    let (dir, st, stop) = make_test_state_with("detach-pv", |dir, cfg, store| {
        cfg.iap2.wifi_iap2 = false;
        let pk_a = PairingStore::generate_fresh(dir.join("ka.bin"))
            .unwrap()
            .public_key_bytes();
        store.upsert_controller(cid_a.into(), pk_a).unwrap();
        store.bind_unmapped_controller_mac(mac_a, cid_a).unwrap();
    });
    let rtsp_cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };

    let PostCredsHandoffOutcome::PairedCoexGen(my_gen) =
        st.begin_post_creds_handoff(Some(mac_a.into()))
    else {
        panic!("paired phone must arm coex handoff gen");
    };
    let _ = st.continuity_out.drain_all();

    st.mock_session_active.store(true, Ordering::Release);
    let ip_v6 = IpAddr::V6(Ipv6Addr::new(
        0xfe80, 0, 0, 0, 0x0011, 0x0022, 0x0033, 0x0055,
    ));
    rtsp_cb.on_rtsp_accepted("[fe80::11:22:33:55]:50843");
    rtsp_cb.on_verified_session_peer(1, cid_a, ip_v6);
    rtsp_cb.on_pair_verify_ok(1, cid_a, ip_v6);
    assert!(!st.policy.is_wifi_priority());
    assert_eq!(st.policy.coex_gen(), my_gen);

    assert!(!st.apply_post_creds_coex_off(my_gen));
    assert!(!st.policy.is_wifi_priority());

    st.on_bt_bootstrap_complete(true);
    assert!(st.policy.is_wifi_priority());
    assert!(st.next_timer_deadline().is_none());
    assert!(st.continuity_out.drain_all().into_iter().any(|e| matches!(
        e,
        ContinuityEvent::RadioPriority {
            wifi_priority: true
        }
    )));

    stop.store(true, Ordering::SeqCst);
    st.signal_shutdown_wakes();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rtsp_accept_pauses_ctrl_inviter_during_post_creds_detach_and_deferred_radio_switch() {
    let cid_a = "11111111-1111-4111-8111-111111111111";
    let mac_a = "AA:BB:CC:DD:EE:01";
    let (dir, st, stop) = make_test_state_with("rtsp-pause-inv", |dir, _cfg, store| {
        let pk_a = PairingStore::generate_fresh(dir.join("ka.bin"))
            .unwrap()
            .public_key_bytes();
        store.upsert_controller(cid_a.into(), pk_a).unwrap();
        store.bind_unmapped_controller_mac(mac_a, cid_a).unwrap();
    });
    let rtsp_cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let hits = Arc::new(AtomicU32::new(0));
    let hits_srv = Arc::clone(&hits);
    let stop_srv = Arc::clone(&stop);
    let _srv = thread::spawn(move || {
        while !stop_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    hits_srv.fetch_add(1, Ordering::SeqCst);
                    let mut b = [0u8; 256];
                    let _ = s.set_read_timeout(Some(Duration::from_millis(100)));
                    let _ = s.read(&mut b);
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                }
                Err(_) => thread::sleep(Duration::from_millis(5)),
            }
        }
    });

    let inviter = CarPlayCtrlInviter::spawn(
        [0x02, 0x11, 0x22, 0x33, 0x44, 0x56],
        0,
        st.session_ctl.clone(),
        Arc::clone(&stop),
        || false,
        |_| {},
    );
    st.set_ctrl_inviter(inviter.clone());

    assert!(matches!(
        st.begin_post_creds_handoff(Some(mac_a.into())),
        PostCredsHandoffOutcome::PairedCoexGen(_)
    ));
    rtsp_cb.on_rtsp_accepted("127.0.0.1:50843");
    assert!(inviter.is_paused());
    assert!(!st.policy.is_wifi_priority());
    inviter.on_peer(CarPlayCtrlPeer {
        instance: "BenchPhone._carplay-ctrl._tcp.local".into(),
        bt_id: None,
        port,
        addrs: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    });
    thread::sleep(Duration::from_millis(150));
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    st.on_bt_bootstrap_complete(false);

    rtsp_cb.on_rtsp_closed(false);
    assert!(!inviter.is_paused());

    st.record_peer_disconnected(Some("AA:BB:CC:DD:EE:01".into()), Some(cid_a.into()), None);
    st.begin_targeted_connect("AA:BB:CC:DD:EE:02", None);
    assert!(st.should_defer_preauth_rtsp_radio_switch());
    rtsp_cb.on_rtsp_accepted("127.0.0.1:50900");
    assert!(inviter.is_paused());
    assert!(!st.policy.is_wifi_priority());
    rtsp_cb.on_rtsp_closed(false);
    assert!(!inviter.is_paused());

    stop.store(true, Ordering::SeqCst);
    st.signal_shutdown_wakes();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn post_creds_pause_durations_120s_target_affinity_and_session_state_peer_meta() {
    assert_eq!(CONNECT_TARGET_WINDOW, Duration::from_secs(120));
    assert_eq!(BT_HANDOFF_AUTH_WINDOW, Duration::from_secs(120));
    assert_eq!(
        post_creds_paging_pause_duration(false),
        Duration::from_secs(30)
    );
    assert_eq!(
        post_creds_paging_pause_duration(true),
        Duration::from_secs(20)
    );

    let (dir, st, _stop) = make_test_state_with("session-meta", |_, cfg, _| {
        cfg.iap2.wifi_iap2 = false;
    });

    let phone_a = "02:AA:BB:CC:DD:01";
    let phone_b = "02:AA:BB:CC:DD:02";
    let cid_a = "00000000-0000-0000-0000-02aabbccdd01";
    let cid_b = "00000000-0000-0000-0000-02aabbccdd02";
    let ip_a: IpAddr = "198.51.100.101".parse().unwrap();
    let ip_b: IpAddr = "198.51.100.102".parse().unwrap();

    st.record_peer_disconnected(Some(phone_a.into()), Some(cid_a.into()), Some(ip_a));
    st.begin_targeted_connect(phone_b, None);
    st.on_bt_acl_connected(phone_b);
    assert!(!st.is_pair_setup_allowed());
    assert_eq!(
        st.begin_post_creds_handoff(Some(phone_b.into())),
        PostCredsHandoffOutcome::UnpairedHold
    );
    assert_eq!(st.active_connect_target_bt_mac().as_deref(), Some(phone_b));
    assert!(st.is_pair_setup_allowed());
    assert!(st.is_peer_ip_suppressed(ip_a));
    assert!(!st.should_allow_verified_controller(cid_a, ip_a));

    let cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };
    st.store
        .lock()
        .unwrap()
        .upsert_controller(cid_b.into(), [0x22; 32])
        .unwrap();
    assert!(cb.on_pair_setup_authorize(cid_b, None, None, ip_b));
    cb.on_verified_session_peer(1, cid_b, ip_b);
    cb.on_pair_verify_ok(1, cid_b, ip_b);
    let _ = st.continuity_out.drain_all();
    cb.on_session_live(1, Some("Phone B".into()), ReverseEventSender::new());

    // Provisional first-pair session starts with bt_mac=None until disableBluetooth verifies it.
    let live_evs = st.continuity_out.drain_all();
    assert!(live_evs.iter().any(|e| matches!(
        e,
        ContinuityEvent::SessionState {
            connected: true,
            device_name: Some(name),
            wireless: true,
            peer_ip: Some(ip),
            bt_mac: None,
            session_id: 1,
        } if name == "Phone B" && ip == "198.51.100.102"
    )));

    assert_eq!(
        cb.on_disable_bluetooth(1, Some(cid_b), ip_b, phone_b),
        DisableBluetoothAction::Continue
    );
    let verified_evs = st.continuity_out.drain_all();
    assert!(verified_evs.iter().any(|e| matches!(
        e,
        ContinuityEvent::SessionState {
            connected: true,
            device_name: Some(name),
            wireless: true,
            peer_ip: Some(ip),
            bt_mac: Some(mac),
            session_id: 1,
        } if name == "Phone B" && ip == "198.51.100.102" && mac == phone_b
    )));
    let replay = st.initial_control_events_inner(Some(1));
    assert!(replay.iter().any(|e| matches!(
        e,
        ContinuityEvent::SessionState {
            connected: true,
            peer_ip: Some(ip),
            bt_mac: Some(mac),
            session_id: 1,
            ..
        } if ip == "198.51.100.102" && mac == phone_b
    )));

    cb.on_session_ended(1, "teardown");
    let end_evs = st.continuity_out.drain_all();
    assert!(end_evs.iter().any(|e| matches!(
        e,
        ContinuityEvent::SessionState {
            connected: false,
            device_name: None,
            wireless: true,
            peer_ip: None,
            bt_mac: None,
            session_id: 1,
        }
    )));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn post_creds_coex_off_reboosts_mdns_when_idle_and_respects_active_or_suppressed() {
    let (dir, st, stop) = make_test_state("post-coex-mdns");

    let gen1 = st.policy.allocate_handoff_gen_for_test();
    assert!(st.finish_post_creds_coex_off(gen1));
    assert_eq!(st.mdns_boost_count.load(Ordering::Relaxed), 1);

    st.mock_session_active.store(true, Ordering::Release);
    let gen2 = st.policy.allocate_handoff_gen_for_test();
    assert!(!st.finish_post_creds_coex_off(gen2));
    assert_eq!(st.mdns_boost_count.load(Ordering::Relaxed), 1);
    st.mock_session_active.store(false, Ordering::Release);

    st.policy.set_user_disconnected(true);
    let gen3 = st.policy.allocate_handoff_gen_for_test();
    assert!(st.finish_post_creds_coex_off(gen3));
    assert_eq!(st.mdns_boost_count.load(Ordering::Relaxed), 1);
    st.clear_mdns_autoconnect_suppression();

    let mac_paired = "58:E2:8F:45:90:A9";
    let cid_paired = "99999999-1111-4111-8111-111111111111";
    let pk_paired = PairingStore::generate_fresh(dir.join("kp.bin"))
        .unwrap()
        .public_key_bytes();
    {
        let mut s = st.store.lock().unwrap();
        s.upsert_controller(cid_paired.into(), pk_paired).unwrap();
        s.bind_unmapped_controller_mac(mac_paired, cid_paired)
            .unwrap();
    }
    assert!(matches!(
        st.begin_post_creds_handoff(Some(mac_paired.into())),
        PostCredsHandoffOutcome::PairedCoexGen(_)
    ));
    assert!(st.mdns_boost_count.load(Ordering::Relaxed) >= 2);
    st.on_bt_bootstrap_complete(true);
    assert_eq!(st.mdns_boost_count.load(Ordering::Relaxed), 3);

    stop.store(true, Ordering::SeqCst);
    st.signal_shutdown_wakes();
    let _ = std::fs::remove_dir_all(&dir);
}

fn assert_connect_paths_allowed(
    st: &crate::session::SharedRuntimeState,
    cb: &DaemonRtspCallbacks,
    peer: &CarPlayCtrlPeer,
    allowed: bool,
) {
    assert_eq!(!st.is_call_hijack_deferred(), allowed);
    assert_eq!(!st.should_suppress_ctrl_invite(), allowed);
    assert_eq!(st.can_advertise_mdns(), allowed);
    assert_eq!(st.should_invite_mdns_peer(peer), allowed);
    assert_eq!(!cb.should_suppress_incoming_session(), allowed);
}

#[test]
fn active_call_mid_wifi_handoff_defers_ctrl_invite_and_mdns_until_ready_or_call_end() {
    let (dir, st, stop) = make_test_state_with("call-defer", |_, cfg, store| {
        cfg.audio.start_audio_output_unready = true;
        store
            .upsert_controller("11111111-2222-4333-8444-555555555555".into(), [0x55; 32])
            .unwrap();
    });
    let cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };
    let peer = CarPlayCtrlPeer {
        instance: "TestPhone".into(),
        bt_id: Some("AA:BB:CC:DD:EE:01".into()),
        port: 49152,
        addrs: vec!["192.0.2.10".parse().unwrap()],
    };

    assert!(!st.is_audio_output_ready());
    assert_connect_paths_allowed(&st, &cb, &peer, true);

    st.set_bt_call_active(true);
    assert_connect_paths_allowed(&st, &cb, &peer, false);

    let boosts_before = st.mdns_boost_count.load(Ordering::Relaxed);
    st.handle_continuity_command(ContinuityCommand::SetAudioOutputReady { ready: true });
    assert!(st.is_audio_output_ready());
    assert_connect_paths_allowed(&st, &cb, &peer, true);
    assert_eq!(
        st.mdns_boost_count.load(Ordering::Relaxed),
        boosts_before + 1
    );

    st.handle_continuity_command(ContinuityCommand::SetAudioOutputReady { ready: false });
    assert_connect_paths_allowed(&st, &cb, &peer, false);

    let boosts_before2 = st.mdns_boost_count.load(Ordering::Relaxed);
    st.set_bt_call_active(false);
    assert_connect_paths_allowed(&st, &cb, &peer, true);
    assert_eq!(
        st.mdns_boost_count.load(Ordering::Relaxed),
        boosts_before2 + 1
    );

    st.set_bt_call_active(true);
    assert_connect_paths_allowed(&st, &cb, &peer, false);
    let boosts_before3 = st.mdns_boost_count.load(Ordering::Relaxed);
    st.on_bt_bootstrap_complete(false);
    assert!(!st.is_bt_call_active());
    assert_connect_paths_allowed(&st, &cb, &peer, true);
    assert_eq!(
        st.mdns_boost_count.load(Ordering::Relaxed),
        boosts_before3 + 1
    );

    st.on_bt_bootstrap_complete(false);
    assert_eq!(
        st.mdns_boost_count.load(Ordering::Relaxed),
        boosts_before3 + 1
    );

    stop.store(true, Ordering::SeqCst);
    st.signal_shutdown_wakes();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unpaired_post_creds_handoff_keeps_balanced_coex_until_mdns_arrival_cancels_hold() {
    let mac_b = "02:AA:BB:CC:DD:02";
    let (dir, st, stop) = make_test_state_with("unpaired-mdns", |_, cfg, _| {
        cfg.options.bt_disable_on_iap2 = true;
    });
    let peer = CarPlayCtrlPeer {
        instance: "FreshPhone._carplay-ctrl._tcp.local".into(),
        bt_id: Some("02:aa:bb:cc:dd:02".into()),
        port: 51325,
        addrs: vec![IpAddr::V4(Ipv4Addr::new(198, 51, 100, 130))],
    };

    assert_eq!(
        st.begin_post_creds_handoff(Some(mac_b.into())),
        PostCredsHandoffOutcome::UnpairedHold
    );
    assert!(!st.is_bt_bootstrap_in_flight());
    assert!(st.is_pair_setup_allowed());
    assert!(!st.policy.is_wifi_priority());
    let _ = st.continuity_out.drain_all();

    // Passive RFCOMM exit (e.g. PeerEof / timeout) without Wi-Fi arrival must NOT flip
    // wifi_priority or arm a connect watchdog.
    st.on_bt_bootstrap_complete(true);
    assert!(!st.policy.is_wifi_priority());
    assert!(st.next_timer_deadline().is_none());
    assert!(st.continuity_out.drain_all().is_empty());

    // Wi-Fi arrival via _carplay-ctrl._tcp immediately cancels the unpaired RFCOMM hold,
    // flips wifi_priority=true, and dispatches MAC-scoped BT ACL disconnect.
    let action = st.prepare_mdns_ctrl_handoff(&peer);
    assert!(!action.deferred_for_post_creds_detach);
    assert_eq!(
        action.bt_acl_disconnect_dispatched,
        Some(Some(mac_b.to_string()))
    );
    assert_eq!(st.bt_rfcomm_hold_cancel_count.load(Ordering::Relaxed), 1);
    assert!(st.policy.is_wifi_priority());
    assert_eq!(
        *st.bt_acl_disconnect_calls.lock().unwrap(),
        vec![Some(mac_b.to_string())]
    );

    stop.store(true, Ordering::SeqCst);
    st.signal_shutdown_wakes();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn direct_rtsp_unpaired_connect_cancels_hold_and_disconnects_acl_only_on_pair_verify_ok() {
    let mac_a = "02:AA:BB:CC:DD:01";
    let mac_b = "02:AA:BB:CC:DD:02";
    let cid_b = "22222222-2222-4222-8222-222222222222";
    let cid_unmapped = "33333333-3333-4333-8333-333333333333";
    let (dir, st, stop) = make_test_state_with("unpaired-rtsp", |_, cfg, _| {
        cfg.options.bt_disable_on_iap2 = true;
    });
    let rtsp_cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };

    let ip_b: IpAddr = "198.51.100.130".parse().unwrap();
    st.on_bt_acl_connected(mac_b);
    assert!(!st.is_pair_setup_allowed());
    assert_eq!(
        st.begin_post_creds_handoff(Some(mac_b.into())),
        PostCredsHandoffOutcome::UnpairedHold
    );
    assert!(!st.is_bt_bootstrap_in_flight());

    // Unauthenticated RTSP accept flips wifi_priority when not deferred, but must never cancel
    // the unpaired RFCOMM hold or drop BT ACL.
    rtsp_cb.on_rtsp_accepted("198.51.100.130:51400");
    assert!(st.policy.is_wifi_priority());
    assert_eq!(st.bt_rfcomm_hold_cancel_count.load(Ordering::Relaxed), 0);
    assert!(st.bt_acl_disconnect_calls.lock().unwrap().is_empty());

    // Reset coex to balanced (modeling deferred pre-auth RTSP accept with a displaced peer) so
    // on_pair_verify_ok's own wifi_priority false -> true edge is verified independently.
    st.restore_bt_coex("test_reset");
    assert!(!st.policy.is_wifi_priority());

    // After /pair-setup persists cid_b and Pair-Verify succeeds, on_pair_verify_ok cancels the
    // RFCOMM hold and flips wifi_priority, while BT mapping + ACL disconnect wait for encrypted
    // disableBluetooth { deviceID } cryptographic confirmation!
    st.store
        .lock()
        .unwrap()
        .upsert_controller(cid_b.into(), [0x22; 32])
        .unwrap();
    assert!(rtsp_cb.on_pair_setup_authorize(cid_b, None, None, ip_b));
    rtsp_cb.on_verified_session_peer(1, cid_b, ip_b);
    rtsp_cb.on_pair_verify_ok(1, cid_b, ip_b);
    assert_eq!(st.bt_rfcomm_hold_cancel_count.load(Ordering::Relaxed), 1);
    assert!(st.policy.is_wifi_priority());
    assert_eq!(st.lookup_mac_for_controller(cid_b), None);
    assert!(st.bt_acl_disconnect_calls.lock().unwrap().is_empty());

    assert_eq!(
        rtsp_cb.on_disable_bluetooth(1, Some(cid_b), ip_b, mac_b),
        DisableBluetoothAction::Continue
    );
    assert_eq!(st.lookup_mac_for_controller(cid_b).as_deref(), Some(mac_b));
    assert_eq!(
        *st.bt_acl_disconnect_calls.lock().unwrap(),
        vec![Some(mac_b.to_string())]
    );

    // Multi-phone safety: unmapped controller with suppressed peers never triggers unscoped ACL
    // disconnect, and in-flight paired bootstrap never dispatches duplicate ACL disconnect.
    st.bt_acl_disconnect_calls.lock().unwrap().clear();
    st.record_peer_disconnected(Some(mac_a.into()), None, None);
    st.store
        .lock()
        .unwrap()
        .upsert_controller(cid_unmapped.into(), [0x33; 32])
        .unwrap();
    rtsp_cb.on_verified_session_peer(2, cid_unmapped, ip_b);
    rtsp_cb.on_pair_verify_ok(2, cid_unmapped, ip_b);
    assert!(st.bt_acl_disconnect_calls.lock().unwrap().is_empty());

    assert!(matches!(
        st.begin_post_creds_handoff(Some(mac_b.into())),
        PostCredsHandoffOutcome::PairedCoexGen(_)
    ));
    assert!(st.is_bt_bootstrap_in_flight());
    rtsp_cb.on_verified_session_peer(3, cid_b, ip_b);
    rtsp_cb.on_pair_verify_ok(3, cid_b, ip_b);
    assert!(st.bt_acl_disconnect_calls.lock().unwrap().is_empty());

    stop.store(true, Ordering::SeqCst);
    st.signal_shutdown_wakes();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bt_wifi_creds_target_mismatch_cancels_hold_and_skips_prewarm_while_target_proceeds() {
    let mac_a = "02:AA:BB:CC:DD:01";
    let mac_b = "02:AA:BB:CC:DD:02";
    let (dir, st, stop) = make_test_state("bt-evt-mismatch");
    let incoming_path = st.cfg.run_dir.join("carplay-incoming");

    st.handle_continuity_command(ContinuityCommand::ConnectSession {
        bt_mac: Some(mac_b.into()),
    });

    // Non-target unpaired Phone A finishing 0x5703 must immediately cancel its RFCOMM hold
    // without touching carplay-incoming or arming PendingFirstPair.
    assert_eq!(
        st.on_bt_wifi_credentials_sent(mac_a),
        PostCredsHandoffOutcome::TargetMismatch
    );
    assert_eq!(st.bt_rfcomm_hold_cancel_count.load(Ordering::Relaxed), 1);
    assert!(!incoming_path.exists());
    assert!(!st.is_pair_setup_allowed());
    assert_eq!(st.active_connect_target_bt_mac().as_deref(), Some(mac_b));
    assert!(!st.is_bt_bootstrap_in_flight());

    // Target unpaired Phone B finishing 0x5703 keeps its hold open, touches carplay-incoming,
    // and arms PendingFirstPair strictly for Phone B.
    assert_eq!(
        st.on_bt_wifi_credentials_sent(mac_b),
        PostCredsHandoffOutcome::UnpairedHold
    );
    assert_eq!(st.bt_rfcomm_hold_cancel_count.load(Ordering::Relaxed), 1);
    assert!(incoming_path.exists());
    assert!(st.is_pair_setup_allowed());
    assert_eq!(st.active_connect_target_bt_mac().as_deref(), Some(mac_b));
    assert!(!st.is_bt_bootstrap_in_flight());

    stop.store(true, Ordering::SeqCst);
    st.signal_shutdown_wakes();
    let _ = std::fs::remove_dir_all(&dir);
}
