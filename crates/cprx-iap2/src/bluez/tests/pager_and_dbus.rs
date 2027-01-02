// SPDX-License-Identifier: GPL-3.0-or-later
//! Tests for `BtPagerState`, candidate filtering, D-Bus owner/disconnect helpers, and RFCOMM spawn order.

use super::super::*;
use std::time::{Duration, Instant};

#[test]
fn collect_paging_candidates_excludes_local_adapter_and_deduplicates() {
    let adapter = "0C:D9:C1:8D:89:37";
    let bonded = vec![
        "0c:d9:c1:8d:89:37".to_string(), // local adapter lowercase -> must be filtered
        "AA:BB:CC:DD:EE:02".to_string(),
        "aa:bb:cc:dd:ee:01".to_string(), // duplicate of bt_last -> must be deduplicated
        "not-a-mac".to_string(),         // invalid -> must be filtered
    ];
    let got = collect_paging_candidates(
        adapter,
        None,
        Some("AA:BB:CC:DD:EE:01"),
        Some("0c:d9:c1:8d:89:37"),
        &bonded,
    );
    assert_eq!(got, vec!["AA:BB:CC:DD:EE:01", "AA:BB:CC:DD:EE:02"]);

    // When ONLY local adapter MAC is present, candidate list must be empty (never self-page).
    let empty = collect_paging_candidates(adapter, Some(adapter), None, Some(adapter), &[]);
    assert!(empty.is_empty());
}

#[test]
fn wait_for_bt_disconnect_handles_immediate_delayed_and_timeout_paths() {
    assert!(is_already_disconnected_dbus_err(
        "org.bluez.Error.NotConnected: Device is not connected"
    ));
    assert!(is_already_disconnected_dbus_err(
        "org.freedesktop.DBus.Error.UnknownObject"
    ));
    assert!(!is_already_disconnected_dbus_err(
        "org.freedesktop.DBus.Error.NoReply"
    ));

    // 1) Already disconnected -> returns true immediately without sleeping.
    let (ok, elapsed) = wait_for_bt_disconnect(
        Duration::from_millis(200),
        Duration::from_millis(10),
        || false,
    );
    assert!(ok);
    assert!(elapsed < Duration::from_millis(50));

    // 2) Transitions Connected: true -> false on 3rd poll.
    let mut polls = 0u32;
    let (ok2, _) =
        wait_for_bt_disconnect(Duration::from_millis(200), Duration::from_millis(5), || {
            polls += 1;
            polls < 3
        });
    assert!(ok2);
    assert_eq!(polls, 3);

    // 3) Remains connected past timeout -> returns false bounded cleanly by timeout.
    let (ok3, elapsed3) =
        wait_for_bt_disconnect(Duration::from_millis(25), Duration::from_millis(5), || true);
    assert!(!ok3);
    assert!(elapsed3 >= Duration::from_millis(20));
    assert!(elapsed3 < Duration::from_millis(200));
}

#[test]
fn bt_pager_state_enforces_bounded_exponential_backoff_and_calm_passive_listen() {
    let t0 = Instant::now();
    let mut pg = BtPagerState::new(t0);
    let peers = vec![
        "AA:BB:CC:DD:EE:01".to_string(),
        "AA:BB:CC:DD:EE:02".to_string(),
    ];

    // Attempt 1 fires immediately on boot.
    assert!(pg.is_due(t0));
    assert!(!pg.is_exhausted());

    // 6 consecutive generic failures step through 1s -> 2s -> 4s -> 8s -> 15s -> 15s and stop.
    let expected_secs = [1u64, 2, 4, 8, 15, 15];
    let mut now = t0;
    for (idx, &sec) in expected_secs.iter().enumerate() {
        assert!(pg.is_due(now), "attempt {} should be due", idx + 1);
        let picked = pg.pick_candidate(&peers).expect("candidate");
        if idx < 2 {
            assert_eq!(picked, "AA:BB:CC:DD:EE:01");
        }
        let gen_id = pg.begin_attempt();
        let delay = pg
            .record_outcome(gen_id, now, PageAttemptOutcome::OtherError)
            .expect("outcome applied");
        assert_eq!(delay, Duration::from_secs(sec));
        now += delay;
    }
    assert!(pg.is_exhausted());
    assert!(!pg.is_due(now + Duration::from_secs(3600)));
    assert!(pg.pick_candidate(&peers).is_none());

    // `Connected=true` sets 300 ms settle window; `ServicesResolved=true` fires immediately
    // and invalidates stale in-flight outcomes via `gen_id`.
    let t_conn = now + Duration::from_secs(10);
    pg.on_device_connected_signal(t_conn, false);
    assert!(!pg.is_exhausted());
    assert!(pg.is_event_triggered());
    assert!(!pg.is_due(t_conn + Duration::from_millis(299)));
    assert!(pg.is_due(t_conn + CONNECTED_SETTLE_DELAY));

    let stale_gen = pg.gen_id();
    let t_sdp = t_conn + Duration::from_millis(80);
    pg.on_device_connected_signal(t_sdp, true);
    assert!(pg.is_due(t_sdp));
    assert_eq!(
        pg.record_outcome(stale_gen, t_sdp, PageAttemptOutcome::AuthFailed),
        None
    );
    assert!(pg.is_due(t_sdp));

    assert_eq!(
        classify_page_error("org.bluez.Error.AuthenticationFailed"),
        PageAttemptOutcome::AuthFailed
    );
    assert_eq!(
        classify_page_error("org.bluez.Error.Failed: Connection refused (111)"),
        PageAttemptOutcome::ConnectionRefusedOrUnsupported
    );
    assert_eq!(
        classify_page_error("org.bluez.Error.DoesNotExist"),
        PageAttemptOutcome::ConnectionRefusedOrUnsupported
    );
    assert_eq!(
        classify_page_error("org.bluez.Error.InProgress"),
        PageAttemptOutcome::InProgress
    );

    pg.reset_and_arm(t_sdp, Duration::ZERO);
    let g = pg.begin_attempt();
    assert_eq!(
        pg.record_outcome(g, t_sdp, PageAttemptOutcome::ConnectionRefusedOrUnsupported),
        Some(Duration::from_secs(10))
    );
    let g = pg.begin_attempt();
    assert_eq!(
        pg.record_outcome(g, t_sdp, PageAttemptOutcome::ConnectionRefusedOrUnsupported),
        Some(Duration::from_secs(20))
    );
    let g = pg.begin_attempt();
    assert_eq!(
        pg.record_outcome(g, t_sdp, PageAttemptOutcome::AuthFailed),
        Some(Duration::from_secs(30))
    );
}

#[test]
fn bluez_owner_tracker_detects_bluetoothd_restarts_without_duplicates() {
    let mut tr = BluezOwnerTracker::new(Some(":1.10".into()));
    assert_eq!(tr.current_owner(), Some(":1.10"));
    assert_eq!(
        tr.on_name_owner_changed("org.freedesktop.Other", ":1.99"),
        BluezOwnerAction::Noop
    );
    assert_eq!(
        tr.on_name_owner_changed("org.bluez", ":1.10"),
        BluezOwnerAction::Noop
    );
    assert_eq!(
        tr.on_name_owner_changed("org.bluez", ""),
        BluezOwnerAction::WentOffline
    );
    assert_eq!(
        tr.on_name_owner_changed("org.bluez", ""),
        BluezOwnerAction::Noop
    );
    assert_eq!(
        tr.on_name_owner_changed("org.bluez", ":1.42"),
        BluezOwnerAction::NeedsReregister
    );
    assert_eq!(tr.current_owner(), Some(":1.42"));
    assert_eq!(
        tr.on_name_owner_changed("org.bluez", ":1.42"),
        BluezOwnerAction::Noop
    );
    // Direct unique-name jump (without intermediate empty owner) also triggers re-registration.
    assert_eq!(
        tr.on_name_owner_changed("org.bluez", ":1.43"),
        BluezOwnerAction::NeedsReregister
    );
}

#[test]
fn is_bluez_already_exists_err_makes_profile_reregistration_idempotent() {
    assert!(is_bluez_already_exists_err(
        Some("org.bluez.Error.AlreadyExists"),
        "Already Exists"
    ));
    assert!(is_bluez_already_exists_err(
        None,
        "D-Bus error: org.bluez.Error.AlreadyExists: Already Exists"
    ));
    assert!(!is_bluez_already_exists_err(
        Some("org.freedesktop.DBus.Error.NoReply"),
        "Did not receive a reply"
    ));
    assert!(!is_bluez_already_exists_err(
        Some("org.freedesktop.DBus.Error.ServiceUnknown"),
        "The name org.bluez was not provided"
    ));
    assert!(!is_bluez_already_exists_err(
        Some("org.bluez.Error.Failed"),
        "Operation failed"
    ));
}

#[test]
fn post_wifi_disconnect_wait_and_device_removed_dbus_error_classification() {
    assert_eq!(POST_WIFI_DISCONNECT_WAIT, Duration::from_millis(3_000));
    assert_eq!(
        disconnect_dbus_timeout(Duration::from_millis(400)),
        Duration::from_millis(3_000)
    );
    assert_eq!(
        disconnect_dbus_timeout(Duration::from_millis(3_250)),
        Duration::from_millis(3_250)
    );
    assert_eq!(
        disconnect_dbus_timeout(Duration::from_secs(10)),
        Duration::from_millis(3_500)
    );
    assert!(is_already_disconnected_dbus_err(
        "Method \"Disconnect\" with signature \"\" on interface \"org.bluez.Device1\" doesn't exist"
    ));
    assert!(is_already_disconnected_dbus_err(
        "No such interface 'org.bluez.Device1' on object at path /org/bluez/hci0/dev_AA_BB_CC_DD_EE_FF"
    ));
    assert!(is_already_disconnected_dbus_err(
        "org.bluez.Error.NotConnected"
    ));
    assert!(!is_already_disconnected_dbus_err(
        "Did not receive a reply. Possible causes include: the reply timeout expired"
    ));
}

#[test]
fn late_bluez_attach_policy_and_dbus_retry_interval_are_calm_and_non_disruptive() {
    assert_eq!(DBUS_CONNECT_FAST_RETRY_INTERVAL, Duration::from_millis(25));
    assert_eq!(DBUS_CONNECT_FAST_WINDOW, Duration::from_secs(10));
    assert_eq!(DBUS_CONNECT_RETRY_INTERVAL, Duration::from_millis(200));
    assert_eq!(
        dbus_connect_retry_interval(Duration::ZERO),
        DBUS_CONNECT_FAST_RETRY_INTERVAL
    );
    assert_eq!(
        dbus_connect_retry_interval(Duration::from_millis(9_999)),
        DBUS_CONNECT_FAST_RETRY_INTERVAL
    );
    assert_eq!(
        dbus_connect_retry_interval(Duration::from_secs(10)),
        DBUS_CONNECT_RETRY_INTERVAL
    );
    assert_eq!(
        dbus_connect_retry_interval(Duration::from_secs(60)),
        DBUS_CONNECT_RETRY_INTERVAL
    );
    assert!(late_bluez_suppress_wait_or_page(true, false));
    assert!(late_bluez_suppress_wait_or_page(false, true));
    assert!(late_bluez_suppress_wait_or_page(true, true));
    assert!(!late_bluez_suppress_wait_or_page(false, false));

    assert!(!should_persist_bt_last(false, "58:E2:8F:45:90:A9"));
    assert!(!should_persist_bt_last(true, "00:00:00:00:00:00"));
    assert!(!should_persist_bt_last(true, "not-a-mac"));
    assert!(should_persist_bt_last(true, "58:E2:8F:45:90:A9"));
}

#[test]
fn refused_rfcomm_cache_blocks_stale_channel_until_fresh_channel_or_clear() {
    let mut cache = RefusedRfcommCache::default();
    assert!(!cache.is_refused("58:e2:8f:45:90:a9", 1));
    cache.record_refused("58:e2:8f:45:90:a9", 1);
    assert!(cache.is_refused("58:E2:8F:45:90:A9", 1));
    assert!(!cache.is_refused("58:E2:8F:45:90:A9", 2));
    assert!(!cache.is_refused("E4:53:41:B8:C2:05", 1));

    cache.record_refused("58:E2:8F:45:90:A9", 1);
    cache.record_refused("E4:53:41:B8:C2:05", 7);
    cache.clear_peer("58:e2:8f:45:90:a9");
    assert!(!cache.is_refused("58:E2:8F:45:90:A9", 1));
    assert!(cache.is_refused("E4:53:41:B8:C2:05", 7));

    cache.clear_all();
    assert!(!cache.is_refused("E4:53:41:B8:C2:05", 7));
}

#[test]
fn direct_rfcomm_boot_timeout_covers_hci_page_timeout_plus_rfcomm_handshake_margin() {
    const HCI_STANDARD_PAGE_TIMEOUT: Duration = Duration::from_millis(5_120);
    const RFCOMM_HANDSHAKE_MARGIN: Duration = Duration::from_millis(1_000);
    assert_eq!(DIRECT_RFCOMM_BOOT_TIMEOUT, Duration::from_millis(6_200));
    assert!(DIRECT_RFCOMM_BOOT_TIMEOUT >= HCI_STANDARD_PAGE_TIMEOUT + RFCOMM_HANDSHAKE_MARGIN);
    assert!(DIRECT_RFCOMM_BOOT_TIMEOUT <= Duration::from_millis(7_500));
}

#[test]
fn bt_disconnect_resolution_prefers_mgmt_0x0e_and_surfaces_mgmt_err_without_dbus_socket() {
    use crate::bt_mgmt::{
        MGMT_STATUS_DISCONNECTED, MGMT_STATUS_SUCCESS, MgmtDisconnectOutcome,
        is_mgmt_disconnect_confirmed,
    };

    let mac = "58:E2:8F:45:90:A9";

    // 1) MGMT confirms disconnect via 0x00 SUCCESS -> completes via="mgmt", D-Bus never called.
    let r1 = resolve_bt_disconnect_with(
        mac,
        Some(Ok(MgmtDisconnectOutcome {
            confirmed: is_mgmt_disconnect_confirmed(MGMT_STATUS_SUCCESS),
            elapsed_ms: 16,
            status: MGMT_STATUS_SUCCESS,
        })),
        16,
        false,
        || panic!("D-Bus fallback must not run when MGMT confirms disconnect"),
    );
    assert_eq!(r1.via, "mgmt");
    assert!(r1.confirmed);
    assert_eq!(r1.error, None);
    assert_eq!(r1.elapsed_ms, 16);

    // 2) Early-boot already-disconnected peer (`MGMT_STATUS_DISCONNECTED 0x0E`) -> confirmed=true.
    let r2 = resolve_bt_disconnect_with(
        mac,
        Some(Ok(MgmtDisconnectOutcome {
            confirmed: is_mgmt_disconnect_confirmed(MGMT_STATUS_DISCONNECTED),
            elapsed_ms: 1,
            status: MGMT_STATUS_DISCONNECTED,
        })),
        1,
        false,
        || panic!("D-Bus fallback must not run on MGMT_STATUS_DISCONNECTED (0x0E)"),
    );
    assert_eq!(r2.via, "mgmt");
    assert!(r2.confirmed);
    assert_eq!(r2.error, None);

    // 3) Real MGMT non-confirmed status when D-Bus socket is absent -> fails loudly with MGMT status.
    let r3 = resolve_bt_disconnect_with(
        mac,
        Some(Ok(MgmtDisconnectOutcome {
            confirmed: is_mgmt_disconnect_confirmed(0x03),
            elapsed_ms: 2,
            status: 0x03,
        })),
        2,
        false,
        || panic!("D-Bus fallback must not run when system D-Bus socket is absent"),
    );
    assert_eq!(r3.via, "mgmt");
    assert!(!r3.confirmed);
    assert_eq!(r3.error.as_deref(), Some("MGMT DISCONNECT status=0x03"));

    // 4) Real MGMT socket error when D-Bus socket is absent -> surfaces MGMT error.
    let r4 = resolve_bt_disconnect_with(
        mac,
        Some(Err("open MGMT socket failed: EPERM".into())),
        3,
        false,
        || panic!("D-Bus fallback must not run when system D-Bus socket is absent"),
    );
    assert_eq!(r4.via, "mgmt");
    assert!(!r4.confirmed);
    assert_eq!(r4.error.as_deref(), Some("open MGMT socket failed: EPERM"));

    // 5) Real MGMT error when D-Bus socket IS ready -> falls back cleanly to BlueZ D-Bus.
    let r5 = resolve_bt_disconnect_with(
        mac,
        Some(Err("open MGMT socket failed: EPERM".into())),
        3,
        true,
        || BtAclDisconnectResult {
            peer_mac: Some(mac.to_string()),
            confirmed: true,
            elapsed_ms: 14,
            via: "dbus",
            error: None,
        },
    );
    assert_eq!(r5.via, "dbus");
    assert!(r5.confirmed);
    assert_eq!(r5.error, None);
}

#[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
fn wait_for_flag_clear(flag: &std::sync::atomic::AtomicBool, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if !flag.load(std::sync::atomic::Ordering::SeqCst) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
#[test]
fn spawn_rfcomm_worker_sends_iap2_detect_before_acl_connected_callback_finishes() {
    use std::io::Read;
    use std::os::fd::IntoRawFd;
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, mpsc};

    let (worker_sock, peer_sock) = UnixStream::pair().unwrap();
    peer_sock
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let peer_sock_cb = Arc::new(Mutex::new(Some(peer_sock)));

    let peer_cache = Arc::new(CountingPeerCache {
        last_bt_mac: Mutex::new(None),
        clear_calls: std::sync::atomic::AtomicUsize::new(0),
    });

    let cfg = dbus_impl::BluezConfig {
        hci: "hci0".into(),
        alias: "cprxd-test".into(),
        bt_lib_dir: PathBuf::from("/nonexistent"),
        explicit_bt_mac: Some("02:11:22:33:44:56".into()),
        wifi_bssid: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        wifi_ssid: "TestAP".into(),
        wifi_passphrase: "test-passphrase".into(),
        wifi_channel: 11,
        firmware_version: "0.1.0".into(),
        disconnect_acl_on_bootstrap: true,
        audio_output_ready: Arc::new(AtomicBool::new(true)),
        policy: Arc::new(AllowAllBtPolicy),
        peer_cache: Arc::clone(&peer_cache) as Arc<dyn BtPeerCache>,
    };
    let mfi: Arc<dyn cprx_mfi::MfiProvider> = Arc::new(cprx_mfi::MockMfiProvider::new(
        vec![0x30; 128],
        vec![0xAA; 128],
    ));
    let stop = Arc::new(AtomicBool::new(false));
    let stop_cb = Arc::clone(&stop);
    let acl_seen = Arc::new(AtomicBool::new(false));
    let acl_seen_cb = Arc::clone(&acl_seen);
    let detect_bytes = Arc::new(Mutex::new(Vec::new()));
    let detect_bytes_cb = Arc::clone(&detect_bytes);
    let (closed_tx, closed_rx) = mpsc::channel::<String>();

    let peer_mac = "58:E2:8F:45:90:A9";
    let on_status: Arc<dyn Fn(dbus_impl::BtStatusEvent) + Send + Sync> =
        Arc::new(move |ev| match ev {
            dbus_impl::BtStatusEvent::AclConnected {
                peer_mac: mac,
                source,
            } => {
                assert_eq!(mac, peer_mac);
                assert_eq!(source, dbus_impl::RfcommConnectionSource::Server);
                acl_seen_cb.store(true, Ordering::SeqCst);
                if let Some(mut sock) = peer_sock_cb.lock().unwrap().take() {
                    let mut buf = [0u8; 6];
                    sock.read_exact(&mut buf).expect(
                        "cprx-iap2-bt must write iAP2_DETECT #1 before AclConnected finishes",
                    );
                    *detect_bytes_cb.lock().unwrap() = buf.to_vec();
                    stop_cb.store(true, Ordering::SeqCst);
                }
            }
            dbus_impl::BtStatusEvent::BtBootstrapComplete {
                peer_mac: mac,
                wifi_creds_sent,
                disconnect,
                close_reason,
                ..
            } => {
                assert!(!wifi_creds_sent);
                assert!(disconnect.is_none());
                assert!(matches!(
                    close_reason,
                    crate::rfcomm_runner::RfcommCloseReason::Stop
                        | crate::rfcomm_runner::RfcommCloseReason::PeerEof
                ));
                let _ = closed_tx.send(mac);
            }
            _ => {}
        });

    let shared = dbus_impl::BluezShared::new(cfg, mfi, stop, on_status);
    let active_guard = shared
        .try_claim_active_rfcomm(peer_mac)
        .expect("fresh BluezShared must claim active_rfcomm");
    dbus_impl::spawn_rfcomm_worker(
        worker_sock.into_raw_fd(),
        peer_mac.to_string(),
        dbus_impl::RfcommConnectionSource::Server,
        false,
        &shared,
        active_guard,
    );

    assert!(acl_seen.load(Ordering::SeqCst));
    assert_eq!(
        *detect_bytes.lock().unwrap(),
        vec![0xFF, 0x55, 0x02, 0x00, 0xEE, 0x10]
    );
    assert_eq!(
        shared.state.lock().unwrap().last_connected_mac(),
        Some(peer_mac)
    );
    assert_eq!(peer_cache.last_bt_mac(), None);
    let closed_mac = closed_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("cprx-iap2-bt worker should exit cleanly after peer close");
    assert_eq!(closed_mac, peer_mac);
    // `BtBootstrapComplete` intentionally runs before `drop(_active_guard)` so downstream
    // state transitions serialize ahead of the next RFCOMM claim; wait briefly for that drop.
    assert!(
        wait_for_flag_clear(&shared.active_rfcomm, Duration::from_millis(500)),
        "active_rfcomm must clear promptly after BtBootstrapComplete returns"
    );
}

#[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
struct CountingPeerCache {
    last_bt_mac: std::sync::Mutex<Option<String>>,
    clear_calls: std::sync::atomic::AtomicUsize,
}

#[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
impl BtPeerCache for CountingPeerCache {
    fn last_bt_mac(&self) -> Option<String> {
        self.last_bt_mac.lock().unwrap().clone()
    }

    fn set_last_bt_mac(&self, peer_mac: &str) -> Result<(), String> {
        *self.last_bt_mac.lock().unwrap() = Some(peer_mac.to_ascii_uppercase());
        Ok(())
    }

    fn clear_last_bt_mac(&self) {
        self.clear_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        *self.last_bt_mac.lock().unwrap() = None;
    }

    fn rfcomm_channel(&self, _peer_mac: &str) -> Option<u8> {
        None
    }

    fn set_rfcomm_channel(&self, _peer_mac: &str, _channel: u8) -> Result<(), String> {
        Ok(())
    }

    fn remove_rfcomm_channel(&self, _peer_mac: &str) -> Result<(), String> {
        Ok(())
    }

    fn clear_rfcomm_channels(&self) {}
}

#[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
#[test]
fn request_disconnect_scopes_cache_clears_to_target_mac_and_preserves_other_phone() {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    let mac_a = "AA:BB:CC:DD:EE:01";
    let mac_b = "AA:BB:CC:DD:EE:02";
    let cache = Arc::new(CountingPeerCache {
        last_bt_mac: Mutex::new(Some(mac_a.to_string())),
        clear_calls: AtomicUsize::new(0),
    });

    let cfg = dbus_impl::BluezConfig {
        hci: "hci0".into(),
        alias: "cprxd-test".into(),
        bt_lib_dir: PathBuf::from("/nonexistent"),
        explicit_bt_mac: Some("02:11:22:33:44:56".into()),
        wifi_bssid: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
        wifi_ssid: "TestAP".into(),
        wifi_passphrase: "test-passphrase".into(),
        wifi_channel: 11,
        firmware_version: "0.1.0".into(),
        disconnect_acl_on_bootstrap: true,
        audio_output_ready: Arc::new(AtomicBool::new(true)),
        policy: Arc::new(AllowAllBtPolicy),
        peer_cache: Arc::clone(&cache) as Arc<dyn BtPeerCache>,
    };
    let mfi: Arc<dyn cprx_mfi::MfiProvider> = Arc::new(cprx_mfi::MockMfiProvider::new(
        vec![0x30; 128],
        vec![0xAA; 128],
    ));
    let shared =
        dbus_impl::BluezShared::new(cfg, mfi, Arc::new(AtomicBool::new(false)), Arc::new(|_| {}));
    shared.bluez_online.store(true, Ordering::SeqCst);
    shared
        .state
        .lock()
        .unwrap()
        .set_last_connected_mac(Some(mac_a.to_string()));
    let ctl = super::super::control::BluezControl::new(Arc::clone(&shared));

    // 1) Forgetting Phone B while Phone A is last_bt_mac & last_connected_mac preserves BOTH.
    ctl.request_disconnect(Some(mac_b.to_string()), true);
    assert_eq!(cache.clear_calls.load(Ordering::SeqCst), 0);
    assert_eq!(cache.last_bt_mac().as_deref(), Some(mac_a));
    assert_eq!(
        shared.state.lock().unwrap().last_connected_mac(),
        Some(mac_a)
    );
    assert_eq!(
        super::super::event_loop::take_pending_disconnect_targets(&shared),
        vec![mac_b.to_string()]
    );
    assert_eq!(
        shared.state.lock().unwrap().last_connected_mac(),
        Some(mac_a)
    );

    // 2) Queuing Phone B (clear_cache=true) followed by Phone A (clear_cache=false) must NOT
    //    bleed clear_cache onto Phone A and must preserve both disconnect targets.
    ctl.request_disconnect(Some(mac_b.to_string()), true);
    ctl.request_disconnect(Some(mac_a.to_string()), false);
    assert_eq!(
        super::super::event_loop::take_pending_disconnect_targets(&shared),
        vec![mac_b.to_string(), mac_a.to_string()]
    );
    assert_eq!(cache.clear_calls.load(Ordering::SeqCst), 0);
    assert_eq!(cache.last_bt_mac().as_deref(), Some(mac_a));
    assert_eq!(
        shared.state.lock().unwrap().last_connected_mac(),
        Some(mac_a)
    );

    // 3) Malformed explicit MAC fails closed without touching Phone A caches.
    ctl.request_disconnect(Some("not-a-mac".to_string()), true);
    assert!(super::super::event_loop::take_pending_disconnect_targets(&shared).is_empty());
    assert_eq!(cache.clear_calls.load(Ordering::SeqCst), 0);
    assert_eq!(cache.last_bt_mac().as_deref(), Some(mac_a));

    // 4) Forgetting Phone A clears BOTH last_bt_mac and last_connected_mac cleanly.
    ctl.request_disconnect(Some(mac_a.to_string()), true);
    assert_eq!(cache.clear_calls.load(Ordering::SeqCst), 1);
    assert_eq!(cache.last_bt_mac(), None);
    assert_eq!(shared.state.lock().unwrap().last_connected_mac(), None);
    // Even if an in-flight signal temporarily re-populates Phone A before loop drain, drain clears it.
    shared
        .state
        .lock()
        .unwrap()
        .set_last_connected_mac(Some(mac_a.to_string()));
    assert_eq!(
        super::super::event_loop::take_pending_disconnect_targets(&shared),
        vec![mac_a.to_string()]
    );
    assert_eq!(shared.state.lock().unwrap().last_connected_mac(), None);

    // 5) Unscoped disconnect (`None, clear_cache=true`) resolves target before clearing caches.
    *cache.last_bt_mac.lock().unwrap() = Some(mac_a.to_string());
    shared
        .state
        .lock()
        .unwrap()
        .set_last_connected_mac(Some(mac_a.to_string()));
    ctl.request_disconnect(None, true);
    assert_eq!(cache.clear_calls.load(Ordering::SeqCst), 2);
    assert_eq!(cache.last_bt_mac(), None);
    assert_eq!(shared.state.lock().unwrap().last_connected_mac(), None);
    assert_eq!(
        super::super::event_loop::take_pending_disconnect_targets(&shared),
        vec![mac_a.to_string()]
    );
}
