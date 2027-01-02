// SPDX-License-Identifier: GPL-3.0-or-later
//! `gps.sock`/`SendLocation` E2E tests.

use super::make_test_state;
use crate::ipc::ContinuityEvent;
use crate::session::{DaemonRtspCallbacks, spawn_continuity_loop};
use cprx_iap2::control::{CsmMessage, Iap2Event, LocationMask, MSG_LOCATION_INFO};
use cprx_iap2::nmea::nmea_xor_checksum;
use cprx_rtsp::events::ReverseEventSender;
use cprx_rtsp::server::RtspCallbacks;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

fn make_nmea(body: &str) -> String {
    format!("${body}*{:02X}", nmea_xor_checksum(body))
}

fn read_until_contains(stream: &mut UnixStream, needle: &str, timeout: Duration) -> String {
    let mut buf = [0u8; 4096];
    let mut collected = String::new();
    let deadline = Instant::now() + timeout;
    while !collected.contains(needle) && Instant::now() < deadline {
        if let Ok(n) = stream.read(&mut buf)
            && n > 0
        {
            collected.push_str(&String::from_utf8_lossy(&buf[..n]));
        }
    }
    collected
}

fn wait_for_csm_count(csms: &Arc<Mutex<Vec<Vec<u8>>>>, expected: usize) {
    let deadline = Instant::now() + Duration::from_secs(2);
    while csms.lock().unwrap().len() < expected && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(csms.lock().unwrap().len(), expected);
}

fn make_live_session(
    rtsp_cb: &DaemonRtspCallbacks,
    session_id: u64,
    cid: &str,
    ip: Ipv4Addr,
    name: &str,
) {
    let peer_ip = IpAddr::V4(ip);
    rtsp_cb.on_verified_session_peer(session_id, cid, peer_ip);
    rtsp_cb.on_pair_verify_ok(session_id, cid, peer_ip);
    rtsp_cb.on_session_live(session_id, Some(name.into()), ReverseEventSender::new());
}

fn decode_nmea_csm_strings(raw_csm: &[u8]) -> Vec<String> {
    let csm = CsmMessage::decode(raw_csm).unwrap();
    assert_eq!(csm.msg_id, MSG_LOCATION_INFO);
    csm.params
        .iter()
        .map(|(pid, val)| {
            assert_eq!(*pid, 0x0000);
            assert_eq!(
                val.last(),
                Some(&0),
                "iAP2 NMEA param must be NUL-terminated"
            );
            std::str::from_utf8(&val[..val.len() - 1])
                .unwrap()
                .to_string()
        })
        .collect()
}

fn assert_live_location_replay(
    st: &crate::session::SharedRuntimeState,
    ctrl_client: &mut UnixStream,
    expected_sid: u64,
) {
    let replay = st.initial_control_events_inner(Some(expected_sid));
    assert!(replay.iter().any(|ev| matches!(
        ev,
        ContinuityEvent::SessionState {
            connected: true,
            session_id,
            ..
        } if *session_id == expected_sid
    )));
    assert!(replay.iter().any(|ev| matches!(
        ev,
        ContinuityEvent::LocationControl { active: true, mask }
            if mask.position.gpgga && mask.position.gprmc && !mask.kinematics.gphdt
    )));
    let loc_buf = read_until_contains(
        ctrl_client,
        r#""type":"location_control","active":true"#,
        Duration::from_secs(2),
    );
    assert!(loc_buf.contains(r#""type":"location_control","active":true"#));
}

#[test]
fn gps_sock_and_send_location_end_to_end_normalizes_filters_rate_limits_and_replays_location_control()
 {
    let (dir, st, stop) = make_test_state("gps-e2e");
    let captured_csms: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_hook = Arc::clone(&captured_csms);
    st.location.set_tx_hook(Some(Arc::new(move |bytes: &[u8]| {
        cap_hook.lock().unwrap().push(bytes.to_vec());
        Ok(())
    })));

    let ctl_handle = spawn_continuity_loop(Arc::clone(&st), Arc::clone(&stop))
        .expect("cprx-control thread must spawn");
    let wait_bind = Instant::now() + Duration::from_secs(2);
    while (!st.cfg.control_sock.exists() || !st.cfg.gps_sock.exists()) && Instant::now() < wait_bind
    {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(st.cfg.control_sock.exists() && st.cfg.gps_sock.exists());

    let mut ctrl_client = UnixStream::connect(&st.cfg.control_sock).unwrap();
    ctrl_client
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let mut rx_buf = [0u8; 4096];
    let _ = ctrl_client.read(&mut rx_buf).unwrap();

    let gps_tx = UnixDatagram::unbound().unwrap();
    let gngga = make_nmea("GNGGA,120000.00,3720.0940,N,12200.5400,W,1,09,0.9,20.0,M,-32.0,M,,");
    let gnrmc = make_nmea("GNRMC,120000.00,A,3720.0940,N,12200.5400,W,10.5,90.0,010126,,,A");
    let gpvtg = make_nmea("GPVTG,90.0,T,,M,10.5,N,19.4,K,A");
    let gnhdt = make_nmea("GNHDT,180.5,T");

    // 1) While !location_active, raw gps.sock datagrams fail closed silently
    gps_tx
        .send_to(
            format!("{gngga}\r\n{gnrmc}\r\n").as_bytes(),
            &st.cfg.gps_sock,
        )
        .unwrap();
    thread::sleep(Duration::from_millis(40));
    assert!(captured_csms.lock().unwrap().is_empty());

    // 2) Live session + Phone activates LocationControl (GGA + RMC) -> replay + live IPC event
    let rtsp_cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };
    make_live_session(
        &rtsp_cb,
        1,
        "22222222-2222-4222-8222-222222222222",
        Ipv4Addr::new(198, 51, 100, 51),
        "Nav Phone",
    );
    rtsp_cb.on_wifi_iap2_event(Iap2Event::LocationControl {
        active: true,
        mask: LocationMask {
            gpgga: true,
            gprmc: true,
            gphdt: false,
        },
        raw_param_ids: vec![0x0000, 0x8001, 0x8002],
    });
    assert_live_location_replay(&st, &mut ctrl_client, 1);

    // 3) Mixed gps.sock datagram normalizes $GN->$GP, drops $GPVTG & bad checksum
    let mixed = format!("{gngga}\n{gpvtg}\n{gnrmc}\n$GPGGA,bad*00\n");
    gps_tx.send_to(mixed.as_bytes(), &st.cfg.gps_sock).unwrap();
    wait_for_csm_count(&captured_csms, 1);
    let expected_gga = format!(
        "{}\r\n",
        make_nmea("GPGGA,120000.00,3720.0940,N,12200.5400,W,1,09,0.9,20.0,M,-32.0,M,,")
    );
    let expected_rmc = format!(
        "{}\r\n",
        make_nmea("GPRMC,120000.00,A,3720.0940,N,12200.5400,W,10.5,90.0,010126,,,A")
    );
    assert_eq!(
        decode_nmea_csm_strings(&captured_csms.lock().unwrap()[0]),
        vec![expected_gga, expected_rmc]
    );

    // 4) Immediate repeat of $GNGGA within 500 ms is throttled
    gps_tx
        .send_to(format!("{gngga}\r\n").as_bytes(), &st.cfg.gps_sock)
        .unwrap();
    thread::sleep(Duration::from_millis(40));
    assert_eq!(captured_csms.lock().unwrap().len(), 1);

    // 5) Enable GPHDT + SendLocation over control.sock -> independent rate-limit slot delivers immediately
    rtsp_cb.on_wifi_iap2_event(Iap2Event::LocationControl {
        active: true,
        mask: LocationMask {
            gpgga: true,
            gprmc: true,
            gphdt: true,
        },
        raw_param_ids: vec![0x8001, 0x8002, 0x8007],
    });
    let cmd = format!(
        r#"{{"v":1,"ts_ms":42,"cmd":{{"type":"send_location","nmea_sentences":["{gnhdt}"]}}}}"#
    );
    ctrl_client
        .write_all(format!("{cmd}\n").as_bytes())
        .unwrap();
    wait_for_csm_count(&captured_csms, 2);
    assert_eq!(
        decode_nmea_csm_strings(&captured_csms.lock().unwrap()[1]),
        vec![format!("{}\r\n", make_nmea("GPHDT,180.5,T"))]
    );

    // 6) Session teardown clears location_active and broadcasts LocationControl(false)
    rtsp_cb.on_session_ended(1, "test_teardown");
    assert!(!st.location.is_active());
    let collected = read_until_contains(
        &mut ctrl_client,
        r#""type":"location_control","active":false"#,
        Duration::from_secs(2),
    );
    assert!(collected.contains(r#""type":"location_control","active":false"#));

    stop.store(true, Ordering::SeqCst);
    st.signal_shutdown_wakes();
    ctl_handle.join().expect("cprx-control join");
    let _ = std::fs::remove_dir_all(&dir);
}
