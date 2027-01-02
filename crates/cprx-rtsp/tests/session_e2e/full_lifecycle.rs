// SPDX-License-Identifier: GPL-3.0-or-later
//! Full AirPlay CarPlay RTSP lifecycle and IPC `disconnect_active()` end-to-end tests.

use crate::harness::{
    MockCallbacks, complete_pair_verify, decode_bplist, encode_bplist, free_tcp_port,
    init_paired_store, invert_keys, pair_verify_and_record, send_rtsp_and_read, wait_for_flag,
};
use cprx_hap::hkdf::derive_event_keys;
use cprx_hap::stream::HapStreamCipher;
use cprx_hid::descriptors::HID_TOUCH_UUID;
use cprx_rtsp::bplist::Plist;
use cprx_rtsp::rtsp_wire::{RtspConn, RtspResponse};
use cprx_rtsp::server::{ActiveSessionControl, spawn_rtsp_server};
use cprx_rtsp::timesync::{PT_TIMESYNC_REQ, encode_timesync_response, mono_ns_to_ntp, now_mono_ns};
use std::io;
use std::net::{TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

fn verify_encrypted_info_and_txt_airplay(conn: &mut RtspConn) -> io::Result<()> {
    let r_info = send_rtsp_and_read(conn, "GET", "/info", 3, None, &[])?;
    assert_eq!(r_info.status_code, 200);
    let info_pl = decode_bplist(&r_info.body)?;
    assert_eq!(
        info_pl.get("model").and_then(Plist::as_str),
        Some("CarPlay")
    );
    assert_eq!(
        info_pl.get("manufacturer").and_then(Plist::as_str),
        Some("cprxd")
    );
    assert_eq!(
        info_pl.get("keepAliveLowPower").and_then(Plist::as_bool),
        Some(false)
    );
    assert!(info_pl.get("vv").is_none());
    assert_eq!(
        info_pl
            .get("hidDevices")
            .and_then(Plist::as_array)
            .map(<[Plist]>::len),
        Some(5)
    );

    // GET /info with qualifier=["txtAirPlay"] must return DNS-SD TXT bytes
    let txt_req = encode_bplist(&Plist::dict(vec![(
        "qualifier",
        Plist::Array(vec![Plist::String("txtAirPlay".into())]),
    )]))?;
    let r_txt = send_rtsp_and_read(
        conn,
        "GET",
        "/info",
        30,
        Some("application/x-apple-binary-plist"),
        &txt_req,
    )?;
    assert_eq!(r_txt.status_code, 200);
    let txt_pl = decode_bplist(&r_txt.body)?;
    let txt_bytes = txt_pl
        .get("txtAirPlay")
        .and_then(Plist::as_data)
        .ok_or_else(|| io::Error::other("missing txtAirPlay bytes"))?;
    let txt_str = String::from_utf8_lossy(txt_bytes);
    assert!(txt_str.contains("deviceid=02:11:22:33:44:56"));
    assert!(txt_str.contains("features=0x"));
    Ok(())
}

fn setup_session_and_connect_events(
    conn: &mut RtspConn,
    shared: &[u8; 32],
) -> io::Result<RtspConn> {
    let ts_sock = UdpSocket::bind("127.0.0.1:0")?;
    ts_sock.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mock_timing_port = ts_sock.local_addr()?.port();
    let setup_body = encode_bplist(&Plist::dict(vec![
        ("name", Plist::String("Bench iPhone SE".into())),
        ("timingPort", Plist::UInt(u64::from(mock_timing_port))),
        (
            "features",
            Plist::Array(vec![Plist::String("enhancedRequestCarUI".into())]),
        ),
    ]))?;
    let r_setup = send_rtsp_and_read(
        conn,
        "SETUP",
        "rtsp://127.0.0.1/1",
        4,
        Some("application/x-apple-binary-plist"),
        &setup_body,
    )?;
    assert_eq!(r_setup.status_code, 200);
    let setup_pl = decode_bplist(&r_setup.body)?;
    let event_port = setup_pl
        .get("eventPort")
        .and_then(Plist::as_u64)
        .ok_or_else(|| io::Error::other("missing eventPort"))? as u16;
    let keepalive_port = setup_pl
        .get("keepAlivePort")
        .and_then(Plist::as_u64)
        .ok_or_else(|| io::Error::other("missing keepAlivePort"))? as u16;
    assert!(event_port > 0);
    assert!(keepalive_port > 0);

    // Verify TimeSync 0xD2 probe arrived with t1 in [24..32] and reply with 0xD3
    let mut ts_buf = [0u8; 64];
    let (n, src) = ts_sock.recv_from(&mut ts_buf)?;
    assert_eq!(n, 32);
    assert_eq!(ts_buf[1], PT_TIMESYNC_REQ);
    assert_eq!(&ts_buf[8..24], &[0u8; 16]);
    let t1_bytes: [u8; 8] = ts_buf[24..32]
        .try_into()
        .map_err(|_| io::Error::other("invalid t1 slice"))?;
    let t1 = u64::from_be_bytes(t1_bytes);
    assert_ne!(t1, 0);
    let now_ntp = mono_ns_to_ntp(now_mono_ns());
    let ts_resp = encode_timesync_response(t1, now_ntp, now_ntp);
    ts_sock.send_to(&ts_resp, src)?;

    // Connect mock iPhone to Reverse Event TCP port with HAP Events keys
    let ev_stream = TcpStream::connect(("127.0.0.1", event_port))?;
    ev_stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    let mut ev_conn = RtspConn::new(ev_stream);
    ev_conn.upgrade_hap(HapStreamCipher::new(invert_keys(derive_event_keys(shared))));
    Ok(ev_conn)
}

fn verify_hid_reverse_event_roundtrip(
    cb: &MockCallbacks,
    ev_conn: &mut RtspConn,
) -> io::Result<()> {
    let ev_tx = cb
        .event_tx
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone()
        .ok_or_else(|| io::Error::other("missing event_tx"))?;
    assert!(ev_tx.send_touch_hid_report_classified(
        HID_TOUCH_UUID,
        &[1, 0x90, 0x01, 0xF0, 0x00],
        true,
        false
    ));
    let hid_req = ev_conn
        .read_request()
        .map_err(|e| io::Error::other(format!("{e}")))?
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "EOF reading HID request"))?;
    assert_eq!(hid_req.method, "POST");
    assert_eq!(hid_req.uri, "/command");
    let hid_pl = decode_bplist(&hid_req.body)?;
    assert_eq!(
        hid_pl.get("type").and_then(Plist::as_str),
        Some("hidSendReport")
    );
    // hidSendReport MUST be flattened at top level (NO "params" wrapper!)
    assert!(hid_pl.get("params").is_none());
    assert_eq!(
        hid_pl.get("uuid").and_then(Plist::as_str),
        Some(HID_TOUCH_UUID)
    );
    assert_eq!(
        hid_pl.get("hidReport").and_then(Plist::as_data),
        Some(&[1u8, 0x90, 0x01, 0xF0, 0x00][..])
    );
    let ok_body = encode_bplist(&Plist::dict(vec![("status", Plist::Int(0))]))?;
    ev_conn
        .write_all_rtsp(
            &RtspResponse::ok(
                hid_req.cseq(),
                Some("application/x-apple-binary-plist"),
                ok_body,
            )
            .encode(),
        )
        .map_err(|e| io::Error::other(format!("{e}")))?;
    Ok(())
}

fn verify_modes_and_oem_commands(conn: &mut RtspConn, cb: &MockCallbacks) -> io::Result<()> {
    let cm_body = encode_bplist(&Plist::dict(vec![
        ("type", Plist::String("changeModes".into())),
        (
            "params",
            Plist::dict(vec![(
                "resources",
                Plist::Array(vec![Plist::dict(vec![
                    ("resourceID", Plist::UInt(2)),
                    ("transferType", Plist::UInt(1)),
                ])]),
            )]),
        ),
    ]))?;
    let r_cm = send_rtsp_and_read(
        conn,
        "POST",
        "/command",
        6,
        Some("application/x-apple-binary-plist"),
        &cm_body,
    )?;
    assert_eq!(r_cm.status_code, 200);
    assert_eq!(
        cb.last_modes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .map(|m| m.main_audio_entity),
        Some(1)
    );

    let oem_body = encode_bplist(&Plist::dict(vec![
        ("type", Plist::String("requestUI".into())),
        ("params", Plist::dict(vec![])),
    ]))?;
    assert_eq!(
        send_rtsp_and_read(
            conn,
            "POST",
            "/command",
            7,
            Some("application/x-apple-binary-plist"),
            &oem_body,
        )?
        .status_code,
        200
    );
    assert_eq!(cb.oem_return_taps.load(Ordering::SeqCst), 1);
    assert_eq!(
        cb.last_oem_modes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .as_ref()
            .map(|m| m.main_audio_entity),
        Some(1)
    );
    Ok(())
}

fn verify_audio_duck_and_media_controls(conn: &mut RtspConn, cb: &MockCallbacks) -> io::Result<()> {
    let duck_body = encode_bplist(&Plist::dict(vec![
        ("type", Plist::String("duckAudio".into())),
        (
            "params",
            Plist::dict(vec![
                ("volume", Plist::Real(-14.0)),
                ("durationMs", Plist::Real(250.0)),
            ]),
        ),
    ]))?;
    assert_eq!(
        send_rtsp_and_read(
            conn,
            "POST",
            "/command",
            71,
            Some("application/x-apple-binary-plist"),
            &duck_body,
        )?
        .status_code,
        200
    );
    assert_eq!(
        *cb.last_duck_db.lock().unwrap_or_else(|p| p.into_inner()),
        Some(-14.0)
    );

    let unduck_body = encode_bplist(&Plist::dict(vec![
        ("type", Plist::String("unduckAudio".into())),
        (
            "params",
            Plist::dict(vec![("durationMs", Plist::Real(250.0))]),
        ),
    ]))?;
    assert_eq!(
        send_rtsp_and_read(
            conn,
            "POST",
            "/command",
            72,
            Some("application/x-apple-binary-plist"),
            &unduck_body,
        )?
        .status_code,
        200
    );
    assert_eq!(
        *cb.last_unduck_db.lock().unwrap_or_else(|p| p.into_inner()),
        Some(0.0)
    );

    assert_eq!(
        send_rtsp_and_read(conn, "PAUSE", "rtsp://127.0.0.1/1", 73, None, &[])?.status_code,
        200
    );
    assert_eq!(
        send_rtsp_and_read(conn, "FLUSHBUFFERED", "rtsp://127.0.0.1/1", 74, None, &[])?.status_code,
        200
    );
    assert_eq!(cb.flush_events.load(Ordering::SeqCst), 1);

    let r_vol = send_rtsp_and_read(
        conn,
        "GET_PARAMETER",
        "rtsp://127.0.0.1/1",
        75,
        Some("text/parameters"),
        b"volume\r\n",
    )?;
    assert_eq!(r_vol.status_code, 200);
    assert_eq!(r_vol.body, b"volume: 0.000000\r\n");
    Ok(())
}

fn verify_unauthenticated_stray_client_rejected(port: u16, cb: &MockCallbacks) -> io::Result<()> {
    {
        let stray = TcpStream::connect(("127.0.0.1", port))?;
        stray.set_read_timeout(Some(Duration::from_secs(2)))?;
        let mut stray_conn = RtspConn::new(stray);
        for (method, uri, cseq) in [
            ("SETUP", "rtsp://127.0.0.1/1", 1),
            ("RECORD", "rtsp://127.0.0.1/1", 2),
            ("FLUSH", "rtsp://127.0.0.1/1", 3),
            ("FLUSHBUFFERED", "rtsp://127.0.0.1/1", 4),
            ("PAUSE", "rtsp://127.0.0.1/1", 5),
            ("GET_PARAMETER", "rtsp://127.0.0.1/1", 6),
            ("POST", "/feedback", 7),
            ("POST", "/command", 8),
            ("TEARDOWN", "rtsp://127.0.0.1/1", 9),
        ] {
            let r = send_rtsp_and_read(&mut stray_conn, method, uri, cseq, None, &[])?;
            assert_eq!(
                r.status_code, 470,
                "unauthenticated {method} {uri} must return 470"
            );
        }
    }
    std::thread::sleep(Duration::from_millis(50));
    assert!(!cb.session_ended.load(Ordering::SeqCst));
    assert_eq!(cb.screen_teardowns.load(Ordering::SeqCst), 0);
    assert_eq!(cb.audio_teardowns.load(Ordering::SeqCst), 0);
    Ok(())
}

#[test]
fn full_airplay_carplay_rtsp_pair_verify_setup_events_and_teardown_e2e() {
    let ctrl_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    let (tmp, store, ctrl_sk) = init_paired_store("full", ctrl_id, 0x33).unwrap();
    let cb = Arc::new(MockCallbacks::new(
        store.device_id().to_string(),
        store.public_key_bytes(),
    ));

    let port = free_tcp_port().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    spawn_rtsp_server(
        port,
        0,
        Arc::new(Mutex::new(store)),
        None,
        cb.clone(),
        ActiveSessionControl::new(),
        Arc::clone(&stop),
    )
    .unwrap();

    // 1. HAP Pair-Verify M1..M4 -> HAP Control upgrade
    let (mut conn, shared) = complete_pair_verify(port, ctrl_id, &ctrl_sk, 0x11).unwrap();

    // 2. Encrypted GET /info & qualifier=["txtAirPlay"]
    verify_encrypted_info_and_txt_airplay(&mut conn).unwrap();

    // 3. Encrypted Initial SETUP + TimeSync 0xD2/0xD3 + Reverse Event TCP
    let mut ev_conn = setup_session_and_connect_events(&mut conn, &shared).unwrap();

    // 4. RECORD -> 200 OK sent first, then session_live callback fires immediately
    assert_eq!(
        send_rtsp_and_read(&mut conn, "RECORD", "rtsp://127.0.0.1/1", 5, None, &[])
            .unwrap()
            .status_code,
        200
    );
    assert!(wait_for_flag(
        &cb.session_live,
        50,
        Duration::from_millis(5)
    ));

    // 5. HID touch report roundtrip over Reverse Event TCP
    verify_hid_reverse_event_roundtrip(&cb, &mut ev_conn).unwrap();

    // 6. changeModes, requestUI, duckAudio, unduckAudio, PAUSE, FLUSHBUFFERED, GET_PARAMETER
    verify_modes_and_oem_commands(&mut conn, &cb).unwrap();
    verify_audio_duck_and_media_controls(&mut conn, &cb).unwrap();

    // 7. Stray unauthenticated TCP client receives 470 without disrupting active session
    verify_unauthenticated_stray_client_rejected(port, &cb).unwrap();
    assert_eq!(
        send_rtsp_and_read(&mut conn, "POST", "/feedback", 8, None, &[])
            .unwrap()
            .status_code,
        200
    );

    // 8. TEARDOWN -> clean session end
    assert_eq!(
        send_rtsp_and_read(&mut conn, "TEARDOWN", "rtsp://127.0.0.1/1", 9, None, &[])
            .unwrap()
            .status_code,
        200
    );
    assert!(wait_for_flag(
        &cb.session_ended,
        50,
        Duration::from_millis(20)
    ));
    assert_eq!(
        cb.last_end_reason.lock().unwrap().as_deref(),
        Some("teardown")
    );
    assert_eq!(cb.screen_teardowns.load(Ordering::SeqCst), 1);
    assert_eq!(cb.audio_teardowns.load(Ordering::SeqCst), 3);

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn disconnect_active_triggers_full_screen_audio_and_session_teardown() {
    let ctrl_id = "11111111-2222-3333-4444-555555555555";
    let (tmp, store, ctrl_sk) = init_paired_store("disc", ctrl_id, 0x44).unwrap();
    let cb = Arc::new(MockCallbacks::new(
        store.device_id().to_string(),
        store.public_key_bytes(),
    ));

    let port = free_tcp_port().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let session_ctl = ActiveSessionControl::new();
    spawn_rtsp_server(
        port,
        0,
        Arc::new(Mutex::new(store)),
        None,
        cb.clone(),
        session_ctl.clone(),
        Arc::clone(&stop),
    )
    .unwrap();

    let _conn = pair_verify_and_record(port, ctrl_id, &ctrl_sk, 0x22).unwrap();
    assert!(session_ctl.is_active());

    // Invoke IPC DisconnectSession path (`disconnect_active()`):
    // must immediately mark `is_active() == false` AND run full screen/audio/session teardown!
    session_ctl.disconnect_active();
    assert!(!session_ctl.is_active());

    assert!(wait_for_flag(
        &cb.session_ended,
        50,
        Duration::from_millis(20)
    ));
    assert_eq!(
        cb.last_end_reason.lock().unwrap().as_deref(),
        Some("ipc_disconnect"),
        "disconnect_active() must report classified ipc_disconnect instead of generic eof"
    );
    assert_eq!(cb.screen_teardowns.load(Ordering::SeqCst), 1);
    assert_eq!(cb.audio_teardowns.load(Ordering::SeqCst), 3);

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_file(&tmp);
}
