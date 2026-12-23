// SPDX-License-Identifier: GPL-3.0-or-later
//! End-to-end loopback TCP/UDP integration test of the full AirPlay CarPlay RTSP lifecycle:
//! HAP Pair-Verify M1..M4 -> HAP-encrypted `GET /info` -> Initial `SETUP` (`eventPort` +
//! `timingPort`) -> Stream `SETUP` -> `RECORD` -> Reverse Event TCP stop-and-wait `hidSendReport`
//! -> `POST /command` (`changeModes`, hot-screen `requestUI`, `duckAudio`/`unduckAudio`) ->
//! `POST /feedback` -> `TEARDOWN`.

use cprx_hap::aead::{self, hap_label_nonce};
use cprx_hap::hkdf::{ChannelKeys, derive_control_keys, derive_event_keys, hkdf_sha512_32};
use cprx_hap::store::PairingStore;
use cprx_hap::stream::HapStreamCipher;
use cprx_hap::tlv8;
use cprx_hid::descriptors::{HID_TOUCH_UUID, KnobProfile};
use cprx_iap2::control::{Iap2Event, Iap2SessionConfig};
use cprx_rtsp::bplist::{self, Plist};
use cprx_rtsp::events::ReverseEventSender;
use cprx_rtsp::info::{AccessoryInfoConfig, DISPLAY_FEATURES_DEFAULT};
use cprx_rtsp::rtsp_wire::{RtspConn, RtspResponse, encode_rtsp_request};
use cprx_rtsp::server::{
    ActiveSessionControl, AudioStreamPorts, AudioStreamSetup, RtspCallbacks, ScreenStreamSetup,
    WireModesState, spawn_rtsp_server,
};
use cprx_rtsp::timesync::{PT_TIMESYNC_REQ, encode_timesync_response, mono_ns_to_ntp, now_mono_ns};
use ed25519_dalek::{Signer, SigningKey};
use std::io;
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use x25519_dalek::{PublicKey, StaticSecret};

struct MockCallbacks {
    pi_uuid: String,
    pk_bytes: [u8; 32],
    session_live: AtomicBool,
    session_ended: AtomicBool,
    screen_teardowns: AtomicU32,
    audio_teardowns: AtomicU32,
    oem_return_taps: AtomicU32,
    duck_events: AtomicU32,
    unduck_events: AtomicU32,
    flush_events: AtomicU32,
    last_duck_db: Mutex<Option<f64>>,
    last_unduck_db: Mutex<Option<f64>>,
    last_oem_modes: Mutex<Option<WireModesState>>,
    event_tx: Mutex<Option<ReverseEventSender>>,
    last_modes: Mutex<Option<WireModesState>>,
    last_end_reason: Mutex<Option<String>>,
}

impl RtspCallbacks for MockCallbacks {
    fn info_config(&self) -> AccessoryInfoConfig {
        AccessoryInfoConfig {
            device_id_mac: "02:11:22:33:44:56".into(),
            bt_mac: "02:11:22:33:44:55".into(),
            features: (0x61u64 << 32) | 0x4454_0380u64,
            status_flags: 0x04,
            model: "CarPlay".into(),
            name: "CarPlay".into(),
            source_version: "320.20".into(),
            protocol_version: "1.0".into(),
            pi_uuid: self.pi_uuid.clone(),
            pk_bytes: self.pk_bytes,
            night_mode: false,
            right_hand_drive: false,
            display_width: 800,
            display_height: 480,
            display_features: DISPLAY_FEATURES_DEFAULT,
            max_fps: 60,
            primary_input_device: 3,
            hid_multitouch: true,
            knob_profile: KnobProfile::Full,
            oem_icon_label: "Car".into(),
            oem_icons: Vec::new(),
            advertise_aac_lc: true,
            advertise_opus: true,
        }
    }

    fn wifi_iap2_config(&self) -> Option<Iap2SessionConfig> {
        None
    }

    fn ev_ac_vo(&self) -> bool {
        true
    }

    fn oem_return_take_screen(&self) -> bool {
        false
    }

    fn on_pair_verify_failed(&self, _reason: &str) {}
    fn on_rtsp_setup_start(&self, _device_name: Option<&str>) {}

    fn on_session_live(&self, _device_name: Option<String>, event_tx: ReverseEventSender) {
        *self.event_tx.lock().unwrap() = Some(event_tx);
        self.session_live.store(true, Ordering::SeqCst);
    }

    fn on_session_ended(&self, reason: &str) {
        *self.last_end_reason.lock().unwrap() = Some(reason.to_string());
        self.session_ended.store(true, Ordering::SeqCst);
    }

    fn on_setup_screen(&self, _setup: ScreenStreamSetup) -> io::Result<u16> {
        Ok(51001)
    }
    fn on_teardown_screen(&self) {
        self.screen_teardowns.fetch_add(1, Ordering::SeqCst);
    }

    fn on_setup_audio(&self, setup: AudioStreamSetup) -> io::Result<AudioStreamPorts> {
        let want_ctrl = setup.stream_type == 102 || setup.peer_control_port.is_some();
        Ok(AudioStreamPorts {
            data_port: 51002,
            control_port: want_ctrl.then_some(51003),
        })
    }
    fn on_teardown_audio(&self, _stream_type: u8) {
        self.audio_teardowns.fetch_add(1, Ordering::SeqCst);
    }
    fn on_flush_audio(&self) {
        self.flush_events.fetch_add(1, Ordering::SeqCst);
    }

    fn on_duck_audio(&self, volume_db: f64, _duration_ms: f64) {
        *self.last_duck_db.lock().unwrap() = Some(volume_db);
        self.duck_events.fetch_add(1, Ordering::SeqCst);
    }

    fn on_unduck_audio(&self, volume_db: f64, _duration_ms: f64) {
        *self.last_unduck_db.lock().unwrap() = Some(volume_db);
        self.unduck_events.fetch_add(1, Ordering::SeqCst);
    }

    fn on_modes_changed(&self, modes: &WireModesState) {
        *self.last_modes.lock().unwrap() = Some(modes.clone());
    }

    fn on_oem_return_icon(&self, modes: &WireModesState) {
        *self.last_oem_modes.lock().unwrap() = Some(modes.clone());
        self.oem_return_taps.fetch_add(1, Ordering::SeqCst);
    }

    fn on_hid_set_input_mode(&self, _uuid: &str, _mode: u8) {}
    fn on_disable_bluetooth(&self, _device_id: &str) {}
    fn on_wifi_iap2_event(&self, _event: Iap2Event) {}
    fn on_log_info(&self, _msg: &str) {}
}

fn free_tcp_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

fn invert_keys(k: ChannelKeys) -> ChannelKeys {
    ChannelKeys {
        server_read_key: k.server_write_key,
        server_write_key: k.server_read_key,
    }
}

#[test]
fn full_airplay_carplay_rtsp_pair_verify_setup_events_and_teardown_e2e() {
    // 1. Provision PairingStore with a paired mock iPhone controller
    let tmp = std::env::temp_dir().join(format!("cprxd-e2e-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut store = PairingStore::load_or_init(&tmp).unwrap();
    let ctrl_id = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    let ctrl_sk = SigningKey::from_bytes(&[0x33u8; 32]);
    let ctrl_pk = ctrl_sk.verifying_key().to_bytes();
    store
        .upsert_controller(ctrl_id.to_string(), ctrl_pk)
        .unwrap();

    let cb = Arc::new(MockCallbacks {
        pi_uuid: store.device_id().to_string(),
        pk_bytes: store.public_key_bytes(),
        session_live: AtomicBool::new(false),
        session_ended: AtomicBool::new(false),
        screen_teardowns: AtomicU32::new(0),
        audio_teardowns: AtomicU32::new(0),
        oem_return_taps: AtomicU32::new(0),
        duck_events: AtomicU32::new(0),
        unduck_events: AtomicU32::new(0),
        flush_events: AtomicU32::new(0),
        last_duck_db: Mutex::new(None),
        last_unduck_db: Mutex::new(None),
        last_oem_modes: Mutex::new(None),
        event_tx: Mutex::new(None),
        last_modes: Mutex::new(None),
        last_end_reason: Mutex::new(None),
    });

    let port = free_tcp_port();
    let stop = Arc::new(AtomicBool::new(false));
    let session_ctl = ActiveSessionControl::new();
    spawn_rtsp_server(
        port,
        0,
        Arc::new(Mutex::new(store)),
        None,
        cb.clone(),
        session_ctl,
        Arc::clone(&stop),
    )
    .unwrap();

    // 2. Connect mock iPhone RTSP TCP client and run HAP Pair-Verify M1..M4
    let stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut conn = RtspConn::new(stream);

    let a_sec = StaticSecret::from([0x11u8; 32]);
    let a_pub = PublicKey::from(&a_sec).to_bytes();
    let m1 = tlv8::encode(&[(tlv8::TAG_STATE, &[1]), (tlv8::TAG_PUBLIC_KEY, &a_pub)]);
    conn.write_all_rtsp(&encode_rtsp_request(
        "POST",
        "/pair-verify",
        1,
        Some("application/octet-stream"),
        &m1,
    ))
    .unwrap();
    let r_m2 = conn.read_response().unwrap().unwrap();
    assert_eq!(r_m2.status_code, 200);
    let m2_items = tlv8::decode(&r_m2.body).unwrap();
    let b_pub: [u8; 32] = tlv8::find(&m2_items, tlv8::TAG_PUBLIC_KEY)
        .unwrap()
        .try_into()
        .unwrap();
    let shared = *a_sec.diffie_hellman(&PublicKey::from(b_pub)).as_bytes();
    let sess_key = hkdf_sha512_32(
        &shared,
        b"Pair-Verify-Encrypt-Salt",
        b"Pair-Verify-Encrypt-Info",
    );

    let mut ctrl_info = Vec::new();
    ctrl_info.extend_from_slice(&a_pub);
    ctrl_info.extend_from_slice(ctrl_id.as_bytes());
    ctrl_info.extend_from_slice(&b_pub);
    let sig = ctrl_sk.sign(&ctrl_info).to_bytes();
    let sub_m3 = tlv8::encode(&[
        (tlv8::TAG_IDENTIFIER, ctrl_id.as_bytes()),
        (tlv8::TAG_SIGNATURE, &sig),
    ]);
    let enc_m3 = aead::seal_vec(&sess_key, &hap_label_nonce(b"PV-Msg03"), &[], &sub_m3);
    let m3 = tlv8::encode(&[(tlv8::TAG_STATE, &[3]), (tlv8::TAG_ENCRYPTED_DATA, &enc_m3)]);
    conn.write_all_rtsp(&encode_rtsp_request(
        "POST",
        "/pair-verify",
        2,
        Some("application/octet-stream"),
        &m3,
    ))
    .unwrap();
    let r_m4 = conn.read_response().unwrap().unwrap();
    assert_eq!(r_m4.status_code, 200);

    // Upgrade client RTSP socket to HAP Control encryption!
    conn.upgrade_hap(HapStreamCipher::new(invert_keys(derive_control_keys(
        &shared,
    ))));

    // 3. Encrypted GET /info
    conn.write_all_rtsp(&encode_rtsp_request("GET", "/info", 3, None, &[]))
        .unwrap();
    let r_info = conn.read_response().unwrap().unwrap();
    assert_eq!(r_info.status_code, 200);
    let info_pl = bplist::decode(&r_info.body).unwrap();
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
            .unwrap()
            .len(),
        5
    );

    // 3b. P1-7: GET /info with qualifier=["txtAirPlay"] must return DNS-SD TXT bytes
    let txt_req = bplist::encode(&Plist::dict(vec![(
        "qualifier",
        Plist::Array(vec![Plist::String("txtAirPlay".into())]),
    )]))
    .unwrap();
    conn.write_all_rtsp(&encode_rtsp_request(
        "GET",
        "/info",
        30,
        Some("application/x-apple-binary-plist"),
        &txt_req,
    ))
    .unwrap();
    let r_txt = conn.read_response().unwrap().unwrap();
    assert_eq!(r_txt.status_code, 200);
    let txt_pl = bplist::decode(&r_txt.body).unwrap();
    let txt_bytes = txt_pl
        .get("txtAirPlay")
        .and_then(Plist::as_data)
        .expect("txtAirPlay bytes");
    let txt_str = String::from_utf8_lossy(txt_bytes);
    assert!(txt_str.contains("deviceid=02:11:22:33:44:56"));
    assert!(txt_str.contains("features=0x"));

    // 4. Encrypted Initial SETUP with local mock TimeSync UDP responder
    let ts_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    ts_sock
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mock_timing_port = ts_sock.local_addr().unwrap().port();
    let setup_body = bplist::encode(&Plist::dict(vec![
        ("name", Plist::String("Bench iPhone SE".into())),
        ("timingPort", Plist::UInt(u64::from(mock_timing_port))),
        (
            "features",
            Plist::Array(vec![Plist::String("enhancedRequestCarUI".into())]),
        ),
    ]))
    .unwrap();
    conn.write_all_rtsp(&encode_rtsp_request(
        "SETUP",
        "rtsp://127.0.0.1/1",
        4,
        Some("application/x-apple-binary-plist"),
        &setup_body,
    ))
    .unwrap();
    let r_setup = conn.read_response().unwrap().unwrap();
    assert_eq!(r_setup.status_code, 200);
    let setup_pl = bplist::decode(&r_setup.body).unwrap();
    let event_port = setup_pl.get("eventPort").and_then(Plist::as_u64).unwrap() as u16;
    let keepalive_port = setup_pl
        .get("keepAlivePort")
        .and_then(Plist::as_u64)
        .unwrap() as u16;
    assert!(event_port > 0);
    assert!(keepalive_port > 0);

    // Verify TimeSync 0xD2 probe arrived with t1 in [24..32] and reply with 0xD3
    let mut ts_buf = [0u8; 64];
    let (n, src) = ts_sock.recv_from(&mut ts_buf).unwrap();
    assert_eq!(n, 32);
    assert_eq!(ts_buf[1], PT_TIMESYNC_REQ);
    assert_eq!(&ts_buf[8..24], &[0u8; 16]);
    let t1 = u64::from_be_bytes(ts_buf[24..32].try_into().unwrap());
    assert_ne!(t1, 0);
    let now_ntp = mono_ns_to_ntp(now_mono_ns());
    let ts_resp = encode_timesync_response(t1, now_ntp, now_ntp);
    ts_sock.send_to(&ts_resp, src).unwrap();

    // Connect mock iPhone to Reverse Event TCP port with HAP Events keys
    let ev_stream = TcpStream::connect(("127.0.0.1", event_port)).unwrap();
    ev_stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut ev_conn = RtspConn::new(ev_stream);
    ev_conn.upgrade_hap(HapStreamCipher::new(invert_keys(derive_event_keys(
        &shared,
    ))));

    // 5. RECORD -> 200 OK sent first, then session_live callback fires immediately
    conn.write_all_rtsp(&encode_rtsp_request(
        "RECORD",
        "rtsp://127.0.0.1/1",
        5,
        None,
        &[],
    ))
    .unwrap();
    assert_eq!(conn.read_response().unwrap().unwrap().status_code, 200);
    for _ in 0..50 {
        if cb.session_live.load(Ordering::SeqCst) {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(cb.session_live.load(Ordering::SeqCst));

    // 6. Send HID touch report from receiver -> verify encrypted POST /command on Reverse Event TCP!
    let ev_tx = cb.event_tx.lock().unwrap().clone().unwrap();
    assert!(ev_tx.send_touch_hid_report(HID_TOUCH_UUID, &[1, 0x90, 0x01, 0xF0, 0x00], true));
    let hid_req = ev_conn.read_request().unwrap().unwrap();
    assert_eq!(hid_req.method, "POST");
    assert_eq!(hid_req.uri, "/command");
    let hid_pl = bplist::decode(&hid_req.body).unwrap();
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
    let ok_body = bplist::encode(&Plist::dict(vec![("status", Plist::Int(0))])).unwrap();
    ev_conn
        .write_all_rtsp(
            &RtspResponse::ok(
                hid_req.cseq(),
                Some("application/x-apple-binary-plist"),
                ok_body,
            )
            .encode(),
        )
        .unwrap();

    // 7. iPhone sends changeModes(Take MainAudio), hot-screen requestUI, duckAudio, unduckAudio
    let cm_body = bplist::encode(&Plist::dict(vec![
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
    ]))
    .unwrap();
    conn.write_all_rtsp(&encode_rtsp_request(
        "POST",
        "/command",
        6,
        Some("application/x-apple-binary-plist"),
        &cm_body,
    ))
    .unwrap();
    let r_cm = conn.read_response().unwrap().unwrap();
    assert_eq!(r_cm.status_code, 200);
    assert_eq!(
        cb.last_modes
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .main_audio_entity,
        1
    );

    let oem_body = bplist::encode(&Plist::dict(vec![
        ("type", Plist::String("requestUI".into())),
        ("params", Plist::dict(vec![])),
    ]))
    .unwrap();
    conn.write_all_rtsp(&encode_rtsp_request(
        "POST",
        "/command",
        7,
        Some("application/x-apple-binary-plist"),
        &oem_body,
    ))
    .unwrap();
    assert_eq!(conn.read_response().unwrap().unwrap().status_code, 200);
    assert_eq!(cb.oem_return_taps.load(Ordering::SeqCst), 1);
    assert_eq!(
        cb.last_oem_modes
            .lock()
            .unwrap()
            .as_ref()
            .unwrap()
            .main_audio_entity,
        1
    );

    // 7a. P0-1 & P1-7: duckAudio (-14 dB), unduckAudio (0 dB), PAUSE, FLUSHBUFFERED, GET_PARAMETER volume
    let duck_body = bplist::encode(&Plist::dict(vec![
        ("type", Plist::String("duckAudio".into())),
        (
            "params",
            Plist::dict(vec![
                ("volume", Plist::Real(-14.0)),
                ("durationMs", Plist::Real(250.0)),
            ]),
        ),
    ]))
    .unwrap();
    conn.write_all_rtsp(&encode_rtsp_request(
        "POST",
        "/command",
        71,
        Some("application/x-apple-binary-plist"),
        &duck_body,
    ))
    .unwrap();
    assert_eq!(conn.read_response().unwrap().unwrap().status_code, 200);
    assert_eq!(*cb.last_duck_db.lock().unwrap(), Some(-14.0));

    let unduck_body = bplist::encode(&Plist::dict(vec![
        ("type", Plist::String("unduckAudio".into())),
        (
            "params",
            Plist::dict(vec![("durationMs", Plist::Real(250.0))]),
        ),
    ]))
    .unwrap();
    conn.write_all_rtsp(&encode_rtsp_request(
        "POST",
        "/command",
        72,
        Some("application/x-apple-binary-plist"),
        &unduck_body,
    ))
    .unwrap();
    assert_eq!(conn.read_response().unwrap().unwrap().status_code, 200);
    assert_eq!(*cb.last_unduck_db.lock().unwrap(), Some(0.0));

    conn.write_all_rtsp(&encode_rtsp_request(
        "PAUSE",
        "rtsp://127.0.0.1/1",
        73,
        None,
        &[],
    ))
    .unwrap();
    assert_eq!(conn.read_response().unwrap().unwrap().status_code, 200);

    conn.write_all_rtsp(&encode_rtsp_request(
        "FLUSHBUFFERED",
        "rtsp://127.0.0.1/1",
        74,
        None,
        &[],
    ))
    .unwrap();
    assert_eq!(conn.read_response().unwrap().unwrap().status_code, 200);
    assert_eq!(cb.flush_events.load(Ordering::SeqCst), 1);

    conn.write_all_rtsp(&encode_rtsp_request(
        "GET_PARAMETER",
        "rtsp://127.0.0.1/1",
        75,
        Some("text/parameters"),
        b"volume\r\n",
    ))
    .unwrap();
    let r_vol = conn.read_response().unwrap().unwrap();
    assert_eq!(r_vol.status_code, 200);
    assert_eq!(r_vol.body, b"volume: 0.000000\r\n");

    // 7b. Security check (P0-1): stray unauthenticated TCP client trying SETUP/TEARDOWN/RECORD
    //     MUST receive 470 and MUST NOT hijack or tear down the active CarPlay session!
    {
        let stray = TcpStream::connect(("127.0.0.1", port)).unwrap();
        stray
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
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
            stray_conn
                .write_all_rtsp(&encode_rtsp_request(method, uri, cseq, None, &[]))
                .unwrap();
            let r = stray_conn.read_response().unwrap().unwrap();
            assert_eq!(
                r.status_code, 470,
                "unauthenticated {method} {uri} must return 470"
            );
        }
        // Drop stray TCP socket and verify active session is 100% undisturbed!
    }
    std::thread::sleep(Duration::from_millis(50));
    assert!(!cb.session_ended.load(Ordering::SeqCst));
    assert_eq!(cb.screen_teardowns.load(Ordering::SeqCst), 0);
    assert_eq!(cb.audio_teardowns.load(Ordering::SeqCst), 0);
    conn.write_all_rtsp(&encode_rtsp_request("POST", "/feedback", 8, None, &[]))
        .unwrap();
    assert_eq!(conn.read_response().unwrap().unwrap().status_code, 200);

    // 8. TEARDOWN -> clean session end
    conn.write_all_rtsp(&encode_rtsp_request(
        "TEARDOWN",
        "rtsp://127.0.0.1/1",
        9,
        None,
        &[],
    ))
    .unwrap();
    assert_eq!(conn.read_response().unwrap().unwrap().status_code, 200);

    for _ in 0..50 {
        if cb.session_ended.load(Ordering::SeqCst) {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(cb.session_ended.load(Ordering::SeqCst));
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
    let tmp = std::env::temp_dir().join(format!("cprxd-e2e-disc-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut store = PairingStore::load_or_init(&tmp).unwrap();
    let ctrl_id = "11111111-2222-3333-4444-555555555555";
    let ctrl_sk = SigningKey::from_bytes(&[0x44u8; 32]);
    store
        .upsert_controller(ctrl_id.to_string(), ctrl_sk.verifying_key().to_bytes())
        .unwrap();

    let cb = Arc::new(MockCallbacks {
        pi_uuid: store.device_id().to_string(),
        pk_bytes: store.public_key_bytes(),
        session_live: AtomicBool::new(false),
        session_ended: AtomicBool::new(false),
        screen_teardowns: AtomicU32::new(0),
        audio_teardowns: AtomicU32::new(0),
        oem_return_taps: AtomicU32::new(0),
        duck_events: AtomicU32::new(0),
        unduck_events: AtomicU32::new(0),
        flush_events: AtomicU32::new(0),
        last_duck_db: Mutex::new(None),
        last_unduck_db: Mutex::new(None),
        last_oem_modes: Mutex::new(None),
        event_tx: Mutex::new(None),
        last_modes: Mutex::new(None),
        last_end_reason: Mutex::new(None),
    });

    let port = free_tcp_port();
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

    // Complete Pair-Verify M1..M4 + RECORD
    let stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut conn = RtspConn::new(stream);
    let a_sec = StaticSecret::from([0x22u8; 32]);
    let a_pub = PublicKey::from(&a_sec).to_bytes();
    let m1 = tlv8::encode(&[(tlv8::TAG_STATE, &[1]), (tlv8::TAG_PUBLIC_KEY, &a_pub)]);
    conn.write_all_rtsp(&encode_rtsp_request(
        "POST",
        "/pair-verify",
        1,
        Some("application/octet-stream"),
        &m1,
    ))
    .unwrap();
    let r_m2 = conn.read_response().unwrap().unwrap();
    assert_eq!(r_m2.status_code, 200);
    let m2_items = tlv8::decode(&r_m2.body).unwrap();
    let b_pub: [u8; 32] = tlv8::find(&m2_items, tlv8::TAG_PUBLIC_KEY)
        .unwrap()
        .try_into()
        .unwrap();
    let shared = *a_sec.diffie_hellman(&PublicKey::from(b_pub)).as_bytes();
    let sess_key = hkdf_sha512_32(
        &shared,
        b"Pair-Verify-Encrypt-Salt",
        b"Pair-Verify-Encrypt-Info",
    );
    let mut ctrl_info = Vec::new();
    ctrl_info.extend_from_slice(&a_pub);
    ctrl_info.extend_from_slice(ctrl_id.as_bytes());
    ctrl_info.extend_from_slice(&b_pub);
    let sig = ctrl_sk.sign(&ctrl_info).to_bytes();
    let sub_m3 = tlv8::encode(&[
        (tlv8::TAG_IDENTIFIER, ctrl_id.as_bytes()),
        (tlv8::TAG_SIGNATURE, &sig),
    ]);
    let enc_m3 = aead::seal_vec(&sess_key, &hap_label_nonce(b"PV-Msg03"), &[], &sub_m3);
    let m3 = tlv8::encode(&[(tlv8::TAG_STATE, &[3]), (tlv8::TAG_ENCRYPTED_DATA, &enc_m3)]);
    conn.write_all_rtsp(&encode_rtsp_request(
        "POST",
        "/pair-verify",
        2,
        Some("application/octet-stream"),
        &m3,
    ))
    .unwrap();
    assert_eq!(conn.read_response().unwrap().unwrap().status_code, 200);
    conn.upgrade_hap(HapStreamCipher::new(invert_keys(derive_control_keys(
        &shared,
    ))));

    conn.write_all_rtsp(&encode_rtsp_request(
        "RECORD",
        "rtsp://127.0.0.1/1",
        3,
        None,
        &[],
    ))
    .unwrap();
    assert_eq!(conn.read_response().unwrap().unwrap().status_code, 200);
    assert!(session_ctl.is_active());

    // Invoke IPC DisconnectSession path (`disconnect_active()`):
    // must immediately mark `is_active() == false` AND run full screen/audio/session teardown!
    session_ctl.disconnect_active();
    assert!(!session_ctl.is_active());

    for _ in 0..50 {
        if cb.session_ended.load(Ordering::SeqCst) {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(cb.session_ended.load(Ordering::SeqCst));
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

#[test]
fn ios_18_26_wire_fixture_txt_airplay_pause_flushbuffered_volume_and_duck_db_e2e() {
    let fixture = include_str!("../../../fixtures/ios_wire_15_18_26.json");
    assert!(fixture.contains("\"txtAirPlay\""));
    assert!(fixture.contains("\"FLUSHBUFFERED\""));
    assert!(fixture.contains("\"PAUSE\""));
    assert!(fixture.contains("\"GET_PARAMETER\""));

    let tmp = std::env::temp_dir().join(format!("cprxd-e2e-ios26-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut store = PairingStore::load_or_init(&tmp).unwrap();
    let ctrl_id = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
    let ctrl_sk = SigningKey::from_bytes(&[0x55u8; 32]);
    store
        .upsert_controller(ctrl_id.to_string(), ctrl_sk.verifying_key().to_bytes())
        .unwrap();

    let cb = Arc::new(MockCallbacks {
        pi_uuid: store.device_id().to_string(),
        pk_bytes: store.public_key_bytes(),
        session_live: AtomicBool::new(false),
        session_ended: AtomicBool::new(false),
        screen_teardowns: AtomicU32::new(0),
        audio_teardowns: AtomicU32::new(0),
        oem_return_taps: AtomicU32::new(0),
        duck_events: AtomicU32::new(0),
        unduck_events: AtomicU32::new(0),
        flush_events: AtomicU32::new(0),
        last_duck_db: Mutex::new(None),
        last_unduck_db: Mutex::new(None),
        last_oem_modes: Mutex::new(None),
        event_tx: Mutex::new(None),
        last_modes: Mutex::new(None),
        last_end_reason: Mutex::new(None),
    });

    let port = free_tcp_port();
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

    // Unauthenticated iOS 18/26 pre-pair GET /info qualifier=["txtAirPlay"] succeeds (200), while
    // every session-mutating / media method (SETUP, RECORD, PAUSE, FLUSH, FLUSHBUFFERED,
    // GET_PARAMETER, TEARDOWN) MUST return 470!
    {
        let raw = TcpStream::connect(("127.0.0.1", port)).unwrap();
        raw.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut raw_conn = RtspConn::new(raw);
        let txt_req = bplist::encode(&Plist::dict(vec![(
            "qualifier",
            Plist::Array(vec![Plist::String("txtAirPlay".into())]),
        )]))
        .unwrap();
        raw_conn
            .write_all_rtsp(&encode_rtsp_request(
                "GET",
                "/info",
                1,
                Some("application/x-apple-binary-plist"),
                &txt_req,
            ))
            .unwrap();
        assert_eq!(raw_conn.read_response().unwrap().unwrap().status_code, 200);
        for (idx, method) in [
            "SETUP",
            "RECORD",
            "PAUSE",
            "FLUSH",
            "FLUSHBUFFERED",
            "GET_PARAMETER",
            "TEARDOWN",
        ]
        .iter()
        .enumerate()
        {
            raw_conn
                .write_all_rtsp(&encode_rtsp_request(
                    method,
                    "rtsp://127.0.0.1/1",
                    (idx + 2) as u32,
                    None,
                    &[],
                ))
                .unwrap();
            assert_eq!(
                raw_conn.read_response().unwrap().unwrap().status_code,
                470,
                "unauthenticated {method} MUST return 470"
            );
        }
    }

    // Complete HAP Pair-Verify M1..M4 and verify all iOS 18/26 commands succeed with exact payloads
    let stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut conn = RtspConn::new(stream);
    let a_sec = StaticSecret::from([0x77u8; 32]);
    let a_pub = PublicKey::from(&a_sec).to_bytes();
    let m1 = tlv8::encode(&[(tlv8::TAG_STATE, &[1]), (tlv8::TAG_PUBLIC_KEY, &a_pub)]);
    conn.write_all_rtsp(&encode_rtsp_request(
        "POST",
        "/pair-verify",
        1,
        Some("application/octet-stream"),
        &m1,
    ))
    .unwrap();
    let m2_items = tlv8::decode(&conn.read_response().unwrap().unwrap().body).unwrap();
    let b_pub: [u8; 32] = tlv8::find(&m2_items, tlv8::TAG_PUBLIC_KEY)
        .unwrap()
        .try_into()
        .unwrap();
    let shared = *a_sec.diffie_hellman(&PublicKey::from(b_pub)).as_bytes();
    let sess_key = hkdf_sha512_32(
        &shared,
        b"Pair-Verify-Encrypt-Salt",
        b"Pair-Verify-Encrypt-Info",
    );
    let mut ctrl_info = Vec::new();
    ctrl_info.extend_from_slice(&a_pub);
    ctrl_info.extend_from_slice(ctrl_id.as_bytes());
    ctrl_info.extend_from_slice(&b_pub);
    let sig = ctrl_sk.sign(&ctrl_info).to_bytes();
    let sub_m3 = tlv8::encode(&[
        (tlv8::TAG_IDENTIFIER, ctrl_id.as_bytes()),
        (tlv8::TAG_SIGNATURE, &sig),
    ]);
    let enc_m3 = aead::seal_vec(&sess_key, &hap_label_nonce(b"PV-Msg03"), &[], &sub_m3);
    let m3 = tlv8::encode(&[(tlv8::TAG_STATE, &[3]), (tlv8::TAG_ENCRYPTED_DATA, &enc_m3)]);
    conn.write_all_rtsp(&encode_rtsp_request(
        "POST",
        "/pair-verify",
        2,
        Some("application/octet-stream"),
        &m3,
    ))
    .unwrap();
    assert_eq!(conn.read_response().unwrap().unwrap().status_code, 200);
    conn.upgrade_hap(HapStreamCipher::new(invert_keys(derive_control_keys(
        &shared,
    ))));

    // Verify all required DNS-SD TXT prefixes on POST /info qualifier=["txtAirPlay"]
    let txt_req = bplist::encode(&Plist::dict(vec![(
        "qualifier",
        Plist::Array(vec![Plist::String("txtAirPlay".into())]),
    )]))
    .unwrap();
    conn.write_all_rtsp(&encode_rtsp_request(
        "POST",
        "/info",
        3,
        Some("application/x-apple-binary-plist"),
        &txt_req,
    ))
    .unwrap();
    let r_txt = conn.read_response().unwrap().unwrap();
    assert_eq!(r_txt.status_code, 200);
    let txt_pl = bplist::decode(&r_txt.body).unwrap();
    let txt_str =
        String::from_utf8_lossy(txt_pl.get("txtAirPlay").and_then(Plist::as_data).unwrap());
    for key in [
        "deviceid=",
        "features=0x",
        "flags=0x",
        "model=",
        "pi=",
        "pk=",
        "protovers=",
        "srcvers=",
    ] {
        assert!(txt_str.contains(key), "txtAirPlay missing {key}");
    }

    // Verify all 4 duckAudio dB levels from fixture (-14, -6, -144, 0)
    for (idx, db) in [-14.0f64, -6.0, -144.0, 0.0].iter().enumerate() {
        let duck_body = bplist::encode(&Plist::dict(vec![
            ("type", Plist::String("duckAudio".into())),
            (
                "params",
                Plist::dict(vec![
                    ("volume", Plist::Real(*db)),
                    ("durationMs", Plist::Real(200.0)),
                ]),
            ),
        ]))
        .unwrap();
        conn.write_all_rtsp(&encode_rtsp_request(
            "POST",
            "/command",
            (10 + idx) as u32,
            Some("application/x-apple-binary-plist"),
            &duck_body,
        ))
        .unwrap();
        assert_eq!(conn.read_response().unwrap().unwrap().status_code, 200);
        assert_eq!(*cb.last_duck_db.lock().unwrap(), Some(*db));
    }

    conn.write_all_rtsp(&encode_rtsp_request(
        "PAUSE",
        "rtsp://127.0.0.1/1",
        20,
        None,
        &[],
    ))
    .unwrap();
    assert_eq!(conn.read_response().unwrap().unwrap().status_code, 200);
    conn.write_all_rtsp(&encode_rtsp_request(
        "FLUSHBUFFERED",
        "rtsp://127.0.0.1/1",
        21,
        None,
        &[],
    ))
    .unwrap();
    assert_eq!(conn.read_response().unwrap().unwrap().status_code, 200);
    assert_eq!(cb.flush_events.load(Ordering::SeqCst), 1);
    conn.write_all_rtsp(&encode_rtsp_request(
        "GET_PARAMETER",
        "rtsp://127.0.0.1/1",
        22,
        Some("text/parameters"),
        b"volume\r\n",
    ))
    .unwrap();
    let vol_resp = conn.read_response().unwrap().unwrap();
    assert_eq!(vol_resp.status_code, 200);
    assert_eq!(vol_resp.body, b"volume: 0.000000\r\n");

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_file(&tmp);
}

struct SuppressibleCallbacks {
    inner: Arc<MockCallbacks>,
    suppress: Arc<AtomicBool>,
    accepted: AtomicU32,
    suppressed: AtomicU32,
}

impl RtspCallbacks for SuppressibleCallbacks {
    fn info_config(&self) -> AccessoryInfoConfig {
        self.inner.info_config()
    }
    fn wifi_iap2_config(&self) -> Option<Iap2SessionConfig> {
        self.inner.wifi_iap2_config()
    }
    fn ev_ac_vo(&self) -> bool {
        self.inner.ev_ac_vo()
    }
    fn oem_return_take_screen(&self) -> bool {
        self.inner.oem_return_take_screen()
    }
    fn should_suppress_incoming_session(&self) -> bool {
        self.suppress.load(Ordering::SeqCst)
    }
    fn on_rtsp_suppressed(&self, _peer: &str) {
        self.suppressed.fetch_add(1, Ordering::SeqCst);
    }
    fn on_rtsp_accepted(&self, _peer: &str) {
        self.accepted.fetch_add(1, Ordering::SeqCst);
    }
    fn on_pair_verify_failed(&self, reason: &str) {
        self.inner.on_pair_verify_failed(reason);
    }
    fn on_rtsp_setup_start(&self, device_name: Option<&str>) {
        self.inner.on_rtsp_setup_start(device_name);
    }
    fn on_session_live(&self, device_name: Option<String>, event_tx: ReverseEventSender) {
        self.inner.on_session_live(device_name, event_tx);
    }
    fn on_session_ended(&self, reason: &str) {
        self.inner.on_session_ended(reason);
    }
    fn on_setup_screen(&self, setup: ScreenStreamSetup) -> io::Result<u16> {
        self.inner.on_setup_screen(setup)
    }
    fn on_teardown_screen(&self) {
        self.inner.on_teardown_screen();
    }
    fn on_setup_audio(&self, setup: AudioStreamSetup) -> io::Result<AudioStreamPorts> {
        self.inner.on_setup_audio(setup)
    }
    fn on_teardown_audio(&self, stream_type: u8) {
        self.inner.on_teardown_audio(stream_type);
    }
    fn on_flush_audio(&self) {
        self.inner.on_flush_audio();
    }
    fn on_duck_audio(&self, volume_db: f64, duration_ms: f64) {
        self.inner.on_duck_audio(volume_db, duration_ms);
    }
    fn on_unduck_audio(&self, volume_db: f64, duration_ms: f64) {
        self.inner.on_unduck_audio(volume_db, duration_ms);
    }
    fn on_modes_changed(&self, modes: &WireModesState) {
        self.inner.on_modes_changed(modes);
    }
    fn on_oem_return_icon(&self, modes: &WireModesState) {
        self.inner.on_oem_return_icon(modes);
    }
    fn on_hid_set_input_mode(&self, uuid: &str, mode: u8) {
        self.inner.on_hid_set_input_mode(uuid, mode);
    }
    fn on_disable_bluetooth(&self, device_id: &str) {
        self.inner.on_disable_bluetooth(device_id);
    }
    fn on_wifi_iap2_event(&self, event: Iap2Event) {
        self.inner.on_wifi_iap2_event(event);
    }
    fn on_log_info(&self, msg: &str) {
        self.inner.on_log_info(msg);
    }
}

fn pair_verify_and_record(
    port: u16,
    ctrl_id: &str,
    ctrl_sk: &SigningKey,
    seed: u8,
) -> io::Result<RtspConn> {
    let stream = TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    let mut conn = RtspConn::new(stream);

    let a_sec = StaticSecret::from([seed; 32]);
    let a_pub = PublicKey::from(&a_sec).to_bytes();
    let m1 = tlv8::encode(&[(tlv8::TAG_STATE, &[1]), (tlv8::TAG_PUBLIC_KEY, &a_pub)]);
    conn.write_all_rtsp(&encode_rtsp_request(
        "POST",
        "/pair-verify",
        1,
        Some("application/octet-stream"),
        &m1,
    ))
    .map_err(|e| io::Error::other(format!("{e}")))?;
    let r_m2 = conn
        .read_response()
        .map_err(|e| io::Error::other(format!("{e}")))?
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "closed during M2"))?;
    if r_m2.status_code != 200 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("unexpected M2 status {}", r_m2.status_code),
        ));
    }
    let m2_items = tlv8::decode(&r_m2.body).map_err(|e| io::Error::other(format!("{e}")))?;
    let b_pub: [u8; 32] = tlv8::find(&m2_items, tlv8::TAG_PUBLIC_KEY)
        .unwrap()
        .try_into()
        .unwrap();
    let shared = *a_sec.diffie_hellman(&PublicKey::from(b_pub)).as_bytes();
    let sess_key = hkdf_sha512_32(
        &shared,
        b"Pair-Verify-Encrypt-Salt",
        b"Pair-Verify-Encrypt-Info",
    );
    let mut ctrl_info = Vec::new();
    ctrl_info.extend_from_slice(&a_pub);
    ctrl_info.extend_from_slice(ctrl_id.as_bytes());
    ctrl_info.extend_from_slice(&b_pub);
    let sig = ctrl_sk.sign(&ctrl_info).to_bytes();
    let sub_m3 = tlv8::encode(&[
        (tlv8::TAG_IDENTIFIER, ctrl_id.as_bytes()),
        (tlv8::TAG_SIGNATURE, &sig),
    ]);
    let enc_m3 = aead::seal_vec(&sess_key, &hap_label_nonce(b"PV-Msg03"), &[], &sub_m3);
    let m3 = tlv8::encode(&[(tlv8::TAG_STATE, &[3]), (tlv8::TAG_ENCRYPTED_DATA, &enc_m3)]);
    conn.write_all_rtsp(&encode_rtsp_request(
        "POST",
        "/pair-verify",
        2,
        Some("application/octet-stream"),
        &m3,
    ))
    .map_err(|e| io::Error::other(format!("{e}")))?;
    let r_m4 = conn
        .read_response()
        .map_err(|e| io::Error::other(format!("{e}")))?
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "closed during M4"))?;
    if r_m4.status_code != 200 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("unexpected M4 status {}", r_m4.status_code),
        ));
    }
    conn.upgrade_hap(HapStreamCipher::new(invert_keys(derive_control_keys(
        &shared,
    ))));
    conn.write_all_rtsp(&encode_rtsp_request(
        "RECORD",
        "rtsp://127.0.0.1/1",
        3,
        None,
        &[],
    ))
    .map_err(|e| io::Error::other(format!("{e}")))?;
    let r_rec = conn
        .read_response()
        .map_err(|e| io::Error::other(format!("{e}")))?
        .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "closed during RECORD"))?;
    if r_rec.status_code != 200 {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionRefused,
            format!("unexpected RECORD status {}", r_rec.status_code),
        ));
    }
    Ok(conn)
}

#[test]
fn pairing_mode_disconnects_active_session_and_refuses_tcp_reconnect_until_cleared() {
    let tmp = std::env::temp_dir().join(format!("cprxd-e2e-pairhold-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut store = PairingStore::load_or_init(&tmp).unwrap();
    let ctrl_id = "22222222-3333-4444-8555-666666666666";
    let ctrl_sk = SigningKey::from_bytes(&[0x66u8; 32]);
    store
        .upsert_controller(ctrl_id.to_string(), ctrl_sk.verifying_key().to_bytes())
        .unwrap();

    let inner = Arc::new(MockCallbacks {
        pi_uuid: store.device_id().to_string(),
        pk_bytes: store.public_key_bytes(),
        session_live: AtomicBool::new(false),
        session_ended: AtomicBool::new(false),
        screen_teardowns: AtomicU32::new(0),
        audio_teardowns: AtomicU32::new(0),
        oem_return_taps: AtomicU32::new(0),
        duck_events: AtomicU32::new(0),
        unduck_events: AtomicU32::new(0),
        flush_events: AtomicU32::new(0),
        last_duck_db: Mutex::new(None),
        last_unduck_db: Mutex::new(None),
        last_oem_modes: Mutex::new(None),
        event_tx: Mutex::new(None),
        last_modes: Mutex::new(None),
        last_end_reason: Mutex::new(None),
    });
    let suppress = Arc::new(AtomicBool::new(false));
    let cb = Arc::new(SuppressibleCallbacks {
        inner: Arc::clone(&inner),
        suppress: Arc::clone(&suppress),
        accepted: AtomicU32::new(0),
        suppressed: AtomicU32::new(0),
    });

    let port = free_tcp_port();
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

    // 1. Phone A connects normally -> session_live == true
    let _phone_a_conn = pair_verify_and_record(port, ctrl_id, &ctrl_sk, 0x31).unwrap();
    for _ in 0..40 {
        if inner.session_live.load(Ordering::SeqCst) {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(inner.session_live.load(Ordering::SeqCst));
    assert_eq!(cb.accepted.load(Ordering::SeqCst), 1);

    // 2. Enter SetPairingMode(true): enable suppression + disconnect active session
    suppress.store(true, Ordering::SeqCst);
    session_ctl.disconnect_active();
    for _ in 0..50 {
        if inner.session_ended.load(Ordering::SeqCst) {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(inner.session_ended.load(Ordering::SeqCst));
    inner.session_live.store(false, Ordering::SeqCst);

    // 3. Phone A attempts Wi-Fi/TCP auto-reconnect while pairing_mode=true -> MUST be refused!
    assert!(
        pair_verify_and_record(port, ctrl_id, &ctrl_sk, 0x32).is_err(),
        "Phone A TCP/RTSP auto-reconnect MUST be rejected during pairing_mode=true"
    );
    assert!(cb.suppressed.load(Ordering::SeqCst) >= 1);
    assert_eq!(
        cb.accepted.load(Ordering::SeqCst),
        1,
        "on_rtsp_accepted must NOT fire while pairing_mode=true"
    );
    assert!(
        !inner.session_live.load(Ordering::SeqCst),
        "session_live must remain false while pairing_mode=true"
    );

    // 4. Exit SetPairingMode(false) -> reconnect succeeds cleanly again!
    suppress.store(false, Ordering::SeqCst);
    let _phone_a_after = pair_verify_and_record(port, ctrl_id, &ctrl_sk, 0x33).unwrap();
    for _ in 0..40 {
        if inner.session_live.load(Ordering::SeqCst) {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(inner.session_live.load(Ordering::SeqCst));
    assert_eq!(cb.accepted.load(Ordering::SeqCst), 2);

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn session_replacement_evicts_stale_streams_without_tearing_down_new_session() {
    let tmp = std::env::temp_dir().join(format!("cprxd-e2e-replace-{}.json", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let mut store = PairingStore::load_or_init(&tmp).unwrap();
    let ctrl_id = "33333333-4444-4555-8666-777777777777";
    let ctrl_sk = SigningKey::from_bytes(&[0x77u8; 32]);
    store
        .upsert_controller(ctrl_id.to_string(), ctrl_sk.verifying_key().to_bytes())
        .unwrap();

    let cb = Arc::new(MockCallbacks {
        pi_uuid: store.device_id().to_string(),
        pk_bytes: store.public_key_bytes(),
        session_live: AtomicBool::new(false),
        session_ended: AtomicBool::new(false),
        screen_teardowns: AtomicU32::new(0),
        audio_teardowns: AtomicU32::new(0),
        oem_return_taps: AtomicU32::new(0),
        duck_events: AtomicU32::new(0),
        unduck_events: AtomicU32::new(0),
        flush_events: AtomicU32::new(0),
        last_duck_db: Mutex::new(None),
        last_unduck_db: Mutex::new(None),
        last_oem_modes: Mutex::new(None),
        event_tx: Mutex::new(None),
        last_modes: Mutex::new(None),
        last_end_reason: Mutex::new(None),
    });

    let port = free_tcp_port();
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

    // Session 1 connects and goes live
    let _sess1 = pair_verify_and_record(port, ctrl_id, &ctrl_sk, 0x41).unwrap();
    for _ in 0..40 {
        if cb.session_live.load(Ordering::SeqCst) {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(cb.session_live.load(Ordering::SeqCst));
    assert!(session_ctl.is_active());

    // Session 2 authenticates and replaces Session 1: stale streams are torn down once on install,
    // Session 1's exiting thread MUST NOT emit session_ended or tear down Session 2!
    let mut sess2 = pair_verify_and_record(port, ctrl_id, &ctrl_sk, 0x42).unwrap();
    std::thread::sleep(Duration::from_millis(320));
    assert!(session_ctl.is_active());
    assert!(!cb.session_ended.load(Ordering::SeqCst));
    assert_eq!(cb.screen_teardowns.load(Ordering::SeqCst), 1);
    assert_eq!(cb.audio_teardowns.load(Ordering::SeqCst), 3);

    // Session 2 remains fully responsive and tears down cleanly with reason="teardown"
    sess2
        .write_all_rtsp(&encode_rtsp_request("POST", "/feedback", 10, None, &[]))
        .unwrap();
    assert_eq!(sess2.read_response().unwrap().unwrap().status_code, 200);

    sess2
        .write_all_rtsp(&encode_rtsp_request(
            "TEARDOWN",
            "rtsp://127.0.0.1/1",
            11,
            None,
            &[],
        ))
        .unwrap();
    assert_eq!(sess2.read_response().unwrap().unwrap().status_code, 200);

    for _ in 0..50 {
        if cb.session_ended.load(Ordering::SeqCst) {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(cb.session_ended.load(Ordering::SeqCst));
    assert_eq!(
        cb.last_end_reason.lock().unwrap().as_deref(),
        Some("teardown")
    );
    assert_eq!(cb.screen_teardowns.load(Ordering::SeqCst), 2);
    assert_eq!(cb.audio_teardowns.load(Ordering::SeqCst), 6);

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_file(&tmp);
}

#[test]
fn rtsp_setup_102_returns_control_port_and_malformed_setup_and_501_log_warnings() {
    struct WarnRecorderCallbacks {
        inner: Arc<MockCallbacks>,
        warns: Arc<Mutex<Vec<String>>>,
    }
    impl RtspCallbacks for WarnRecorderCallbacks {
        fn info_config(&self) -> AccessoryInfoConfig {
            self.inner.info_config()
        }
        fn wifi_iap2_config(&self) -> Option<Iap2SessionConfig> {
            self.inner.wifi_iap2_config()
        }
        fn ev_ac_vo(&self) -> bool {
            self.inner.ev_ac_vo()
        }
        fn oem_return_take_screen(&self) -> bool {
            self.inner.oem_return_take_screen()
        }
        fn on_pair_verify_failed(&self, reason: &str) {
            self.inner.on_pair_verify_failed(reason);
        }
        fn on_rtsp_setup_start(&self, device_name: Option<&str>) {
            self.inner.on_rtsp_setup_start(device_name);
        }
        fn on_session_live(&self, device_name: Option<String>, event_tx: ReverseEventSender) {
            self.inner.on_session_live(device_name, event_tx);
        }
        fn on_session_ended(&self, reason: &str) {
            self.inner.on_session_ended(reason);
        }
        fn on_setup_screen(&self, setup: ScreenStreamSetup) -> io::Result<u16> {
            self.inner.on_setup_screen(setup)
        }
        fn on_teardown_screen(&self) {
            self.inner.on_teardown_screen();
        }
        fn on_setup_audio(&self, setup: AudioStreamSetup) -> io::Result<AudioStreamPorts> {
            self.inner.on_setup_audio(setup)
        }
        fn on_teardown_audio(&self, stream_type: u8) {
            self.inner.on_teardown_audio(stream_type);
        }
        fn on_flush_audio(&self) {
            self.inner.on_flush_audio();
        }
        fn on_duck_audio(&self, volume_db: f64, duration_ms: f64) {
            self.inner.on_duck_audio(volume_db, duration_ms);
        }
        fn on_unduck_audio(&self, volume_db: f64, duration_ms: f64) {
            self.inner.on_unduck_audio(volume_db, duration_ms);
        }
        fn on_modes_changed(&self, modes: &WireModesState) {
            self.inner.on_modes_changed(modes);
        }
        fn on_oem_return_icon(&self, modes: &WireModesState) {
            self.inner.on_oem_return_icon(modes);
        }
        fn on_hid_set_input_mode(&self, uuid: &str, mode: u8) {
            self.inner.on_hid_set_input_mode(uuid, mode);
        }
        fn on_disable_bluetooth(&self, device_id: &str) {
            self.inner.on_disable_bluetooth(device_id);
        }
        fn on_wifi_iap2_event(&self, event: Iap2Event) {
            self.inner.on_wifi_iap2_event(event);
        }
        fn on_log_info(&self, msg: &str) {
            self.inner.on_log_info(msg);
        }
        fn on_log_warn(&self, msg: &str) {
            self.warns.lock().unwrap().push(msg.to_string());
        }
    }

    let tmp = std::env::temp_dir().join(format!("cprx_e2e_w16_warn_{}.json", std::process::id()));
    let _ = std::fs::remove_file(&tmp);

    let mut store = PairingStore::load_or_init(&tmp).unwrap();
    let ctrl_id = "44444444-5555-4666-8777-888888888888";
    let ctrl_sk = SigningKey::from_bytes(&[0x66u8; 32]);
    store
        .upsert_controller(ctrl_id.to_string(), ctrl_sk.verifying_key().to_bytes())
        .unwrap();

    let inner = Arc::new(MockCallbacks {
        pi_uuid: store.device_id().to_string(),
        pk_bytes: store.public_key_bytes(),
        session_live: AtomicBool::new(false),
        session_ended: AtomicBool::new(false),
        screen_teardowns: AtomicU32::new(0),
        audio_teardowns: AtomicU32::new(0),
        oem_return_taps: AtomicU32::new(0),
        duck_events: AtomicU32::new(0),
        unduck_events: AtomicU32::new(0),
        flush_events: AtomicU32::new(0),
        last_duck_db: Mutex::new(None),
        last_unduck_db: Mutex::new(None),
        last_oem_modes: Mutex::new(None),
        event_tx: Mutex::new(None),
        last_modes: Mutex::new(None),
        last_end_reason: Mutex::new(None),
    });
    let warns = Arc::new(Mutex::new(Vec::new()));
    let cb = Arc::new(WarnRecorderCallbacks {
        inner: Arc::clone(&inner),
        warns: Arc::clone(&warns),
    });

    let port = free_tcp_port();
    let stop = Arc::new(AtomicBool::new(false));
    let session_ctl = ActiveSessionControl::new();
    spawn_rtsp_server(
        port,
        0,
        Arc::new(Mutex::new(store)),
        None,
        cb,
        session_ctl,
        Arc::clone(&stop),
    )
    .unwrap();

    let mut sess = pair_verify_and_record(port, ctrl_id, &ctrl_sk, 0x51).unwrap();

    // 1) MainHighAudio stream_type=102 SETUP must return both dataPort and controlPort
    let setup_102 = bplist::encode(&Plist::dict(vec![(
        "streams",
        Plist::Array(vec![Plist::dict(vec![
            ("type", Plist::UInt(102)),
            ("streamConnectionID", Plist::UInt(10202)),
            ("audioFormat", Plist::UInt(1 << 22)),
            ("audioType", Plist::String("media".into())),
            ("spf", Plist::UInt(1024)),
            ("controlPort", Plist::UInt(57249)),
        ])]),
    )]))
    .unwrap();
    sess.write_all_rtsp(&encode_rtsp_request(
        "SETUP",
        "rtsp://127.0.0.1/1",
        10,
        Some("application/x-apple-binary-plist"),
        &setup_102,
    ))
    .unwrap();
    let resp_102 = sess.read_response().unwrap().unwrap();
    assert_eq!(resp_102.status_code, 200);
    let pl_102 = bplist::decode(&resp_102.body).unwrap();
    let st0 = &pl_102.get("streams").and_then(Plist::as_array).unwrap()[0];
    assert_eq!(st0.get("type").and_then(Plist::as_u64), Some(102));
    assert_eq!(st0.get("dataPort").and_then(Plist::as_u64), Some(51002));
    assert_eq!(st0.get("controlPort").and_then(Plist::as_u64), Some(51003));

    // 2) Corrupt SETUP body -> 400 Bad Request + loud RTSP_SETUP_DECODE_ERR warning
    sess.write_all_rtsp(&encode_rtsp_request(
        "SETUP",
        "rtsp://127.0.0.1/1",
        11,
        Some("application/x-apple-binary-plist"),
        b"not-a-bplist",
    ))
    .unwrap();
    assert_eq!(sess.read_response().unwrap().unwrap().status_code, 400);

    // 3) Unknown RTSP method -> 501 Not Implemented + loud RTSP_METHOD_UNSUPPORTED warning
    sess.write_all_rtsp(&encode_rtsp_request("BOGUS", "/mystery", 12, None, &[]))
        .unwrap();
    assert_eq!(sess.read_response().unwrap().unwrap().status_code, 501);

    let got_warns = warns.lock().unwrap();
    assert!(
        got_warns
            .iter()
            .any(|w| w.contains("RTSP_SETUP_DECODE_ERR:") && w.contains("body_len=12")),
        "expected RTSP_SETUP_DECODE_ERR warning, got: {got_warns:?}"
    );
    assert!(
        got_warns
            .iter()
            .any(|w| w.contains("RTSP_METHOD_UNSUPPORTED: method=BOGUS uri=/mystery")),
        "expected RTSP_METHOD_UNSUPPORTED warning, got: {got_warns:?}"
    );

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_file(&tmp);
}
