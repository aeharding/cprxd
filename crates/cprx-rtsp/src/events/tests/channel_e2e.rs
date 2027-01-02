// SPDX-License-Identifier: GPL-3.0-or-later
//! Live loopback integration tests for the encrypted pipelined Reverse Event TCP channel.

use super::super::{
    EVENT_PIPELINE_MAX_INFLIGHT, EventTelemetryCallback, EventTelemetryKind, ReverseEventSender,
    spawn_reverse_event_channel, spawn_reverse_event_channel_with_drag_cap,
};
use crate::bplist::{self, Plist};
use crate::rtsp_wire::{RtspConn, SessionLiveness, SessionStopSignal, StopReason};
use cprx_hap::HapError;
use cprx_hap::hkdf::{ChannelKeys, derive_event_keys};
use cprx_hap::stream::HapStreamCipher;
use std::io;
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

fn connect_encrypted_peer(port: u16, tx: &ReverseEventSender, secret: &[u8; 32]) -> RtspConn {
    let peer = TcpStream::connect(("127.0.0.1", port)).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    peer.set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    for _ in 0..40 {
        if tx.is_connected() {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(tx.is_connected());

    // Peer uses swapped Event HAP keys (peer reads with server_write_key, writes with server_read_key).
    let acc_keys = derive_event_keys(secret);
    let peer_keys = ChannelKeys {
        server_read_key: acc_keys.server_write_key,
        server_write_key: acc_keys.server_read_key,
    };
    let mut peer_conn = RtspConn::new(peer);
    peer_conn.upgrade_hap(HapStreamCipher::new(peer_keys));
    peer_conn
}

fn write_ok(conn: &mut RtspConn, cseq: &str) {
    let resp = format!("RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nContent-Length: 0\r\n\r\n");
    conn.write_all_rtsp(resp.as_bytes()).unwrap();
}

#[test]
fn event_channel_peer_eof_records_classified_event_eof_reason() {
    let stop = Arc::new(SessionStopSignal::new());
    let liveness = Arc::new(SessionLiveness::new(Instant::now()));
    let (port, tx) = spawn_reverse_event_channel(
        [0x42u8; 32],
        false,
        Arc::clone(&stop),
        Arc::clone(&liveness),
        None,
    )
    .unwrap();

    let peer = TcpStream::connect(("127.0.0.1", port)).unwrap();
    for _ in 0..40 {
        if tx.is_connected() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(tx.is_connected());

    // Drop peer TCP socket, then send a command -> must record classified event drop reason.
    drop(peer);
    assert!(tx.send_night_mode(true));
    for _ in 0..50 {
        if stop.is_stopped() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(stop.is_stopped());
    assert!(
        matches!(
            stop.reason(),
            StopReason::EventEof | StopReason::EventWriteError | StopReason::EventReadError
        ),
        "unexpected event drop reason: {:?}",
        stop.reason()
    );
}

#[test]
fn pipelined_event_channel_enforces_inflight_bound_fifo_order_and_splits_knob_acks() {
    let secret = [0x6bu8; 32];
    let stop = Arc::new(SessionStopSignal::new());
    let liveness = Arc::new(SessionLiveness::new(Instant::now()));
    let (port, tx) = spawn_reverse_event_channel(
        secret,
        false,
        Arc::clone(&stop),
        Arc::clone(&liveness),
        None,
    )
    .unwrap();

    let mut peer_conn = connect_encrypted_peer(port, &tx, &secret);
    let peer_handle = thread::spawn(move || {
        // 1) Read the first 6 pipelined non-rotary knob edges WITHOUT sending any 200 OK yet.
        let mut first_batch_dpad = Vec::new();
        for expected_cseq in 1..=(EVENT_PIPELINE_MAX_INFLIGHT as u32) {
            let req = peer_conn.read_request().unwrap().unwrap();
            assert_eq!(req.cseq(), expected_cseq.to_string());
            let pl = bplist::decode(&req.body).expect("decode bplist");
            let rep = pl.get("hidReport").and_then(Plist::as_data).unwrap();
            first_batch_dpad.push(rep[1]);
        }
        assert_eq!(first_batch_dpad, vec![1, 2, 3, 4, 5, 6]);

        // 2) Confirm inflight bound: 7th request MUST NOT arrive before at least one 200 OK.
        peer_conn
            .stream()
            .set_read_timeout(Some(Duration::from_millis(60)))
            .unwrap();
        let blocked = peer_conn.read_request();
        assert!(
            matches!(
                blocked,
                Err(HapError::Io(ref e))
                    if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
            ),
            "expected 7th request to wait at inflight bound, got: {blocked:?}"
        );
        peer_conn
            .stream()
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        // 3) ACK first 6 -> remaining 4 knob edges (7..=10) + 1 touch report arrive in FIFO order.
        for cseq in 1..=(EVENT_PIPELINE_MAX_INFLIGHT as u32) {
            write_ok(&mut peer_conn, &cseq.to_string());
        }
        let mut rest_dpad = Vec::new();
        for expected_cseq in (EVENT_PIPELINE_MAX_INFLIGHT as u32 + 1)..=11 {
            let req = peer_conn.read_request().unwrap().unwrap();
            assert_eq!(req.cseq(), expected_cseq.to_string());
            let pl = bplist::decode(&req.body).expect("decode tail bplist");
            let rep = pl.get("hidReport").and_then(Plist::as_data).unwrap();
            if expected_cseq <= 10 {
                rest_dpad.push(rep[1]);
            } else {
                assert_eq!(rep, &[1, 20, 0, 30, 0]);
            }
            write_ok(&mut peer_conn, &expected_cseq.to_string());
        }
        assert_eq!(rest_dpad, vec![7, 8, 9, 10]);
        thread::sleep(Duration::from_millis(30));
    });

    for i in 1u8..=10 {
        assert!(tx.send_knob_hid_report_static("knob-uuid", &[0, i, 0, 0]));
    }
    assert!(tx.send_touch_hid_report_classified("touch-uuid", &[1, 20, 0, 30, 0], false, false));

    let deadline = Instant::now() + Duration::from_secs(2);
    while tx.hid_ack_count() < 11 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(tx.hid_ack_count(), 11);
    assert_eq!(tx.knob_ack_count(), 10);

    stop.trigger(StopReason::DaemonShutdown);
    tx.close();
    peer_handle.join().unwrap();
}

#[test]
fn event_channel_emits_slow_ack_and_teardown_cadence_with_coalesced_and_backpressure() {
    let secret = [0x8du8; 32];
    let stop = Arc::new(SessionStopSignal::new());
    let liveness = Arc::new(SessionLiveness::new(Instant::now()));
    let logs = Arc::new(Mutex::new(Vec::<(EventTelemetryKind, String)>::new()));
    let logs_cb = Arc::clone(&logs);
    let on_event_log: EventTelemetryCallback = Arc::new(move |kind, detail| {
        logs_cb.lock().unwrap().push((kind, detail.to_string()));
    });
    let (port, tx) = spawn_reverse_event_channel(
        secret,
        false,
        Arc::clone(&stop),
        Arc::clone(&liveness),
        Some(on_event_log),
    )
    .unwrap();

    let mut peer_conn = connect_encrypted_peer(port, &tx, &secret);
    let peer_handle = thread::spawn(move || {
        // Read full 6-item pipeline window, hold ACKs 95 ms -> triggers HID_SLOW_ACK + backpressure
        // + touch drag coalescing while pipeline is full!
        let mut cseqs = Vec::with_capacity(EVENT_PIPELINE_MAX_INFLIGHT);
        for _ in 0..EVENT_PIPELINE_MAX_INFLIGHT {
            let req = peer_conn.read_request().unwrap().unwrap();
            cseqs.push(req.cseq().to_string());
        }
        thread::sleep(Duration::from_millis(95));
        for cseq in cseqs {
            write_ok(&mut peer_conn, &cseq);
        }

        let req_down = peer_conn.read_request().unwrap().unwrap();
        assert_eq!(
            decode_hid_req(&req_down),
            ("touch-uuid".into(), vec![1, 10, 0, 20, 0])
        );
        write_ok(&mut peer_conn, req_down.cseq());
        let req_drag = peer_conn.read_request().unwrap().unwrap();
        assert_eq!(
            decode_hid_req(&req_drag),
            ("touch-uuid".into(), vec![1, 50, 0, 20, 0])
        );
        write_ok(&mut peer_conn, req_drag.cseq());
        thread::sleep(Duration::from_millis(30));
    });

    for i in 1..=(EVENT_PIPELINE_MAX_INFLIGHT as u8) {
        assert!(tx.send_knob_hid_report_static("knob-uuid", &[0, i, 0, 0]));
    }
    thread::sleep(Duration::from_millis(20));
    // Down(10) stays preserved; Move1(20) + Move2(30) + Move3(50) coalesce to Move3(50) (coalesced=2).
    assert!(tx.send_touch_hid_report_classified("touch-uuid", &[1, 10, 0, 20, 0], true, false));
    assert!(tx.send_touch_hid_report_classified("touch-uuid", &[1, 20, 0, 20, 0], true, false));
    assert!(tx.send_touch_hid_report_classified("touch-uuid", &[1, 30, 0, 20, 0], true, false));
    assert!(tx.send_touch_hid_report_classified("touch-uuid", &[1, 50, 0, 20, 0], true, false));

    let expected_acks = EVENT_PIPELINE_MAX_INFLIGHT as u32 + 2;
    let deadline = Instant::now() + Duration::from_secs(2);
    while tx.hid_ack_count() < expected_acks && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(tx.hid_ack_count(), expected_acks);

    stop.trigger(StopReason::DaemonShutdown);
    tx.close();
    peer_handle.join().unwrap();
    for _ in 0..40 {
        if logs
            .lock()
            .unwrap()
            .iter()
            .any(|(k, _)| *k == EventTelemetryKind::HidEventCadence)
        {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    let captured = logs.lock().unwrap();
    assert!(
        captured
            .iter()
            .any(|(k, d)| *k == EventTelemetryKind::HidSlowAck && d.contains("kind=knob")),
        "expected HidSlowAck for delayed knob report, got: {captured:?}"
    );
    let cadence = captured
        .iter()
        .find(|(k, _)| *k == EventTelemetryKind::HidEventCadence)
        .map(|(_, d)| d.as_str())
        .expect("expected teardown HidEventCadence");
    assert!(
        cadence
            .contains("touch=2 knob=6 other=0 ctrl=0 coalesced=2 coalesced_knob=0 max_inflight=6")
            && cadence.contains("backpressure=1")
            && cadence.contains("gt50="),
        "unexpected teardown HID_EVENT_CADENCE: {cadence}"
    );
}

type FlagBarrier = Arc<(Mutex<bool>, std::sync::Condvar)>;

fn signal_flag(flag: &FlagBarrier) {
    *flag.0.lock().unwrap() = true;
    flag.1.notify_all();
}

fn wait_flag(flag: &FlagBarrier) {
    let mut g = flag.0.lock().unwrap();
    while !*g {
        g = flag.1.wait(g).unwrap();
    }
}

fn decode_hid_req(req: &crate::rtsp_wire::RtspRequest) -> (String, Vec<u8>) {
    let pl = bplist::decode(&req.body).expect("decode bplist");
    let uuid = pl.get("uuid").and_then(Plist::as_str).unwrap().to_string();
    let rep = pl
        .get("hidReport")
        .and_then(Plist::as_data)
        .unwrap()
        .to_vec();
    (uuid, rep)
}

struct MidDragBarriers {
    drag_ready: FlagBarrier,
    knob_sent: FlagBarrier,
    move4_ready: FlagBarrier,
    up_sent: FlagBarrier,
}

impl MidDragBarriers {
    fn new() -> Self {
        let mk = || Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        Self {
            drag_ready: mk(),
            knob_sent: mk(),
            move4_ready: mk(),
            up_sent: mk(),
        }
    }
}

fn run_mid_drag_peer(mut peer_conn: RtspConn, b: Arc<MidDragBarriers>) {
    // 1) Down(10) + Move1(20) queued back-to-back MUST both arrive intact (Down is never overwritten).
    let r1 = peer_conn.read_request().unwrap().unwrap();
    let r2 = peer_conn.read_request().unwrap().unwrap();
    assert_eq!(
        decode_hid_req(&r1),
        ("touch-uuid".into(), vec![1, 10, 0, 20, 0])
    );
    assert_eq!(
        decode_hid_req(&r2),
        ("touch-uuid".into(), vec![1, 20, 0, 20, 0])
    );
    signal_flag(&b.drag_ready);

    // 2) While Move1 is unacked, Knob(7) bypasses immediately and Move2..4 stay coalesced.
    wait_flag(&b.knob_sent);
    let r3 = peer_conn.read_request().unwrap().unwrap();
    assert_eq!(decode_hid_req(&r3), ("knob-uuid".into(), vec![0, 0, 0, 7]));

    peer_conn
        .stream()
        .set_read_timeout(Some(Duration::from_millis(60)))
        .unwrap();
    let blocked = peer_conn.read_request();
    assert!(
        matches!(
            blocked,
            Err(HapError::Io(ref e))
                if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
        ),
        "mid-drag Move2..4 must wait while Move1 is unacked, got: {blocked:?}"
    );
    peer_conn
        .stream()
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    // 3) ACK Down + Move1 + Knob -> coalesced Move4(50) dispatches immediately.
    write_ok(&mut peer_conn, r1.cseq());
    write_ok(&mut peer_conn, r2.cseq());
    write_ok(&mut peer_conn, r3.cseq());
    let r4 = peer_conn.read_request().unwrap().unwrap();
    assert_eq!(
        decode_hid_req(&r4),
        ("touch-uuid".into(), vec![1, 50, 0, 20, 0])
    );
    signal_flag(&b.move4_ready);

    // 4) While Move4(50) is unacked, Move5(60) + Up(60) flush immediately in strict FIFO order.
    wait_flag(&b.up_sent);
    let r5 = peer_conn.read_request().unwrap().unwrap();
    let r6 = peer_conn.read_request().unwrap().unwrap();
    assert_eq!(
        decode_hid_req(&r5),
        ("touch-uuid".into(), vec![1, 60, 0, 20, 0])
    );
    assert_eq!(
        decode_hid_req(&r6),
        ("touch-uuid".into(), vec![0, 60, 0, 20, 0])
    );
    write_ok(&mut peer_conn, r4.cseq());
    write_ok(&mut peer_conn, r5.cseq());
    write_ok(&mut peer_conn, r6.cseq());

    // 5) Steady-state streaming: 3 consecutive moves ACKed smoothly.
    for expected_x in [70u8, 80, 90] {
        let r = peer_conn.read_request().unwrap().unwrap();
        assert_eq!(
            decode_hid_req(&r),
            ("touch-uuid".into(), vec![1, expected_x, 0, 20, 0])
        );
        write_ok(&mut peer_conn, r.cseq());
    }
    thread::sleep(Duration::from_millis(20));
}

#[test]
fn mid_drag_cap_coalesces_inflight_drags_while_edges_and_knob_bypass_fifo() {
    let secret = [0x9eu8; 32];
    let stop = Arc::new(SessionStopSignal::new());
    let liveness = Arc::new(SessionLiveness::new(Instant::now()));
    let logs = Arc::new(Mutex::new(Vec::<(EventTelemetryKind, String)>::new()));
    let logs_cb = Arc::clone(&logs);
    let on_event_log: EventTelemetryCallback = Arc::new(move |kind, detail| {
        logs_cb.lock().unwrap().push((kind, detail.to_string()));
    });
    let (port, tx) = spawn_reverse_event_channel(
        secret,
        false,
        Arc::clone(&stop),
        Arc::clone(&liveness),
        Some(on_event_log),
    )
    .unwrap();

    let peer_conn = connect_encrypted_peer(port, &tx, &secret);
    let b = Arc::new(MidDragBarriers::new());
    let bp = Arc::clone(&b);
    let peer_handle = thread::spawn(move || run_mid_drag_peer(peer_conn, bp));

    assert!(tx.send_touch_hid_report_classified("touch-uuid", &[1, 10, 0, 20, 0], true, true));
    assert!(tx.send_touch_hid_report_classified("touch-uuid", &[1, 20, 0, 20, 0], true, false));
    wait_flag(&b.drag_ready);

    // Queue Move2(30), Move3(40), Move4(50) (coalesced=2) + Knob(7) while Move1 is unacked.
    assert!(tx.send_touch_hid_report_classified("touch-uuid", &[1, 30, 0, 20, 0], true, false));
    assert!(tx.send_touch_hid_report_classified("touch-uuid", &[1, 40, 0, 20, 0], true, false));
    assert!(tx.send_touch_hid_report_classified("touch-uuid", &[1, 50, 0, 20, 0], true, false));
    assert!(tx.send_knob_hid_report_static("knob-uuid", &[0, 0, 0, 7]));
    signal_flag(&b.knob_sent);

    wait_flag(&b.move4_ready);
    assert!(tx.send_touch_hid_report_classified("touch-uuid", &[1, 60, 0, 20, 0], true, false));
    assert!(tx.send_touch_hid_report_classified("touch-uuid", &[0, 60, 0, 20, 0], true, true));
    signal_flag(&b.up_sent);

    let deadline = Instant::now() + Duration::from_secs(2);
    while tx.hid_ack_count() < 6 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(tx.hid_ack_count(), 6);

    for (idx, x) in [70u8, 80, 90].into_iter().enumerate() {
        assert!(tx.send_touch_hid_report_classified(
            "touch-uuid",
            &[1, x, 0, 20, 0],
            true,
            idx == 0
        ));
        let want = 7 + idx as u32;
        while tx.hid_ack_count() < want && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(tx.hid_ack_count(), want);
    }

    stop.trigger(StopReason::DaemonShutdown);
    tx.close();
    peer_handle.join().unwrap();
    for _ in 0..40 {
        if logs
            .lock()
            .unwrap()
            .iter()
            .any(|(k, _)| *k == EventTelemetryKind::HidEventCadence)
        {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    let captured = logs.lock().unwrap();
    let cadence = captured
        .iter()
        .find(|(k, _)| *k == EventTelemetryKind::HidEventCadence)
        .map(|(_, d)| d.as_str())
        .expect("expected teardown HidEventCadence");
    assert!(
        cadence.contains("touch=8 knob=1 other=0 ctrl=0 coalesced=2 coalesced_knob=0"),
        "unexpected mid-drag cadence summary: {cadence}"
    );
}

struct ThreeDragBarriers {
    mv1_ready: FlagBarrier,
    mv2_ready: FlagBarrier,
    mv3_ready: FlagBarrier,
    knob_sent: FlagBarrier,
    mv6_ready: FlagBarrier,
    up_sent: FlagBarrier,
}

impl ThreeDragBarriers {
    fn new() -> Self {
        let mk = || Arc::new((Mutex::new(false), std::sync::Condvar::new()));
        Self {
            mv1_ready: mk(),
            mv2_ready: mk(),
            mv3_ready: mk(),
            knob_sent: mk(),
            mv6_ready: mk(),
            up_sent: mk(),
        }
    }
}

fn run_explicit_three_drag_peer(mut peer_conn: RtspConn, b: Arc<ThreeDragBarriers>) {
    // 1) Down(10) + 3 concurrent unacked mid-drags (20, 30, 40) all arrive without any ACKs.
    let r_down = peer_conn.read_request().unwrap().unwrap();
    let r_mv1 = peer_conn.read_request().unwrap().unwrap();
    assert_eq!(
        decode_hid_req(&r_down),
        ("touch-uuid".into(), vec![1, 10, 0, 20, 0])
    );
    assert_eq!(
        decode_hid_req(&r_mv1),
        ("touch-uuid".into(), vec![1, 20, 0, 20, 0])
    );
    signal_flag(&b.mv1_ready);

    let r_mv2 = peer_conn.read_request().unwrap().unwrap();
    assert_eq!(
        decode_hid_req(&r_mv2),
        ("touch-uuid".into(), vec![1, 30, 0, 20, 0])
    );
    signal_flag(&b.mv2_ready);

    let r_mv3 = peer_conn.read_request().unwrap().unwrap();
    assert_eq!(
        decode_hid_req(&r_mv3),
        ("touch-uuid".into(), vec![1, 40, 0, 20, 0])
    );
    signal_flag(&b.mv3_ready);

    // 2) With 3 drags unacked, Knob(9) bypasses immediately while 4th..6th moves stay coalesced.
    wait_flag(&b.knob_sent);
    let r_knob = peer_conn.read_request().unwrap().unwrap();
    assert_eq!(
        decode_hid_req(&r_knob),
        ("knob-uuid".into(), vec![0, 0, 0, 9])
    );

    peer_conn
        .stream()
        .set_read_timeout(Some(Duration::from_millis(60)))
        .unwrap();
    let blocked = peer_conn.read_request();
    assert!(
        matches!(
            blocked,
            Err(HapError::Io(ref e))
                if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
        ),
        "4th mid-drag must wait while 3 drags are unacked, got: {blocked:?}"
    );
    peer_conn
        .stream()
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();

    // 3) ACK Down + Move1 -> coalesced Move6(70) dispatches immediately.
    write_ok(&mut peer_conn, r_down.cseq());
    write_ok(&mut peer_conn, r_mv1.cseq());
    let r_mv6 = peer_conn.read_request().unwrap().unwrap();
    assert_eq!(
        decode_hid_req(&r_mv6),
        ("touch-uuid".into(), vec![1, 70, 0, 20, 0])
    );
    signal_flag(&b.mv6_ready);

    // 4) With 3 drags still unacked (Move2, Move3, Move6), Move7(80) + Up(80) bypass immediately.
    write_ok(&mut peer_conn, r_knob.cseq());
    wait_flag(&b.up_sent);
    let r_mv7 = peer_conn.read_request().unwrap().unwrap();
    let r_up = peer_conn.read_request().unwrap().unwrap();
    assert_eq!(
        decode_hid_req(&r_mv7),
        ("touch-uuid".into(), vec![1, 80, 0, 20, 0])
    );
    assert_eq!(
        decode_hid_req(&r_up),
        ("touch-uuid".into(), vec![0, 80, 0, 20, 0])
    );
    for req in [r_mv2, r_mv3, r_mv6, r_mv7, r_up] {
        write_ok(&mut peer_conn, req.cseq());
    }
    thread::sleep(Duration::from_millis(20));
}

#[test]
fn explicit_drag_cap_three_sustains_three_inflight_drags_then_coalesces_and_bypasses_edges() {
    let secret = [0xa4u8; 32];
    let stop = Arc::new(SessionStopSignal::new());
    let liveness = Arc::new(SessionLiveness::new(Instant::now()));
    let logs = Arc::new(Mutex::new(Vec::<(EventTelemetryKind, String)>::new()));
    let logs_cb = Arc::clone(&logs);
    let on_event_log: EventTelemetryCallback = Arc::new(move |kind, detail| {
        logs_cb.lock().unwrap().push((kind, detail.to_string()));
    });
    let (port, tx) = spawn_reverse_event_channel_with_drag_cap(
        secret,
        false,
        3,
        Arc::clone(&stop),
        Arc::clone(&liveness),
        Some(on_event_log),
    )
    .unwrap();

    let peer_conn = connect_encrypted_peer(port, &tx, &secret);
    let b = Arc::new(ThreeDragBarriers::new());
    let bp = Arc::clone(&b);
    let peer_handle = thread::spawn(move || run_explicit_three_drag_peer(peer_conn, bp));

    assert!(tx.send_touch_hid_report_classified("touch-uuid", &[1, 10, 0, 20, 0], true, true));
    assert!(tx.send_touch_hid_report_classified("touch-uuid", &[1, 20, 0, 20, 0], true, false));
    wait_flag(&b.mv1_ready);
    assert!(tx.send_touch_hid_report_classified("touch-uuid", &[1, 30, 0, 20, 0], true, false));
    wait_flag(&b.mv2_ready);
    assert!(tx.send_touch_hid_report_classified("touch-uuid", &[1, 40, 0, 20, 0], true, false));
    wait_flag(&b.mv3_ready);

    // 4th..6th moves coalesce in-place while 3 drags are in flight; Knob(9) bypasses immediately.
    assert!(tx.send_touch_hid_report_classified("touch-uuid", &[1, 50, 0, 20, 0], true, false));
    assert!(tx.send_touch_hid_report_classified("touch-uuid", &[1, 60, 0, 20, 0], true, false));
    assert!(tx.send_touch_hid_report_classified("touch-uuid", &[1, 70, 0, 20, 0], true, false));
    assert!(tx.send_knob_hid_report_static("knob-uuid", &[0, 0, 0, 9]));
    signal_flag(&b.knob_sent);

    wait_flag(&b.mv6_ready);
    assert!(tx.send_touch_hid_report_classified("touch-uuid", &[1, 80, 0, 20, 0], true, false));
    assert!(tx.send_touch_hid_report_classified("touch-uuid", &[0, 80, 0, 20, 0], true, true));
    signal_flag(&b.up_sent);

    let deadline = Instant::now() + Duration::from_secs(2);
    while tx.hid_ack_count() < 8 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(tx.hid_ack_count(), 8);

    stop.trigger(StopReason::DaemonShutdown);
    tx.close();
    peer_handle.join().unwrap();
    for _ in 0..40 {
        if logs
            .lock()
            .unwrap()
            .iter()
            .any(|(k, _)| *k == EventTelemetryKind::HidEventCadence)
        {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    let captured = logs.lock().unwrap();
    let cadence = captured
        .iter()
        .find(|(k, _)| *k == EventTelemetryKind::HidEventCadence)
        .map(|(_, d)| d.as_str())
        .expect("expected teardown HidEventCadence");
    assert!(
        cadence.contains("touch=7 knob=1 other=0 ctrl=0 coalesced=2 coalesced_knob=0"),
        "unexpected explicit 3-drag cadence summary: {cadence}"
    );
}

fn run_reply_probe_peer(mut peer_conn: RtspConn) {
    use crate::rtsp_wire::RtspResponse;

    let mut change_modes_seen = 0u8;
    for _ in 0..4 {
        let req = peer_conn.read_request().unwrap().unwrap();
        let pl = bplist::decode(&req.body).expect("decode outbound bplist");
        let cmd_type = pl.get("type").and_then(Plist::as_str).unwrap_or("");
        let resp = match cmd_type {
            "changeModes" if change_modes_seen == 0 => {
                change_modes_seen += 1;
                let body = bplist::encode(&Plist::dict(vec![
                    ("status", Plist::Int(0)),
                    (
                        "params",
                        Plist::dict(vec![(
                            "resources",
                            Plist::Array(vec![Plist::dict(vec![
                                ("resourceID", Plist::UInt(2)),
                                ("entity", Plist::UInt(1)),
                                ("permanentEntity", Plist::UInt(1)),
                            ])]),
                        )]),
                    ),
                ]))
                .unwrap();
                RtspResponse::ok(req.cseq(), Some("application/x-apple-binary-plist"), body)
            }
            "changeModes" => {
                change_modes_seen += 1;
                let body =
                    bplist::encode(&Plist::dict(vec![("status", Plist::Int(-6705))])).unwrap();
                RtspResponse::ok(req.cseq(), Some("application/x-apple-binary-plist"), body)
            }
            "requestUI" => RtspResponse::status(400, "Bad Request", req.cseq()),
            "hidSendReport" => {
                let body = bplist::encode(&Plist::dict(vec![("status", Plist::Int(0))])).unwrap();
                RtspResponse::ok(req.cseq(), Some("application/x-apple-binary-plist"), body)
            }
            other => panic!("unexpected outbound cmd_type: {other}"),
        };
        peer_conn.write_all_rtsp(&resp.encode()).unwrap();
    }
    thread::sleep(Duration::from_millis(30));
}

#[test]
fn reverse_event_channel_decodes_and_logs_change_modes_params_and_errors() {
    use super::super::EventPriority;

    let secret = [0xb7u8; 32];
    let stop = Arc::new(SessionStopSignal::new());
    let liveness = Arc::new(SessionLiveness::new(Instant::now()));
    let logs = Arc::new(Mutex::new(Vec::<(EventTelemetryKind, String)>::new()));
    let logs_cb = Arc::clone(&logs);
    let on_event_log: EventTelemetryCallback = Arc::new(move |kind, detail| {
        logs_cb.lock().unwrap().push((kind, detail.to_string()));
    });
    let (port, tx) = spawn_reverse_event_channel(
        secret,
        false,
        Arc::clone(&stop),
        Arc::clone(&liveness),
        Some(on_event_log),
    )
    .unwrap();

    let peer_conn = connect_encrypted_peer(port, &tx, &secret);
    let peer_handle = thread::spawn(move || run_reply_probe_peer(peer_conn));

    assert!(tx.send_command("changeModes", Plist::dict(vec![]), EventPriority::Control));
    assert!(tx.send_command("changeModes", Plist::dict(vec![]), EventPriority::Control));
    assert!(tx.send_request_ui("nowplaying:"));
    assert!(tx.send_hid_report_static("media-uuid", &[0x00]));

    let deadline = Instant::now() + Duration::from_secs(2);
    while tx.hid_ack_count() < 1 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(tx.hid_ack_count(), 1);
    for _ in 0..40 {
        if logs
            .lock()
            .unwrap()
            .iter()
            .filter(|(k, _)| {
                matches!(
                    k,
                    EventTelemetryKind::ReverseCmdReply | EventTelemetryKind::ReverseCmdError
                )
            })
            .count()
            >= 3
        {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }

    stop.trigger(StopReason::DaemonShutdown);
    tx.close();
    peer_handle.join().unwrap();

    let captured = logs.lock().unwrap();
    let replies: Vec<&(EventTelemetryKind, String)> = captured
        .iter()
        .filter(|(k, _)| {
            matches!(
                k,
                EventTelemetryKind::ReverseCmdReply | EventTelemetryKind::ReverseCmdError
            )
        })
        .collect();
    assert_eq!(replies.len(), 3, "unexpected replies: {replies:?}");
    assert!(
        replies.iter().any(|(k, d)| {
            *k == EventTelemetryKind::ReverseCmdReply
                && d.contains("cmd=changeModes")
                && d.contains("status=0")
                && d.contains("entity:1,permanentEntity:1,resourceID:2")
        }),
        "missing changeModes params reply: {replies:?}"
    );
    assert!(
        replies.iter().any(|(k, d)| {
            *k == EventTelemetryKind::ReverseCmdError
                && d.contains("cmd=changeModes")
                && d.contains("status=-6705")
        }),
        "missing non-zero status error: {replies:?}"
    );
    assert!(
        replies.iter().any(|(k, d)| {
            *k == EventTelemetryKind::ReverseCmdError
                && d.contains("cmd=requestUI")
                && d.contains("http=400(Bad_Request)")
        }),
        "missing non-200 HTTP error: {replies:?}"
    );
}
