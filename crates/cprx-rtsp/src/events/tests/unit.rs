// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure unit tests for Reverse Event queue coalescing and telemetry formatting.

use super::super::telemetry::{EventTelemetry, InflightEntry};
use super::super::wire::encode_outbound_command_into;
use super::super::{
    EVENT_TELEMETRY_MAX_SAMPLES, EventCommandKind, OutboundCommand, OutboundPayload, PacingClass,
    ReverseEventSender,
};
use crate::bplist::{self, Plist};
use crate::rtsp_wire::{EventTcpInfo, SessionStopSignal, encode_rtsp_request};
use std::borrow::Cow;
use std::time::{Duration, Instant};

#[test]
fn touch_coalesce_collapses_same_tip_drags_but_preserves_edges() {
    let tx = ReverseEventSender::new();
    let stop = SessionStopSignal::new();

    // Down (tip=1), drag1 (tip=1), drag2 (tip=1), lift (tip=0):
    // Down MUST be preserved (never overwritten by drag coords); drag2 coalesces onto drag1.
    assert!(tx.send_touch_hid_report_classified("u", &[1, 10, 0, 20, 0], true, false));
    assert!(tx.send_touch_hid_report_classified("u", &[1, 30, 0, 20, 0], true, false));
    assert!(tx.send_touch_hid_report_classified("u", &[1, 50, 0, 20, 0], true, false));
    assert!(tx.send_touch_hid_report_classified("u", &[0, 50, 0, 20, 0], true, false));

    let down = tx.pop_next(&stop).unwrap();
    let drag = tx.pop_next(&stop).unwrap();
    let up = tx.pop_next(&stop).unwrap();
    assert_eq!(
        down.payload.hid_report_bytes(),
        Some(&[1, 10, 0, 20, 0][..])
    );
    assert_ne!(
        down.pacing,
        PacingClass::TouchDrag,
        "unsent Down edge must never be overwritten"
    );
    assert_eq!(
        drag.payload.hid_report_bytes(),
        Some(&[1, 50, 0, 20, 0][..])
    );
    assert_eq!(drag.pacing, PacingClass::TouchDrag);
    assert_eq!(up.payload.hid_report_bytes(), Some(&[0, 50, 0, 20, 0][..]));
    assert_eq!(up.pacing, PacingClass::Immediate);
    assert_eq!(tx.take_coalesced_touch(), 1);
}

#[test]
fn unsent_down_preserved_across_pre_up_move_and_drags() {
    let tx = ReverseEventSender::with_touch_drag_max_inflight(1);
    let stop = SessionStopSignal::new();

    // 1) Quick swipe burst queued before writer pops Down: Down(100) -> pre_up_move(250) -> Up(250).
    //    Must NOT collapse Down(100) into pre_up_move(250) (would turn a 150 px swipe into a 0 px tap!).
    assert!(tx.send_touch_hid_report_classified("u", &[1, 100, 0, 240, 0], true, true));
    assert!(tx.send_touch_hid_report_classified("u", &[1, 250, 0, 240, 0], true, true));
    assert!(tx.send_touch_hid_report_classified("u", &[0, 250, 0, 240, 0], true, true));
    let r1 = tx.pop_ready(&stop).unwrap();
    let r2 = tx.pop_ready(&stop).unwrap();
    let r3 = tx.pop_ready(&stop).unwrap();
    assert_eq!(
        r1.payload.hid_report_bytes(),
        Some(&[1, 100, 0, 240, 0][..])
    );
    assert_eq!(
        r2.payload.hid_report_bytes(),
        Some(&[1, 250, 0, 240, 0][..])
    );
    assert_eq!(
        r3.payload.hid_report_bytes(),
        Some(&[0, 250, 0, 240, 0][..])
    );
    for c in [r1, r2, r3] {
        tx.on_inflight_acked(c.pacing);
    }

    // 2) Swipe with drags + pre_up_move queued while Down is still unsent:
    //    Down(100) stays intact, Move1(140) + Move2(180) + pre_up_move(250) coalesce into a
    //    non-drag edge at (250), followed by Up(250).
    assert!(tx.send_touch_hid_report_classified("u", &[1, 100, 0, 240, 0], true, true));
    assert!(tx.send_touch_hid_report_classified("u", &[1, 140, 0, 240, 0], true, false));
    assert!(tx.send_touch_hid_report_classified("u", &[1, 180, 0, 240, 0], true, false));
    assert!(tx.send_touch_hid_report_classified("u", &[1, 250, 0, 240, 0], true, true));
    assert!(tx.send_touch_hid_report_classified("u", &[0, 250, 0, 240, 0], true, true));
    let d = tx.pop_ready(&stop).unwrap();
    let pre = tx.pop_ready(&stop).unwrap();
    let u = tx.pop_ready(&stop).unwrap();
    assert_eq!(d.payload.hid_report_bytes(), Some(&[1, 100, 0, 240, 0][..]));
    assert_eq!(
        pre.payload.hid_report_bytes(),
        Some(&[1, 250, 0, 240, 0][..])
    );
    assert_eq!(
        pre.pacing,
        PacingClass::Immediate,
        "pre_up_move must promote coalesced drag to edge"
    );
    assert_eq!(u.payload.hid_report_bytes(), Some(&[0, 250, 0, 240, 0][..]));
    assert_eq!(tx.take_coalesced_touch(), 2);
    for c in [d, pre, u] {
        tx.on_inflight_acked(c.pacing);
    }
}

#[test]
fn synthetic_touch_pulse_stays_fifo_behind_gated_drag() {
    let tx = ReverseEventSender::with_touch_drag_max_inflight(1);
    let stop = SessionStopSignal::new();

    // Synthetic touch pulse (`AcHomePulse`, coalesce=false, force_edge=true) queued behind a
    // gated mid-drag Move2 MUST flush Move2 FIRST in strict FIFO order (never overtake via hid_other).
    assert!(tx.send_touch_hid_report_classified("u", &[1, 10, 0, 20, 0], true, true));
    let s_down = tx.pop_ready(&stop).unwrap();
    assert!(tx.send_touch_hid_report_classified("u", &[1, 20, 0, 20, 0], true, false));
    let s_mv1 = tx.pop_ready(&stop).unwrap();
    assert_eq!(s_mv1.pacing, PacingClass::TouchDrag);
    assert!(tx.send_touch_hid_report_classified("u", &[1, 30, 0, 20, 0], true, false));
    assert!(tx.send_touch_hid_report_classified("u", &[1, 42, 0, 184, 1], false, true));
    assert!(tx.send_touch_hid_report_classified("u", &[0, 42, 0, 184, 1], false, true));
    let s_mv2 = tx.pop_ready(&stop).unwrap();
    let s_home_down = tx.pop_ready(&stop).unwrap();
    let s_home_up = tx.pop_ready(&stop).unwrap();
    assert_eq!(
        s_mv2.payload.hid_report_bytes(),
        Some(&[1, 30, 0, 20, 0][..])
    );
    assert_eq!(
        s_home_down.payload.hid_report_bytes(),
        Some(&[1, 42, 0, 184, 1][..])
    );
    assert_eq!(
        s_home_up.payload.hid_report_bytes(),
        Some(&[0, 42, 0, 184, 1][..])
    );
    for c in [s_down, s_mv1, s_mv2, s_home_down, s_home_up] {
        tx.on_inflight_acked(c.pacing);
    }
}

#[test]
fn hid_send_report_encoder_matches_generic_rtsp_and_bplist_byte_for_byte() {
    let long_uuid = "a".repeat(260);
    let cases: &[(&str, &[u8])] = &[
        ("u", &[0x04]),
        ("11111111-2222-3333-4444-555555555555", &[0x01, 0, 0, 1]),
        ("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", &[1, 10, 0, 20, 0]),
        ("touch-14b-uuid", &[0x5A; 14]),
        ("touch-15b-uuid", &[0xA5; 15]),
        ("4c9b2e10-8a74-4b2c-9d31-6e0f5a123456", &[0x11; 24]),
        (&long_uuid, &[0x33; 24]),
    ];
    let mut bplist_buf = Vec::with_capacity(256);
    let mut wire_buf = Vec::with_capacity(512);
    for (idx, (uuid, report)) in cases.iter().enumerate() {
        let generic_plist = Plist::dict(vec![
            ("type", Plist::String("hidSendReport".into())),
            ("uuid", Plist::String((*uuid).to_string())),
            ("hidReport", Plist::Data((*report).to_vec())),
        ]);
        let generic_bplist = bplist::encode(&generic_plist).unwrap();

        let cseq = (idx as u32) + 1;
        let cmd = OutboundCommand {
            payload: OutboundPayload::from_hid_report(Cow::Owned((*uuid).to_string()), report),
            touch_tip_mask: None,
            pacing: PacingClass::Immediate,
            enqueued_at: Instant::now(),
            kind: EventCommandKind::Touch,
        };
        assert!(encode_outbound_command_into(
            cmd,
            cseq,
            &mut bplist_buf,
            &mut wire_buf
        ));
        assert_eq!(bplist_buf, generic_bplist);
        let generic_wire = encode_rtsp_request(
            "POST",
            "/command",
            cseq,
            Some("application/x-apple-binary-plist"),
            &generic_bplist,
        );
        assert_eq!(wire_buf, generic_wire, "RTSP wire mismatch for cseq={cseq}");
    }
}

#[test]
fn mid_drag_cap_gates_lone_drag_while_edges_and_knobs_bypass_without_reordering() {
    let tx = ReverseEventSender::new();
    let stop = SessionStopSignal::new();

    // Down (edge) + Move1 (mid-drag) both pop immediately.
    assert!(tx.send_touch_hid_report_classified("u", &[1, 10, 0, 20, 0], true, true));
    let down = tx.pop_ready(&stop).unwrap();
    assert_eq!(down.pacing, PacingClass::Immediate);
    assert!(tx.send_touch_hid_report_classified("u", &[1, 20, 0, 20, 0], true, false));
    let mv1 = tx.pop_ready(&stop).unwrap();
    assert_eq!(mv1.pacing, PacingClass::TouchDrag);

    // While Move1 is unacked, Move2..Move4 coalesce in-place and Knob bypasses immediately.
    assert!(tx.send_touch_hid_report_classified("u", &[1, 30, 0, 20, 0], true, false));
    assert!(tx.send_touch_hid_report_classified("u", &[1, 40, 0, 20, 0], true, false));
    assert!(tx.send_touch_hid_report_classified("u", &[1, 50, 0, 20, 0], true, false));
    assert!(tx.send_knob_hid_report_static("k", &[0, 0, 0, 1]));
    let knob = tx.pop_ready(&stop).unwrap();
    assert_eq!(knob.kind, EventCommandKind::Knob);
    assert_eq!(knob.pacing, PacingClass::KnobRotary);
    assert_eq!(tx.take_coalesced_touch(), 2);

    // Enqueuing Up behind Move4 immediately unlocks Move4 THEN Up in strict FIFO order!
    assert!(tx.send_touch_hid_report_classified("u", &[0, 50, 0, 20, 0], true, true));
    let mv4 = tx.pop_ready(&stop).unwrap();
    let up = tx.pop_ready(&stop).unwrap();
    assert_eq!(mv4.payload.hid_report_bytes(), Some(&[1, 50, 0, 20, 0][..]));
    assert_eq!(up.payload.hid_report_bytes(), Some(&[0, 50, 0, 20, 0][..]));
    assert_eq!(up.pacing, PacingClass::Immediate);

    // ACK everything and verify clean slot accounting.
    tx.on_inflight_acked(down.pacing);
    tx.on_inflight_acked(mv1.pacing);
    tx.on_inflight_acked(knob.pacing);
    tx.on_inflight_acked(mv4.pacing);
    tx.on_inflight_acked(up.pacing);
}

#[test]
fn explicit_mid_drag_cap_three_sustains_three_inflight_then_coalesces_with_edge_bypass() {
    let tx = ReverseEventSender::with_touch_drag_max_inflight(3);
    let stop = SessionStopSignal::new();

    // Down (edge) + 3 concurrent unacked mid-drags all pop immediately under explicit cap (3).
    assert!(tx.send_touch_hid_report_classified("u", &[1, 10, 0, 20, 0], true, true));
    let down = tx.pop_ready(&stop).unwrap();
    assert_eq!(down.pacing, PacingClass::Immediate);

    let mut drags = Vec::new();
    for x in [20u8, 30, 40] {
        assert!(tx.send_touch_hid_report_classified("u", &[1, x, 0, 20, 0], true, false));
        let mv = tx.pop_ready(&stop).unwrap();
        assert_eq!(mv.pacing, PacingClass::TouchDrag);
        assert_eq!(mv.payload.hid_report_bytes(), Some(&[1, x, 0, 20, 0][..]));
        drags.push(mv);
    }

    // With 3 mid-drags unacked, 4th..6th moves coalesce in-place while Knob bypasses immediately.
    for x in [50u8, 60, 70] {
        assert!(tx.send_touch_hid_report_classified("u", &[1, x, 0, 20, 0], true, false));
    }
    assert!(tx.send_knob_hid_report_static("k", &[0, 0, 0, 1]));
    let knob = tx.pop_ready(&stop).unwrap();
    assert_eq!(knob.kind, EventCommandKind::Knob);
    assert_eq!(tx.take_coalesced_touch(), 2);

    // ACKing 1 mid-drag immediately unblocks coalesced Move6(70).
    tx.on_inflight_acked(drags[0].pacing);
    let mv6 = tx.pop_ready(&stop).unwrap();
    assert_eq!(mv6.pacing, PacingClass::TouchDrag);
    assert_eq!(mv6.payload.hid_report_bytes(), Some(&[1, 70, 0, 20, 0][..]));

    // With 3 drags still unacked (Move2, Move3, Move6), Move7 + Up bypass immediately in FIFO order.
    tx.on_inflight_acked(down.pacing);
    tx.on_inflight_acked(knob.pacing);
    assert!(tx.send_touch_hid_report_classified("u", &[1, 80, 0, 20, 0], true, false));
    assert!(tx.send_touch_hid_report_classified("u", &[0, 80, 0, 20, 0], true, true));
    let mv7 = tx.pop_ready(&stop).unwrap();
    let up = tx.pop_ready(&stop).unwrap();
    assert_eq!(mv7.payload.hid_report_bytes(), Some(&[1, 80, 0, 20, 0][..]));
    assert_eq!(up.payload.hid_report_bytes(), Some(&[0, 80, 0, 20, 0][..]));
    assert_eq!(up.pacing, PacingClass::Immediate);

    for c in [drags.remove(2), drags.remove(1), mv6, mv7, up] {
        tx.on_inflight_acked(c.pacing);
    }
}

#[test]
fn event_telemetry_formats_cadence_percentiles_and_resets_window() {
    let t0 = Instant::now();
    let mut tel = EventTelemetry::new(t0);
    assert_eq!(tel.flush_cadence(t0, 0, 0, 0, None), None);

    // 5 commands across all 4 EventCommandKind variants with deterministic queue & wire delays
    let samples = [
        (EventCommandKind::Touch, 1_000u64, 5_000u64, 1usize), // tot = 6 ms
        (EventCommandKind::Touch, 2_000, 10_000, 2),           // tot = 12 ms
        (EventCommandKind::Knob, 4_000, 52_000, 4),            // tot = 56 ms (>50)
        (EventCommandKind::OtherHid, 10_000, 110_000, 3),      // tot = 120 ms (>50, >100)
        (EventCommandKind::ControlOrIap2, 20_000, 260_000, 1), // tot = 280 ms (>50, >100, >250)
    ];
    for (idx, (kind, q_us, wire_us, depth)) in samples.into_iter().enumerate() {
        let enq = t0 + Duration::from_millis((idx as u64) * 10);
        let wr = enq + Duration::from_micros(q_us);
        let ack = wr + Duration::from_micros(wire_us);
        let slow = tel.record_ack(
            InflightEntry {
                cseq: (idx + 1) as u32,
                cmd: Cow::Borrowed("hidSendReport"),
                kind,
                pacing: PacingClass::Immediate,
                enqueued_at: enq,
                written_at: wr,
                inflight_depth: depth,
            },
            ack,
            || None,
        );
        // None of Touch/Knob exceeded 80 ms; OtherHid/ControlOrIap2 never emit HID_SLOW_ACK
        assert_eq!(slow, None);
    }

    assert!(!tel.should_flush(t0 + Duration::from_secs(29)));
    assert!(tel.should_flush(t0 + Duration::from_secs(30)));

    let tcp = EventTcpInfo {
        rtt_us: 3_400,
        rttvar_us: 1_200,
        retrans: 1,
        total_retrans: 7,
        unacked: 2,
        snd_cwnd: 10,
    };
    let line = tel
        .flush_cadence(t0 + Duration::from_secs(30), 11, 4, 3, Some(tcp))
        .expect("cadence summary");
    assert_eq!(
        line,
        "touch=2 knob=1 other=1 ctrl=1 coalesced=11 coalesced_knob=4 max_inflight=4 backpressure=3 q_p50_ms=4.0 q_max_ms=20.0 rtt_p50_ms=52.0 rtt_p95_ms=110.0 rtt_max_ms=260.0 gt50=3 gt100=2 gt250=1 ev_rtt_ms=3.4 ev_rttvar_ms=1.2 ev_retrans=1 ev_total_retrans=7 ev_unacked=2 ev_cwnd=10"
    );
    // Window counters reset cleanly while retaining allocated sample capacity
    assert_eq!(tel.total_acked(), 0);
    assert!(tel.q_us.capacity() >= EVENT_TELEMETRY_MAX_SAMPLES);
    assert_eq!(
        tel.flush_cadence(t0 + Duration::from_secs(60), 0, 0, 0, None),
        None
    );
}

#[test]
fn event_telemetry_slow_ack_threshold_and_500ms_rate_limit_suppression() {
    let t0 = Instant::now();
    let mut tel = EventTelemetry::new(t0);
    let tcp = EventTcpInfo {
        rtt_us: 45_600,
        rttvar_us: 12_300,
        retrans: 2,
        total_retrans: 9,
        unacked: 3,
        snd_cwnd: 4,
    };

    // 79.9 ms knob -> strictly below 80 ms threshold, no alert
    let below = tel.record_ack(
        InflightEntry {
            cseq: 1,
            cmd: Cow::Borrowed("hidSendReport"),
            kind: EventCommandKind::Knob,
            pacing: PacingClass::Immediate,
            enqueued_at: t0,
            written_at: t0 + Duration::from_millis(1),
            inflight_depth: 1,
        },
        t0 + Duration::from_micros(79_900),
        || panic!("TCP_INFO must not be sampled below 80 ms slow-ACK threshold"),
    );
    assert_eq!(below, None);

    // 80.0 ms touch -> emits first HID_SLOW_ACK with suppressed=0
    let t1 = t0 + Duration::from_millis(200);
    let first = tel
        .record_ack(
            InflightEntry {
                cseq: 2,
                cmd: Cow::Borrowed("hidSendReport"),
                kind: EventCommandKind::Touch,
                pacing: PacingClass::Immediate,
                enqueued_at: t1,
                written_at: t1 + Duration::from_millis(5),
                inflight_depth: 2,
            },
            t1 + Duration::from_millis(80),
            || Some(tcp),
        )
        .expect("expected HID_SLOW_ACK at 80 ms");
    assert_eq!(
        first,
        "kind=touch q_ms=5.0 wire_ms=75.0 tot_ms=80.0 inflight=2 ev_rtt_ms=45.6 ev_retrans=2 ev_total_retrans=9 ev_unacked=3 ev_cwnd=4 suppressed=0"
    );

    // Two more slow knob ACKs within 500 ms -> suppressed (counter increments to 2)
    for delta_ms in [100u64, 499] {
        let enq = t1 + Duration::from_millis(delta_ms);
        let wr = enq + Duration::from_millis(5);
        let ack_t = t1 + Duration::from_millis(80 + delta_ms);
        let sup = tel.record_ack(
            InflightEntry {
                cseq: 3,
                cmd: Cow::Borrowed("hidSendReport"),
                kind: EventCommandKind::Knob,
                pacing: PacingClass::Immediate,
                enqueued_at: enq,
                written_at: wr,
                inflight_depth: 5,
            },
            ack_t,
            || panic!("TCP_INFO must not be sampled while rate-limited"),
        );
        assert_eq!(sup, None);
    }

    // At +500 ms after previous slow alert -> emits with suppressed=2 and resets suppressed
    let enq_emit = t1 + Duration::from_millis(440);
    let wr_emit = enq_emit + Duration::from_millis(10);
    let ack_emit = t1 + Duration::from_millis(80 + 500);
    let second = tel
        .record_ack(
            InflightEntry {
                cseq: 4,
                cmd: Cow::Borrowed("hidSendReport"),
                kind: EventCommandKind::Knob,
                pacing: PacingClass::Immediate,
                enqueued_at: enq_emit,
                written_at: wr_emit,
                inflight_depth: 6,
            },
            ack_emit,
            || Some(tcp),
        )
        .expect("expected HID_SLOW_ACK after 500 ms cooldown");
    assert_eq!(
        second,
        "kind=knob q_ms=10.0 wire_ms=130.0 tot_ms=140.0 inflight=6 ev_rtt_ms=45.6 ev_retrans=2 ev_total_retrans=9 ev_unacked=3 ev_cwnd=4 suppressed=2"
    );
}

#[test]
fn rotary_knob_paces_to_one_inflight_and_coalesces_signed_deltas_preserving_detents() {
    let tx = ReverseEventSender::new();
    let stop = SessionStopSignal::new();

    // First rotary tick pops immediately with KnobRotary pacing.
    assert!(tx.send_knob_hid_report_static("k", &[0, 0, 0, 1]));
    let first = tx.pop_ready(&stop).unwrap();
    assert_eq!(first.kind, EventCommandKind::Knob);
    assert_eq!(first.pacing, PacingClass::KnobRotary);
    assert_eq!(first.payload.hid_report_bytes(), Some(&[0, 0, 0, 1][..]));

    // While first turn is unacked, 5 consecutive CW ticks coalesce into a single +5 report
    // while non-rotary touch/media commands bypass freely without blocking.
    for _ in 0..5 {
        assert!(tx.send_knob_hid_report_static("k", &[0, 0, 0, 1]));
    }
    assert!(tx.send_hid_report_static("media", &[0x03]));
    assert!(tx.send_touch_hid_report_classified("t", &[1, 10, 0, 20, 0], true, true));

    let media = tx.pop_ready(&stop).unwrap();
    assert_eq!(media.kind, EventCommandKind::OtherHid);
    let touch = tx.pop_ready(&stop).unwrap();
    assert_eq!(touch.kind, EventCommandKind::Touch);
    assert_eq!(tx.take_coalesced_knob(), 4);

    // ACKing the 1st rotary turn unlocks the coalesced +5 turn immediately.
    tx.on_inflight_acked(first.pacing);
    let coalesced = tx.pop_ready(&stop).unwrap();
    assert_eq!(coalesced.pacing, PacingClass::KnobRotary);
    assert_eq!(
        coalesced.payload.hid_report_bytes(),
        Some(&[0, 0, 0, 5][..])
    );

    for c in [media, touch, coalesced] {
        tx.on_inflight_acked(c.pacing);
    }
}

#[test]
fn rotary_knob_button_edges_unlock_queued_rotation_fifo_and_preserve_held_button_spins() {
    let tx = ReverseEventSender::new();
    let stop = SessionStopSignal::new();

    // 1st rotary tick is in flight; 3 more ticks coalesce to +3, then Select press arrives.
    assert!(tx.send_knob_hid_report_static("k", &[0, 0, 0, 1]));
    let r1 = tx.pop_ready(&stop).unwrap();
    for _ in 0..3 {
        assert!(tx.send_knob_hid_report_static("k", &[0, 0, 0, 1]));
    }
    assert!(tx.send_knob_hid_report_static("k", &[1, 0, 0, 0]));

    // Select press immediately unlocks coalesced +3 THEN Select press in strict FIFO order.
    let r2 = tx.pop_ready(&stop).unwrap();
    let select_down = tx.pop_ready(&stop).unwrap();
    assert_eq!(r2.payload.hid_report_bytes(), Some(&[0, 0, 0, 3][..]));
    assert_eq!(r2.pacing, PacingClass::KnobRotary);
    assert_eq!(
        select_down.payload.hid_report_bytes(),
        Some(&[1, 0, 0, 0][..])
    );
    assert_eq!(select_down.pacing, PacingClass::Immediate);
    assert_eq!(tx.take_coalesced_knob(), 2);

    // Spinning while Select stays held coalesces cleanly, then releasing Select unlocks FIFO.
    assert!(tx.send_knob_hid_report_static("k", &[1, 0, 0, 1]));
    assert!(tx.send_knob_hid_report_static("k", &[1, 0, 0, 1]));
    assert!(tx.send_knob_hid_report_static("k", &[0, 0, 0, 0]));
    let held_spin = tx.pop_ready(&stop).unwrap();
    let select_up = tx.pop_ready(&stop).unwrap();
    assert_eq!(
        held_spin.payload.hid_report_bytes(),
        Some(&[1, 0, 0, 2][..])
    );
    assert_eq!(
        select_up.payload.hid_report_bytes(),
        Some(&[0, 0, 0, 0][..])
    );

    // Simultaneous button change + wheel is an edge (never overwritten by subsequent spins).
    assert!(tx.send_knob_hid_report_static("k", &[4, 0, 0, 1]));
    assert!(tx.send_knob_hid_report_static("k", &[4, 0, 0, 1]));
    let back_edge = tx.pop_ready(&stop).unwrap();
    assert_eq!(back_edge.pacing, PacingClass::Immediate);
    assert_eq!(
        back_edge.payload.hid_report_bytes(),
        Some(&[4, 0, 0, 1][..])
    );
    for c in [r1, r2, select_down, held_spin, select_up, back_edge] {
        tx.on_inflight_acked(c.pacing);
    }
    let after_back = tx.pop_ready(&stop).unwrap();
    assert_eq!(after_back.pacing, PacingClass::KnobRotary);
    assert_eq!(
        after_back.payload.hid_report_bytes(),
        Some(&[4, 0, 0, 1][..])
    );
    tx.on_inflight_acked(after_back.pacing);
}

#[test]
fn rotary_knob_opposite_turns_cancel_to_zero_and_preserve_conservation() {
    let tx = ReverseEventSender::new();
    let stop = SessionStopSignal::new();

    assert!(tx.send_knob_hid_report_static("k", &[0, 0, 0, 1]));
    let r1 = tx.pop_ready(&stop).unwrap();

    // Partial reversal (+3 then -1 -> +2) followed by exact cancellation (-2 -> dropped!).
    assert!(tx.send_knob_hid_report_static("k", &[0, 0, 0, 3]));
    assert!(tx.send_knob_hid_report_static("k", &[0, 0, 0, (-1i8) as u8]));
    assert!(tx.send_knob_hid_report_static("k", &[0, 0, 0, (-2i8) as u8]));
    assert_eq!(tx.take_coalesced_knob(), 3);

    // Next fresh turn starts cleanly at -1 (the cancelled entry was popped).
    assert!(tx.send_knob_hid_report_static("k", &[0, 0, 0, (-1i8) as u8]));
    tx.on_inflight_acked(r1.pacing);
    let r_ccw = tx.pop_ready(&stop).unwrap();
    assert_eq!(
        r_ccw.payload.hid_report_bytes(),
        Some(&[0, 0, 0, (-1i8) as u8][..])
    );
    tx.on_inflight_acked(r_ccw.pacing);
}

#[test]
fn rotary_knob_overflow_splits_losslessly_within_hid_wheel_bounds() {
    let tx = ReverseEventSender::new();
    let stop = SessionStopSignal::new();

    assert!(tx.send_knob_hid_report_static("k", &[0, 0, 0, 1]));
    let r1 = tx.pop_ready(&stop).unwrap();

    // 1) Positive overflow (+120 + +10 -> +127 and +3) stays gated while r1 is in flight.
    assert!(tx.send_knob_hid_report_static("k", &[0, 0, 0, 120]));
    assert!(tx.send_knob_hid_report_static("k", &[0, 0, 0, 10]));
    assert!(tx.send_night_mode(true));
    let nm = tx.pop_ready(&stop).unwrap();
    assert_eq!(nm.kind, EventCommandKind::ControlOrIap2);

    tx.on_inflight_acked(r1.pacing);
    let r_pos_full = tx.pop_ready(&stop).unwrap();
    assert_eq!(
        r_pos_full.payload.hid_report_bytes(),
        Some(&[0, 0, 0, 127][..])
    );
    tx.on_inflight_acked(r_pos_full.pacing);
    let r_pos_rem = tx.pop_ready(&stop).unwrap();
    assert_eq!(
        r_pos_rem.payload.hid_report_bytes(),
        Some(&[0, 0, 0, 3][..])
    );

    // 2) Negative overflow (-120 + -10 -> -127 [0x81] and -3 [0xFD]) + raw i8::MIN (0x80 -> -127)
    //    never emit out-of-range -128 and unlock losslessly ahead of a D-pad edge.
    assert!(tx.send_knob_hid_report_static("k", &[0, 0, 0, (-120i8) as u8]));
    assert!(tx.send_knob_hid_report_static("k", &[0, 0, 0, (-10i8) as u8]));
    assert!(tx.send_knob_hid_report_static("k", &[0, 0, 0, 0x80]));
    assert!(tx.send_knob_hid_report_static("k", &[0, 1, 0, 0]));

    let n1 = tx.pop_ready(&stop).unwrap();
    let n2 = tx.pop_ready(&stop).unwrap();
    let n3 = tx.pop_ready(&stop).unwrap();
    let dpad = tx.pop_ready(&stop).unwrap();
    assert_eq!(n1.payload.hid_report_bytes(), Some(&[0, 0, 0, 0x81][..]));
    assert_eq!(n2.payload.hid_report_bytes(), Some(&[0, 0, 0, 0x81][..]));
    assert_eq!(n3.payload.hid_report_bytes(), Some(&[0, 0, 0, 0xFD][..]));
    assert_eq!(dpad.payload.hid_report_bytes(), Some(&[0, 1, 0, 0][..]));
    assert_eq!(dpad.pacing, PacingClass::Immediate);

    for c in [nm, r_pos_rem, n1, n2, n3, dpad] {
        tx.on_inflight_acked(c.pacing);
    }
}
