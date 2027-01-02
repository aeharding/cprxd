// SPDX-License-Identifier: GPL-3.0-or-later
//! Bounded per-window Reverse Event TCP telemetry (`HID_EVENT_CADENCE` and `HID_SLOW_ACK`).

use super::{
    EVENT_CADENCE_WINDOW, EVENT_SLOW_ACK_MIN_INTERVAL, EVENT_SLOW_ACK_THRESHOLD_US,
    EVENT_TELEMETRY_MAX_SAMPLES, EventCommandKind, PacingClass,
};
use crate::rtsp_wire::EventTcpInfo;
use std::borrow::Cow;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub(super) struct InflightEntry {
    pub(super) cseq: u32,
    pub(super) cmd: Cow<'static, str>,
    pub(super) kind: EventCommandKind,
    pub(super) pacing: PacingClass,
    pub(super) enqueued_at: Instant,
    pub(super) written_at: Instant,
    pub(super) inflight_depth: usize,
}

pub(super) struct InflightState {
    pub(super) pending: VecDeque<InflightEntry>,
    pub(super) closed: bool,
}

#[inline]
fn tenths_ms(us: u32) -> (u32, u32) {
    let t = us / 100;
    (t / 10, t % 10)
}

#[inline]
fn percentile_tenths_ms(sorted: &[u32], pct: usize) -> (u32, u32) {
    if sorted.is_empty() {
        return (0, 0);
    }
    let n = sorted.len();
    let idx = ((n - 1) * pct / 100).min(n - 1);
    tenths_ms(sorted[idx])
}

#[inline]
fn dur_to_u32_us(d: Duration) -> u32 {
    d.as_micros().min(u128::from(u32::MAX)) as u32
}

/// Bounded per-window Reverse Event TCP telemetry accumulator (`HID_EVENT_CADENCE` & `HID_SLOW_ACK`).
pub(super) struct EventTelemetry {
    win_start: Instant,
    touch: u32,
    knob: u32,
    other_hid: u32,
    ctrl: u32,
    max_inflight: usize,
    pub(super) q_us: Vec<u32>,
    wire_rtt_us: Vec<u32>,
    q_max_us: u32,
    wire_max_us: u32,
    gt50: u32,
    gt100: u32,
    gt250: u32,
    last_slow_ack: Option<Instant>,
    slow_ack_suppressed: u32,
}

impl EventTelemetry {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            win_start: now,
            touch: 0,
            knob: 0,
            other_hid: 0,
            ctrl: 0,
            max_inflight: 0,
            q_us: Vec::with_capacity(EVENT_TELEMETRY_MAX_SAMPLES),
            wire_rtt_us: Vec::with_capacity(EVENT_TELEMETRY_MAX_SAMPLES),
            q_max_us: 0,
            wire_max_us: 0,
            gt50: 0,
            gt100: 0,
            gt250: 0,
            last_slow_ack: None,
            slow_ack_suppressed: 0,
        }
    }

    pub(super) fn total_acked(&self) -> u32 {
        self.touch
            .saturating_add(self.knob)
            .saturating_add(self.other_hid)
            .saturating_add(self.ctrl)
    }

    pub(super) fn should_flush(&self, now: Instant) -> bool {
        self.next_flush_delay(now).is_some_and(|d| d.is_zero())
    }

    pub(super) fn next_flush_delay(&self, now: Instant) -> Option<Duration> {
        if self.total_acked() == 0 {
            return None;
        }
        Some(EVENT_CADENCE_WINDOW.saturating_sub(now.saturating_duration_since(self.win_start)))
    }

    /// Records one ACKed outbound command and returns a formatted `HID_SLOW_ACK` payload if a
    /// `Touch` or `Knob` command exceeded `80 ms` total latency outside the `500 ms` rate limit.
    pub(super) fn record_ack(
        &mut self,
        entry: InflightEntry,
        acked_at: Instant,
        sample_tcp: impl FnOnce() -> Option<EventTcpInfo>,
    ) -> Option<String> {
        match entry.kind {
            EventCommandKind::Touch => self.touch = self.touch.saturating_add(1),
            EventCommandKind::Knob => self.knob = self.knob.saturating_add(1),
            EventCommandKind::OtherHid => self.other_hid = self.other_hid.saturating_add(1),
            EventCommandKind::ControlOrIap2 => self.ctrl = self.ctrl.saturating_add(1),
        }
        self.max_inflight = self.max_inflight.max(entry.inflight_depth);

        let q_us = dur_to_u32_us(
            entry
                .written_at
                .saturating_duration_since(entry.enqueued_at),
        );
        let wire_us = dur_to_u32_us(acked_at.saturating_duration_since(entry.written_at));
        let tot_us = dur_to_u32_us(acked_at.saturating_duration_since(entry.enqueued_at));

        self.q_max_us = self.q_max_us.max(q_us);
        self.wire_max_us = self.wire_max_us.max(wire_us);
        if self.q_us.len() < EVENT_TELEMETRY_MAX_SAMPLES {
            self.q_us.push(q_us);
            self.wire_rtt_us.push(wire_us);
        }
        if tot_us > 50_000 {
            self.gt50 = self.gt50.saturating_add(1);
        }
        if tot_us > 100_000 {
            self.gt100 = self.gt100.saturating_add(1);
        }
        if tot_us > 250_000 {
            self.gt250 = self.gt250.saturating_add(1);
        }

        let slow_kind = match entry.kind {
            EventCommandKind::Touch => Some("touch"),
            EventCommandKind::Knob => Some("knob"),
            EventCommandKind::OtherHid | EventCommandKind::ControlOrIap2 => None,
        };
        if let Some(kind_str) = slow_kind
            && tot_us >= EVENT_SLOW_ACK_THRESHOLD_US
        {
            if self.last_slow_ack.is_some_and(|last| {
                acked_at.saturating_duration_since(last) < EVENT_SLOW_ACK_MIN_INTERVAL
            }) {
                self.slow_ack_suppressed = self.slow_ack_suppressed.saturating_add(1);
                return None;
            }
            self.last_slow_ack = Some(acked_at);
            let suppressed = std::mem::take(&mut self.slow_ack_suppressed);
            let tcp = sample_tcp().unwrap_or_default();
            let (qi, qf) = tenths_ms(q_us);
            let (wi, wf) = tenths_ms(wire_us);
            let (ti, tf) = tenths_ms(tot_us);
            let (ri, rf) = tenths_ms(tcp.rtt_us);
            return Some(format!(
                "kind={kind_str} q_ms={qi}.{qf} wire_ms={wi}.{wf} tot_ms={ti}.{tf} inflight={} ev_rtt_ms={ri}.{rf} ev_retrans={} ev_total_retrans={} ev_unacked={} ev_cwnd={} suppressed={suppressed}",
                entry.inflight_depth, tcp.retrans, tcp.total_retrans, tcp.unacked, tcp.snd_cwnd
            ));
        }
        None
    }

    /// Formats and resets the current `HID_EVENT_CADENCE` window if `>= 1` command was ACKed.
    pub(super) fn flush_cadence(
        &mut self,
        now: Instant,
        coalesced_touch: u32,
        coalesced_knob: u32,
        backpressure: u32,
        tcp: Option<EventTcpInfo>,
    ) -> Option<String> {
        self.win_start = now;
        if self.total_acked() == 0 {
            return None;
        }
        self.q_us.sort_unstable();
        self.wire_rtt_us.sort_unstable();
        let (qp50_i, qp50_f) = percentile_tenths_ms(&self.q_us, 50);
        let (qmax_i, qmax_f) = tenths_ms(self.q_max_us);
        let (rp50_i, rp50_f) = percentile_tenths_ms(&self.wire_rtt_us, 50);
        let (rp95_i, rp95_f) = percentile_tenths_ms(&self.wire_rtt_us, 95);
        let (rmax_i, rmax_f) = tenths_ms(self.wire_max_us);
        let t = tcp.unwrap_or_default();
        let (ev_rtt_i, ev_rtt_f) = tenths_ms(t.rtt_us);
        let (ev_var_i, ev_var_f) = tenths_ms(t.rttvar_us);
        let line = format!(
            "touch={} knob={} other={} ctrl={} coalesced={coalesced_touch} coalesced_knob={coalesced_knob} max_inflight={} backpressure={backpressure} q_p50_ms={qp50_i}.{qp50_f} q_max_ms={qmax_i}.{qmax_f} rtt_p50_ms={rp50_i}.{rp50_f} rtt_p95_ms={rp95_i}.{rp95_f} rtt_max_ms={rmax_i}.{rmax_f} gt50={} gt100={} gt250={} ev_rtt_ms={ev_rtt_i}.{ev_rtt_f} ev_rttvar_ms={ev_var_i}.{ev_var_f} ev_retrans={} ev_total_retrans={} ev_unacked={} ev_cwnd={}",
            self.touch,
            self.knob,
            self.other_hid,
            self.ctrl,
            self.max_inflight,
            self.gt50,
            self.gt100,
            self.gt250,
            t.retrans,
            t.total_retrans,
            t.unacked,
            t.snd_cwnd
        );
        self.touch = 0;
        self.knob = 0;
        self.other_hid = 0;
        self.ctrl = 0;
        self.max_inflight = 0;
        self.q_us.clear();
        self.wire_rtt_us.clear();
        self.q_max_us = 0;
        self.wire_max_us = 0;
        self.gt50 = 0;
        self.gt100 = 0;
        self.gt250 = 0;
        Some(line)
    }
}
