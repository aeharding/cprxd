// SPDX-License-Identifier: GPL-3.0-or-later
//! Commander Knob wheel coalescer preserving strict spin-before-select ordering
//! (`docs/IPC_V1.md` §6.1).

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KnobButtons {
    pub select: bool,
    pub home: bool,
    pub back: bool,
    pub dpad_x: i8,
    pub dpad_y: i8,
}

impl KnobButtons {
    pub const fn encode_with_wheel(self, wheel: i8) -> [u8; 4] {
        let b0 = (self.select as u8) | ((self.home as u8) << 1) | ((self.back as u8) << 2);
        [b0, self.dpad_x as u8, self.dpad_y as u8, wheel as u8]
    }
}

/// Maximum discrete `±1` wheel reports emitted from a single pipelined `K` datagram so a
/// malformed extreme delta (e.g. `±127`) cannot flood the Reverse Event HID queue.
pub const MAX_PIPELINED_WHEEL_STEPS: usize = 32;

/// Stop-and-wait / Pipelined Commander Knob HID helper.
///
/// - Drops no-op `K` datagrams (`!buttons_changed && wheel == 0`) so neutral/duplicate reports
///   never waste a Reverse Event TCP RTT.
/// - In pipelined mode ([`Self::feed_pipelined`], default `ev_stop_wait = false`), emits discrete
///   `±1` wheel ticks with the *previous* button state strictly before any button/D-pad edge so
///   fast spins stream at full hardware detent rate without multi-click `+N` clamping or RTT stalls.
/// - In stop-and-wait fallback mode ([`Self::feed`] + [`Self::on_ack`], `CPRX_EV_STOP_WAIT=1`),
///   accumulates rapid spins via saturating `i8` addition while a previous report is in flight and
///   flushes `pending_wheel` with the previous button state before any button/D-pad edge.
#[derive(Debug, Clone)]
pub struct KnobCoalescer {
    inflight: bool,
    sess_gen: u64,
    active_buttons: KnobButtons,
    pending_wheel: i8,
    pending_wheel_buttons: KnobButtons,
    pending_buttons: Option<KnobButtons>,
}

impl Default for KnobCoalescer {
    fn default() -> Self {
        Self::new()
    }
}

impl KnobCoalescer {
    pub fn new() -> Self {
        Self {
            inflight: false,
            sess_gen: 1,
            active_buttons: KnobButtons::default(),
            pending_wheel: 0,
            pending_wheel_buttons: KnobButtons::default(),
            pending_buttons: None,
        }
    }

    pub fn session_gen(&self) -> u64 {
        self.sess_gen
    }

    /// Returns `true` while a knob HID report is awaiting its stop-and-wait ACK.
    pub fn is_inflight(&self) -> bool {
        self.inflight
    }

    /// Clears in-flight, button, and queued follow-up state when an outbound knob report could not
    /// be queued (e.g. no active session or channel closed during teardown) so the coalescer never
    /// wedges waiting for an ACK that will never arrive and never leaks stale button edges.
    pub fn on_send_failed(&mut self) {
        self.inflight = false;
        self.active_buttons = KnobButtons::default();
        self.pending_wheel = 0;
        self.pending_buttons = None;
    }

    pub fn reset(&mut self) {
        self.sess_gen = self.sess_gen.wrapping_add(1).max(1);
        self.inflight = false;
        self.active_buttons = KnobButtons::default();
        self.pending_wheel = 0;
        self.pending_wheel_buttons = KnobButtons::default();
        self.pending_buttons = None;
    }

    /// Feeds one `K` report in **pipelined** mode (`ev_stop_wait = false`):
    /// - Drops neutral/duplicate no-op datagrams (`!buttons_changed && wheel == 0`).
    /// - Expands non-zero `wheel` into discrete `±1` detent reports (capped at
    ///   [`MAX_PIPELINED_WHEEL_STEPS`]) carrying the *previous* button state FIRST so rapid
    ///   rotary spins never suffer multi-click `+N` clamping or RTT stalls, and "spin + Select"
    ///   strictly preserves wheel-before-button TCP byte order!
    /// - Emits any button/D-pad change strictly AFTER the wheel ticks.
    pub fn feed_pipelined(&mut self, buttons: KnobButtons, wheel: i8) -> Vec<[u8; 4]> {
        let buttons_changed = buttons != self.active_buttons;
        if !buttons_changed && wheel == 0 {
            return Vec::new();
        }
        let steps = usize::from(wheel.unsigned_abs()).min(MAX_PIPELINED_WHEEL_STEPS);
        let mut out = Vec::with_capacity(steps + usize::from(buttons_changed));
        if steps > 0 {
            let step: i8 = if wheel > 0 { 1 } else { -1 };
            let rep = self.active_buttons.encode_with_wheel(step);
            for _ in 0..steps {
                out.push(rep);
            }
        }
        if buttons_changed {
            self.active_buttons = buttons;
            out.push(buttons.encode_with_wheel(0));
        }
        out
    }

    /// Feeds one `K` report in **stop-and-wait** mode (`CPRX_EV_STOP_WAIT=1`); returns an immediate
    /// 4-byte HID report if not currently in flight, or `None` for no-op / queued reports.
    pub fn feed(&mut self, buttons: KnobButtons, wheel: i8) -> Option<[u8; 4]> {
        let buttons_changed = buttons != self.active_buttons;
        if !buttons_changed && wheel == 0 {
            return None;
        }

        if !self.inflight {
            if wheel != 0 && buttons_changed {
                // Ordering invariant: emit wheel with PREVIOUS buttons first, queue new buttons!
                let prev = self.active_buttons;
                self.active_buttons = buttons;
                self.pending_buttons = Some(buttons);
                self.inflight = true;
                return Some(prev.encode_with_wheel(wheel));
            }
            self.active_buttons = buttons;
            self.inflight = true;
            return Some(buttons.encode_with_wheel(wheel));
        }

        // Currently in flight: coalesce wheel, and preserve strict wheel-before-button order
        if buttons_changed {
            if self.pending_wheel == 0 {
                self.pending_wheel_buttons = self.active_buttons;
            }
            self.active_buttons = buttons;
            self.pending_buttons = Some(buttons);
            if wheel != 0 {
                self.pending_wheel = self.pending_wheel.saturating_add(wheel);
            }
        } else if wheel != 0 {
            if self.pending_wheel == 0 {
                self.pending_wheel_buttons = self.active_buttons;
            }
            self.pending_wheel = self.pending_wheel.saturating_add(wheel);
        }
        None
    }

    /// Called when the previous knob `hidSendReport` `200 OK` returns for `gen`.
    /// Immediately returns the next coalesced 4-byte HID report to transmit (if any).
    pub fn on_ack(&mut self, sess_gen: u64) -> Option<[u8; 4]> {
        if sess_gen != self.sess_gen {
            return None;
        }
        if self.pending_wheel != 0 {
            let w = self.pending_wheel;
            let b = self.pending_wheel_buttons;
            self.pending_wheel = 0;
            self.inflight = true;
            return Some(b.encode_with_wheel(w));
        }
        if let Some(b) = self.pending_buttons.take() {
            self.inflight = true;
            return Some(b.encode_with_wheel(0));
        }
        self.inflight = false;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flushes_accumulated_wheel_with_prior_buttons_before_select_edge() {
        let mut kc = KnobCoalescer::new();
        let g = kc.session_gen();
        let neutral = KnobButtons::default();
        let select_down = KnobButtons {
            select: true,
            ..Default::default()
        };

        // First tick dispatches immediately
        assert_eq!(kc.feed(neutral, 1), Some([0, 0, 0, 1]));

        // While in flight: 3 more clockwise clicks + immediate Select press
        assert_eq!(kc.feed(neutral, 1), None);
        assert_eq!(kc.feed(neutral, 1), None);
        assert_eq!(kc.feed(neutral, 1), None);
        assert_eq!(kc.feed(select_down, 0), None);

        // Ack 1 -> MUST emit coalesced +3 wheel with NEUTRAL buttons FIRST!
        assert_eq!(kc.on_ack(g), Some([0, 0, 0, 3]));
        // Ack 2 -> THEN emit Select down with wheel=0!
        assert_eq!(kc.on_ack(g), Some([1, 0, 0, 0]));
        // Ack 3 -> idle
        assert_eq!(kc.on_ack(g), None);

        // Stale ack from old session generation is ignored
        kc.reset();
        assert_eq!(kc.on_ack(g), None);
    }

    #[test]
    fn on_send_failed_clears_inflight_and_prevents_wedge() {
        let mut kc = KnobCoalescer::new();
        let neutral = KnobButtons::default();
        let select_down = KnobButtons {
            select: true,
            ..Default::default()
        };

        assert!(!kc.is_inflight());
        assert_eq!(kc.feed(select_down, 1), Some([0, 0, 0, 1]));
        assert!(kc.is_inflight());

        // Simulate dropped send (e.g. before session live): must immediately unwedge!
        kc.on_send_failed();
        assert!(!kc.is_inflight());

        // Next report dispatches immediately without waiting for any ACK!
        assert_eq!(kc.feed(neutral, 2), Some([0, 0, 0, 2]));
        assert!(kc.is_inflight());
    }

    #[test]
    fn neutral_noop_is_dropped_and_pipelined_emits_discrete_unit_detents_before_buttons() {
        let mut kc = KnobCoalescer::new();
        let neutral = KnobButtons::default();
        let select_down = KnobButtons {
            select: true,
            ..Default::default()
        };

        // 1) Stop-and-wait mode: neutral no-op MUST be dropped without arming `inflight`!
        assert_eq!(kc.feed(neutral, 0), None);
        assert!(!kc.is_inflight());

        // 2) Pipelined mode: neutral/duplicate no-ops emit nothing.
        assert!(kc.feed_pipelined(neutral, 0).is_empty());

        // 3) Multi-click delta expands into discrete +1 ticks (zero multi-click +N clamping).
        assert_eq!(
            kc.feed_pipelined(neutral, 4),
            vec![[0, 0, 0, 1], [0, 0, 0, 1], [0, 0, 0, 1], [0, 0, 0, 1]]
        );

        // 4) Spin + Select edge preserves strict wheel-before-button order with previous buttons.
        assert_eq!(
            kc.feed_pipelined(select_down, -3),
            vec![
                [0, 0, 0, 0xFF],
                [0, 0, 0, 0xFF],
                [0, 0, 0, 0xFF],
                [1, 0, 0, 0],
            ]
        );
        // Duplicate Select hold with wheel=0 is a no-op; releasing Select emits neutral once.
        assert!(kc.feed_pipelined(select_down, 0).is_empty());
        assert_eq!(kc.feed_pipelined(neutral, 0), vec![[0, 0, 0, 0]]);
        assert!(kc.feed_pipelined(neutral, 0).is_empty());

        // 5) Extreme deltas (including i8::MIN = -128) are cleanly capped at MAX_PIPELINED_WHEEL_STEPS.
        let max_cw = kc.feed_pipelined(neutral, i8::MAX);
        assert_eq!(max_cw.len(), MAX_PIPELINED_WHEEL_STEPS);
        assert!(max_cw.iter().all(|&r| r == [0, 0, 0, 1]));

        let max_ccw = kc.feed_pipelined(neutral, i8::MIN);
        assert_eq!(max_ccw.len(), MAX_PIPELINED_WHEEL_STEPS);
        assert!(max_ccw.iter().all(|&r| r == [0, 0, 0, 0xFF]));
    }
}
