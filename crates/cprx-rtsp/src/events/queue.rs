// SPDX-License-Identifier: GPL-3.0-or-later
//! Priority outbound command queue (`HidOther > Knob > Touch > Control > Iap2`) with in-flight
//! pacing, edge priority FIFO bypass, and in-place touch drag + rotary knob delta coalescing.

use super::coalesce::{
    KnobCoalesceAction, clamp_wheel_report, touch_tip_bitmask, try_coalesce_rotary_back,
};
use super::{
    EVENT_KNOB_ROTARY_MAX_INFLIGHT, EVENT_PIPELINE_MAX_INFLIGHT, EVENT_TOUCH_DRAG_DEFAULT_INFLIGHT,
    EventCommandKind, EventPriority, OutboundCommand, OutboundPayload, PacingClass,
};
use crate::rtsp_wire::SessionStopSignal;
use std::borrow::Cow;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

struct EventQueueState {
    hid_other: VecDeque<OutboundCommand>,
    hid_knob: VecDeque<OutboundCommand>,
    hid_touch: VecDeque<OutboundCommand>,
    control: VecDeque<OutboundCommand>,
    iap2: VecDeque<OutboundCommand>,
    inflight_total: usize,
    inflight_touch_drags: usize,
    inflight_knob_rotary: usize,
    touch_drag_max_inflight: usize,
    backpressure_waits: u32,
    last_touch_tip_mask: Option<u8>,
    last_knob_buttons: [u8; 3],
    closed: bool,
    #[cfg(test)]
    connected: bool,
}

impl EventQueueState {
    fn new(touch_drag_max_inflight: usize) -> Self {
        Self {
            hid_other: VecDeque::with_capacity(16),
            hid_knob: VecDeque::with_capacity(8),
            hid_touch: VecDeque::with_capacity(8),
            control: VecDeque::with_capacity(16),
            iap2: VecDeque::with_capacity(16),
            inflight_total: 0,
            inflight_touch_drags: 0,
            inflight_knob_rotary: 0,
            touch_drag_max_inflight: touch_drag_max_inflight.clamp(1, EVENT_PIPELINE_MAX_INFLIGHT),
            backpressure_waits: 0,
            last_touch_tip_mask: None,
            last_knob_buttons: [0; 3],
            closed: false,
            #[cfg(test)]
            connected: false,
        }
    }

    fn total_queued(&self) -> usize {
        self.hid_other.len()
            + self.hid_knob.len()
            + self.hid_touch.len()
            + self.control.len()
            + self.iap2.len()
    }

    /// Returns `true` when the head of `hid_knob` is ready to transmit.
    ///
    /// Pure rotary turns (`PacingClass::KnobRotary`) wait while `inflight_knob_rotary >= 1` so
    /// subsequent spins coalesce their signed relative deltas in-place rather than piling 6 serial
    /// HTTP requests behind a slow peer handler. The instant any non-rotary knob edge (Select,
    /// Back, Home, D-pad tilt) queues behind pending rotary turn(s), the front unlocks immediately
    /// to preserve strict spin-before-button FIFO order with zero rotary-cap delay.
    fn can_pop_knob(&self) -> bool {
        let Some(front) = self.hid_knob.front() else {
            return false;
        };
        front.pacing != PacingClass::KnobRotary
            || self.inflight_knob_rotary < EVENT_KNOB_ROTARY_MAX_INFLIGHT
            || self
                .hid_knob
                .iter()
                .skip(1)
                .any(|cmd| cmd.pacing != PacingClass::KnobRotary)
    }

    /// Returns `true` when the head of `hid_touch` is ready to transmit.
    ///
    /// A lone coalesceable mid-drag move waits while `inflight_touch_drags >= touch_drag_max_inflight`
    /// so fresher finger positions overwrite it in-place rather than queuing stale coordinates behind
    /// wireless jitter. The instant any edge (`Up`, multi-finger change, `pre_up_move`) queues behind
    /// it (`hid_touch.len() > 1`), the front unlocks immediately so strict FIFO touch ordering is
    /// preserved with zero drag-cap delay on finger release.
    fn can_pop_touch(&self) -> bool {
        let Some(front) = self.hid_touch.front() else {
            return false;
        };
        front.pacing != PacingClass::TouchDrag
            || self.hid_touch.len() > 1
            || self.inflight_touch_drags < self.touch_drag_max_inflight
    }

    fn pop_next_eligible(&mut self) -> Option<OutboundCommand> {
        if let Some(cmd) = self.hid_other.pop_front() {
            return Some(cmd);
        }
        if self.can_pop_knob()
            && let Some(cmd) = self.hid_knob.pop_front()
        {
            return Some(cmd);
        }
        if self.can_pop_touch()
            && let Some(cmd) = self.hid_touch.pop_front()
        {
            return Some(cmd);
        }
        self.control.pop_front().or_else(|| self.iap2.pop_front())
    }
}

struct ReverseEventShared {
    queue: Mutex<EventQueueState>,
    cv: Condvar,
    #[cfg(test)]
    hid_acks: AtomicU32,
    #[cfg(test)]
    knob_acks: AtomicU32,
    coalesced_touch: AtomicU32,
    coalesced_knob: AtomicU32,
}

/// Thread-safe handle for enqueuing `POST /command` messages onto the Reverse Event TCP channel.
#[derive(Clone)]
pub struct ReverseEventSender {
    shared: Arc<ReverseEventShared>,
}

impl ReverseEventSender {
    pub fn new() -> Self {
        Self::with_touch_drag_max_inflight(EVENT_TOUCH_DRAG_DEFAULT_INFLIGHT)
    }

    pub fn with_touch_drag_max_inflight(touch_drag_max_inflight: usize) -> Self {
        Self {
            shared: Arc::new(ReverseEventShared {
                queue: Mutex::new(EventQueueState::new(touch_drag_max_inflight)),
                cv: Condvar::new(),
                #[cfg(test)]
                hid_acks: AtomicU32::new(0),
                #[cfg(test)]
                knob_acks: AtomicU32::new(0),
                coalesced_touch: AtomicU32::new(0),
                coalesced_knob: AtomicU32::new(0),
            }),
        }
    }

    #[cfg(test)]
    pub(super) fn set_connected(&self, connected: bool) {
        if let Ok(mut st) = self.shared.queue.lock() {
            st.connected = connected;
        }
    }

    pub(super) fn take_coalesced_touch(&self) -> u32 {
        self.shared.coalesced_touch.swap(0, Ordering::AcqRel)
    }

    pub(super) fn take_coalesced_knob(&self) -> u32 {
        self.shared.coalesced_knob.swap(0, Ordering::AcqRel)
    }

    pub(super) fn take_backpressure_waits(&self) -> u32 {
        self.shared
            .queue
            .lock()
            .map(|mut st| std::mem::take(&mut st.backpressure_waits))
            .unwrap_or(0)
    }

    pub(super) fn on_inflight_acked(&self, pacing: PacingClass) {
        if let Ok(mut st) = self.shared.queue.lock() {
            st.inflight_total = st.inflight_total.saturating_sub(1);
            match pacing {
                PacingClass::TouchDrag => {
                    st.inflight_touch_drags = st.inflight_touch_drags.saturating_sub(1);
                }
                PacingClass::KnobRotary => {
                    st.inflight_knob_rotary = st.inflight_knob_rotary.saturating_sub(1);
                }
                PacingClass::Immediate => {}
            }
            self.shared.cv.notify_one();
        }
    }

    #[cfg(test)]
    pub(super) fn record_ack(&self, kind: EventCommandKind) {
        match kind {
            EventCommandKind::Knob => {
                self.shared.hid_acks.fetch_add(1, Ordering::Release);
                self.shared.knob_acks.fetch_add(1, Ordering::Release);
            }
            EventCommandKind::Touch | EventCommandKind::OtherHid => {
                self.shared.hid_acks.fetch_add(1, Ordering::Release);
            }
            EventCommandKind::ControlOrIap2 => {}
        }
    }

    #[cfg(test)]
    pub fn is_connected(&self) -> bool {
        self.shared
            .queue
            .lock()
            .map(|g| g.connected)
            .unwrap_or(false)
    }

    pub fn is_closed(&self) -> bool {
        self.shared.queue.lock().map(|g| g.closed).unwrap_or(true)
    }

    #[cfg(test)]
    pub fn hid_ack_count(&self) -> u32 {
        self.shared.hid_acks.load(Ordering::Acquire)
    }

    /// Returns monotonic count of acknowledged outbound rotary knob HID reports.
    #[cfg(test)]
    pub fn knob_ack_count(&self) -> u32 {
        self.shared.knob_acks.load(Ordering::Acquire)
    }

    pub(super) fn can_queue_iap2_inner(&self) -> bool {
        self.shared
            .queue
            .lock()
            .map(|st| !st.closed && st.iap2.len() < 16)
            .unwrap_or(false)
    }

    pub(super) fn enqueue_non_touch(
        &self,
        payload: OutboundPayload,
        priority: EventPriority,
        kind: EventCommandKind,
    ) -> bool {
        let Ok(mut st) = self.shared.queue.lock() else {
            return false;
        };
        if st.closed {
            return false;
        }
        let item = OutboundCommand {
            payload,
            touch_tip_mask: None,
            pacing: PacingClass::Immediate,
            enqueued_at: Instant::now(),
            kind,
        };
        match priority {
            EventPriority::Hid => {
                if st.hid_other.len() >= 64 {
                    st.hid_other.pop_front();
                }
                st.hid_other.push_back(item);
            }
            EventPriority::Control => {
                if st.control.len() >= 64 {
                    st.control.pop_front();
                }
                st.control.push_back(item);
            }
            EventPriority::Iap2 => {
                if st.iap2.len() >= 32 {
                    st.iap2.pop_front();
                }
                st.iap2.push_back(item);
            }
        }
        self.shared.cv.notify_one();
        true
    }

    pub(super) fn enqueue_knob(&self, uuid: Cow<'static, str>, report: &[u8]) -> bool {
        let Ok(mut st) = self.shared.queue.lock() else {
            return false;
        };
        if st.closed {
            return false;
        }
        let now = Instant::now();
        let Ok(raw4) = <&[u8; 4]>::try_from(report) else {
            if st.hid_knob.len() >= 64 {
                st.hid_knob.pop_front();
            }
            st.hid_knob.push_back(OutboundCommand {
                payload: OutboundPayload::from_hid_report(uuid, report),
                touch_tip_mask: None,
                pacing: PacingClass::Immediate,
                enqueued_at: now,
                kind: EventCommandKind::Knob,
            });
            self.shared.cv.notify_one();
            return true;
        };

        let buttons = [raw4[0], raw4[1], raw4[2]];
        let buttons_changed = buttons != st.last_knob_buttons;
        st.last_knob_buttons = buttons;
        let (mut normalized, wheel_delta) = clamp_wheel_report(raw4);
        let is_pure_rotary = !buttons_changed && wheel_delta != 0;

        if is_pure_rotary && let Some(back) = st.hid_knob.back_mut() {
            match try_coalesce_rotary_back(back, uuid.as_ref(), buttons, wheel_delta, now) {
                KnobCoalesceAction::Merged => {
                    self.shared.coalesced_knob.fetch_add(1, Ordering::Relaxed);
                    self.shared.cv.notify_one();
                    return true;
                }
                KnobCoalesceAction::Cancelled => {
                    st.hid_knob.pop_back();
                    self.shared.coalesced_knob.fetch_add(2, Ordering::Relaxed);
                    return true;
                }
                KnobCoalesceAction::OverflowSplit(rem) => {
                    normalized[3] = rem as u8;
                }
                KnobCoalesceAction::NotCoalesced => {}
            }
        }

        let payload_bytes: &[u8] = if is_pure_rotary { &normalized } else { raw4 };
        let pacing = if is_pure_rotary {
            PacingClass::KnobRotary
        } else {
            PacingClass::Immediate
        };
        if st.hid_knob.len() >= 64 {
            st.hid_knob.pop_front();
        }
        st.hid_knob.push_back(OutboundCommand {
            payload: OutboundPayload::from_hid_report(uuid, payload_bytes),
            touch_tip_mask: None,
            pacing,
            enqueued_at: now,
            kind: EventCommandKind::Knob,
        });
        self.shared.cv.notify_one();
        true
    }

    pub(super) fn enqueue_touch(
        &self,
        uuid: Cow<'static, str>,
        report: &[u8],
        coalesce: bool,
        force_edge: bool,
    ) -> bool {
        let raw_tip_mask = touch_tip_bitmask(report);
        let tip_mask = if coalesce { raw_tip_mask } else { None };
        let payload = OutboundPayload::from_hid_report(uuid, report);

        let Ok(mut st) = self.shared.queue.lock() else {
            return false;
        };
        if st.closed {
            return false;
        }
        let is_mid_drag = coalesce
            && !force_edge
            && raw_tip_mask.is_some_and(|m| m != 0 && st.last_touch_tip_mask == Some(m));
        st.last_touch_tip_mask = raw_tip_mask;
        let pacing = if is_mid_drag {
            PacingClass::TouchDrag
        } else {
            PacingClass::Immediate
        };

        let now = Instant::now();
        if let Some(mask) = tip_mask
            && let Some(back) = st.hid_touch.back_mut()
            && back.pacing == PacingClass::TouchDrag
            && back.touch_tip_mask == Some(mask)
        {
            // Coalesce stale mid-drag touch frame in-place without ever overwriting an unsent
            // press/multi-finger edge (`back.pacing == Immediate`). If the incoming report is an
            // explicit same-tip edge (e.g. a `pre_up_move` flush), promote `back.pacing` to
            // `Immediate` so it unlocks immediately ahead of the following `Up`.
            back.payload = payload;
            back.pacing = pacing;
            back.enqueued_at = now;
            self.shared.coalesced_touch.fetch_add(1, Ordering::Relaxed);
            self.shared.cv.notify_one();
            return true;
        }
        if st.hid_touch.len() >= 64 {
            st.hid_touch.pop_front();
        }
        st.hid_touch.push_back(OutboundCommand {
            payload,
            touch_tip_mask: tip_mask,
            pacing,
            enqueued_at: now,
            kind: EventCommandKind::Touch,
        });
        self.shared.cv.notify_one();
        true
    }

    pub fn close(&self) {
        if let Ok(mut st) = self.shared.queue.lock() {
            st.closed = true;
            #[cfg(test)]
            {
                st.connected = false;
            }
            self.shared.cv.notify_all();
        }
    }

    /// Blocks until the pipeline has an open slot (`inflight_total < EVENT_PIPELINE_MAX_INFLIGHT`)
    /// and an eligible command is ready, reserving its in-flight slot(s) atomically before return.
    ///
    /// Callers MUST pair every returned command with [`Self::on_inflight_acked`] once acknowledged
    /// (or immediately if encoding/registration fails before transmission).
    pub(super) fn pop_ready(&self, stop: &SessionStopSignal) -> Option<OutboundCommand> {
        let mut st = self.shared.queue.lock().ok()?;
        let mut hit_full_window = false;
        loop {
            if st.closed || stop.is_stopped() {
                return None;
            }
            if st.inflight_total < EVENT_PIPELINE_MAX_INFLIGHT {
                if let Some(cmd) = st.pop_next_eligible() {
                    if hit_full_window {
                        st.backpressure_waits = st.backpressure_waits.saturating_add(1);
                    }
                    st.inflight_total = st.inflight_total.saturating_add(1);
                    match cmd.pacing {
                        PacingClass::TouchDrag => {
                            st.inflight_touch_drags = st.inflight_touch_drags.saturating_add(1);
                        }
                        PacingClass::KnobRotary => {
                            st.inflight_knob_rotary = st.inflight_knob_rotary.saturating_add(1);
                        }
                        PacingClass::Immediate => {}
                    }
                    return Some(cmd);
                }
            } else if st.total_queued() > 0 {
                hit_full_window = true;
            }
            let (guard, _) = self
                .shared
                .cv
                .wait_timeout(st, Duration::from_millis(250))
                .ok()?;
            st = guard;
        }
    }

    #[cfg(test)]
    pub(super) fn pop_next(&self, stop: &SessionStopSignal) -> Option<OutboundCommand> {
        let mut st = self.shared.queue.lock().ok()?;
        loop {
            if st.closed || stop.is_stopped() {
                return None;
            }
            let popped = st
                .hid_other
                .pop_front()
                .or_else(|| st.hid_knob.pop_front())
                .or_else(|| st.hid_touch.pop_front())
                .or_else(|| st.control.pop_front())
                .or_else(|| st.iap2.pop_front());
            if let Some(cmd) = popped {
                return Some(cmd);
            }
            let (guard, _) = self
                .shared
                .cv
                .wait_timeout(st, Duration::from_millis(250))
                .ok()?;
            st = guard;
        }
    }
}

impl Default for ReverseEventSender {
    fn default() -> Self {
        Self::new()
    }
}
