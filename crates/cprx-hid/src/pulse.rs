// SPDX-License-Identifier: GPL-3.0-or-later
//! Ordered, deadline-driven synthetic HID pulse queue serviced inside `cprx-hid-dgram`.
//!
//! Serializes synthetic button/touch/Siri press-hold-release pulses (`down -> hold -> up -> gap`)
//! without spawning per-keypress OS threads, preventing rapid double-taps from interleaving as
//! `down, down, up, up` and enabling deterministic `< 1 ms` shutdown.

use cprx_os::wake::WakeNotifier;
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Bounded FIFO capacity for queued synthetic pulses.
pub const MAX_PENDING_PULSES: usize = 16;

/// Default minimum inter-pulse release gap so rapid double-taps are seen as distinct edges.
pub const DEFAULT_PULSE_GAP: Duration = Duration::from_millis(20);

/// Single wire edge emitted by a synthetic HID pulse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HidPulseStep {
    Report {
        uuid: &'static str,
        payload: Vec<u8>,
    },
    Siri {
        action: u8,
    },
}

/// Complete press-hold-release pulse specification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HidPulseSpec {
    pub label: &'static str,
    pub down: HidPulseStep,
    pub up: HidPulseStep,
    pub hold_duration: Duration,
    pub gap_duration: Duration,
}

impl HidPulseSpec {
    pub fn hid_report(
        label: &'static str,
        uuid: &'static str,
        down: Vec<u8>,
        up: Vec<u8>,
        hold_duration: Duration,
    ) -> Self {
        Self {
            label,
            down: HidPulseStep::Report {
                uuid,
                payload: down,
            },
            up: HidPulseStep::Report { uuid, payload: up },
            hold_duration,
            gap_duration: DEFAULT_PULSE_GAP,
        }
    }

    pub fn siri(label: &'static str, hold_duration: Duration) -> Self {
        Self {
            label,
            down: HidPulseStep::Siri { action: 2 }, // ButtonDown
            up: HidPulseStep::Siri { action: 3 },   // ButtonUp
            hold_duration,
            gap_duration: DEFAULT_PULSE_GAP,
        }
    }
}

#[derive(Debug)]
enum ActivePulse {
    Idle,
    Holding {
        label: &'static str,
        up: HidPulseStep,
        release_at: Instant,
        gap_duration: Duration,
    },
    Cooldown {
        ready_at: Instant,
    },
}

struct PulseQueueInner {
    pending: VecDeque<HidPulseSpec>,
    active: ActivePulse,
    reset_gen: u64,
}

enum NextAction {
    Done,
    SendUp {
        label: &'static str,
        step: HidPulseStep,
    },
    SendDown {
        spec: HidPulseSpec,
        start_gen: u64,
    },
}

/// Thread-safe FIFO synthetic HID pulse scheduler driven by `HidWorker`'s `poll`/`ppoll` loop.
pub struct HidPulseQueue {
    inner: Mutex<PulseQueueInner>,
    wake: Arc<WakeNotifier>,
}

impl HidPulseQueue {
    pub fn new(wake: Arc<WakeNotifier>) -> Self {
        Self {
            inner: Mutex::new(PulseQueueInner {
                pending: VecDeque::new(),
                active: ActivePulse::Idle,
                reset_gen: 0,
            }),
            wake,
        }
    }

    pub fn wake(&self) -> &Arc<WakeNotifier> {
        &self.wake
    }

    /// Enqueues one synthetic press-hold-release pulse and immediately wakes the HID worker.
    /// Returns `false` if the bounded queue is full.
    pub fn enqueue(&self, spec: HidPulseSpec) -> bool {
        {
            let mut inner = self
                .inner
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if inner.pending.len() >= MAX_PENDING_PULSES {
                return false;
            }
            inner.pending.push_back(spec);
        }
        self.wake.signal();
        true
    }

    /// Discards all active and queued synthetic pulses (called on session reset / teardown so
    /// stale release edges never leak into a subsequent session).
    pub fn reset(&self) {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        inner.pending.clear();
        inner.active = ActivePulse::Idle;
        inner.reset_gen = inner.reset_gen.wrapping_add(1);
    }

    /// Returns the next monotonic deadline when [`Self::tick`] needs to run, or `None` when idle.
    pub fn next_deadline(&self, now: Instant) -> Option<Instant> {
        let inner = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match inner.active {
            ActivePulse::Holding { release_at, .. } => Some(release_at),
            ActivePulse::Cooldown { ready_at } => {
                if inner.pending.is_empty() {
                    None
                } else {
                    Some(ready_at)
                }
            }
            ActivePulse::Idle => {
                if inner.pending.is_empty() {
                    None
                } else {
                    Some(now)
                }
            }
        }
    }

    /// Advances due pulse deadlines at `now`, invoking `send_step` strictly outside the queue lock.
    pub fn tick<F>(&self, now: Instant, mut send_step: F)
    where
        F: FnMut(&HidPulseStep, &'static str, &'static str) -> bool,
    {
        for _ in 0..=(MAX_PENDING_PULSES * 2) {
            let action = {
                let mut inner = self
                    .inner
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if let ActivePulse::Cooldown { ready_at } = inner.active
                    && now >= ready_at
                {
                    inner.active = ActivePulse::Idle;
                }
                match &inner.active {
                    ActivePulse::Holding { release_at, .. } if now >= *release_at => {
                        let ActivePulse::Holding {
                            label,
                            up,
                            gap_duration,
                            ..
                        } = std::mem::replace(&mut inner.active, ActivePulse::Idle)
                        else {
                            unreachable!();
                        };
                        if !gap_duration.is_zero() {
                            inner.active = ActivePulse::Cooldown {
                                ready_at: now + gap_duration,
                            };
                        }
                        NextAction::SendUp { label, step: up }
                    }
                    ActivePulse::Holding { .. } | ActivePulse::Cooldown { .. } => NextAction::Done,
                    ActivePulse::Idle => match inner.pending.pop_front() {
                        Some(spec) => NextAction::SendDown {
                            spec,
                            start_gen: inner.reset_gen,
                        },
                        None => NextAction::Done,
                    },
                }
            };

            match action {
                NextAction::Done => break,
                NextAction::SendUp { label, step } => {
                    let _ = send_step(&step, label, "up");
                }
                NextAction::SendDown { spec, start_gen } => {
                    if send_step(&spec.down, spec.label, "down") {
                        let mut inner = self
                            .inner
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        if inner.reset_gen == start_gen {
                            inner.active = ActivePulse::Holding {
                                label: spec.label,
                                up: spec.up,
                                release_at: now + spec.hold_duration,
                                gap_duration: spec.gap_duration,
                            };
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::descriptors::HID_MEDIA_UUID;

    fn media_pulse(code: u8) -> HidPulseSpec {
        HidPulseSpec::hid_report(
            "playPausePulse",
            HID_MEDIA_UUID,
            vec![code],
            vec![0x00],
            Duration::from_millis(75),
        )
    }

    fn test_queue() -> HidPulseQueue {
        HidPulseQueue::new(Arc::new(WakeNotifier::new().unwrap()))
    }

    #[test]
    fn rapid_double_tap_serializes_down_up_gap_down_up_in_strict_order() {
        let q = test_queue();
        let t0 = Instant::now();
        assert!(q.enqueue(media_pulse(0x03)));
        assert!(q.enqueue(media_pulse(0x04)));

        let mut events: Vec<(Vec<u8>, &'static str)> = Vec::new();
        let tick_into = |at: Instant, out: &mut Vec<(Vec<u8>, &'static str)>| {
            q.tick(at, |step, _label, edge| {
                let HidPulseStep::Report { payload, .. } = step else {
                    panic!("expected Report step");
                };
                out.push((payload.clone(), edge));
                true
            });
        };

        // At t0: first down fires; release deadline is t0 + 75 ms.
        tick_into(t0, &mut events);
        assert_eq!(events, vec![(vec![0x03], "down")]);
        assert_eq!(q.next_deadline(t0), Some(t0 + Duration::from_millis(75)));

        // Before 75 ms: nothing fires.
        tick_into(t0 + Duration::from_millis(50), &mut events);
        assert_eq!(events.len(), 1);

        // At t0 + 75 ms: first up fires; cooldown deadline is t0 + 95 ms (20 ms gap).
        let t_up1 = t0 + Duration::from_millis(75);
        tick_into(t_up1, &mut events);
        assert_eq!(events, vec![(vec![0x03], "down"), (vec![0x00], "up")]);
        assert_eq!(
            q.next_deadline(t_up1),
            Some(t_up1 + Duration::from_millis(20))
        );

        // During cooldown gap: second down does NOT fire early.
        tick_into(t_up1 + Duration::from_millis(10), &mut events);
        assert_eq!(events.len(), 2);

        // After cooldown gap: second down fires, then second up 75 ms later.
        let t_down2 = t_up1 + Duration::from_millis(20);
        tick_into(t_down2, &mut events);
        assert_eq!(
            events,
            vec![
                (vec![0x03], "down"),
                (vec![0x00], "up"),
                (vec![0x04], "down"),
            ]
        );
        let t_up2 = t_down2 + Duration::from_millis(75);
        tick_into(t_up2, &mut events);
        assert_eq!(
            events,
            vec![
                (vec![0x03], "down"),
                (vec![0x00], "up"),
                (vec![0x04], "down"),
                (vec![0x00], "up"),
            ]
        );
        // Idle once queue is empty (no unnecessary cooldown wakeup).
        assert_eq!(q.next_deadline(t_up2), None);
    }

    #[test]
    fn failed_down_aborts_pulse_and_reset_cancels_pending_up() {
        let q = test_queue();
        let t0 = Instant::now();
        assert!(q.enqueue(HidPulseSpec::siri(
            "siriVoicePulse",
            Duration::from_millis(110)
        )));

        let mut edges = Vec::new();
        q.tick(t0, |_step, _label, edge| {
            edges.push(edge);
            false
        });
        assert_eq!(edges, vec!["down"]);
        assert_eq!(q.next_deadline(t0), None);
        q.tick(t0 + Duration::from_millis(200), |_step, _label, edge| {
            edges.push(edge);
            true
        });
        assert_eq!(edges, vec!["down"]);

        // Enqueue a valid pulse, start holding, then reset mid-hold -> no orphan up!
        assert!(q.enqueue(media_pulse(0x05)));
        q.tick(t0, |_step, _label, edge| {
            edges.push(edge);
            true
        });
        assert!(q.next_deadline(t0).is_some());
        q.reset();
        assert_eq!(q.next_deadline(t0), None);
        q.tick(t0 + Duration::from_millis(200), |_step, _label, edge| {
            edges.push(edge);
            true
        });
        assert_eq!(edges, vec!["down", "down"]);
    }

    #[test]
    fn concurrent_reset_during_down_callback_prevents_holding_resurrection() {
        let q = test_queue();
        let t0 = Instant::now();
        assert!(q.enqueue(media_pulse(0x03)));
        assert!(q.enqueue(media_pulse(0x04)));

        let mut edges = Vec::new();
        q.tick(t0, |_step, _label, edge| {
            edges.push(edge);
            // Simulate another thread (or callback) calling reset() while `tick` dropped the lock.
            q.reset();
            true
        });
        assert_eq!(edges, vec!["down"]);
        assert_eq!(q.next_deadline(t0), None);
        q.tick(t0 + Duration::from_millis(200), |_step, _label, edge| {
            edges.push(edge);
            true
        });
        assert_eq!(
            edges,
            vec!["down"],
            "reset during down send_step must never resurrect Holding or emit an orphan up"
        );
    }

    #[test]
    fn enqueue_enforces_bounded_capacity() {
        let q = test_queue();
        for _ in 0..MAX_PENDING_PULSES {
            assert!(q.enqueue(media_pulse(0x03)));
        }
        assert!(!q.enqueue(media_pulse(0x03)));
    }
}
