// SPDX-License-Identifier: GPL-3.0-or-later
//! Deadline-driven session timers serviced inside `cprx-control`'s `poll(2)` loop.

use super::SharedRuntimeState;
use crate::log;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

/// Deadline-driven timers serviced inside `cprx-control`'s existing `poll(2)` loop, replacing
/// polling watchdog and deferred-startup worker threads.
#[derive(Default)]
pub(super) struct SessionTimers {
    coex_watchdog: Option<(u32, Instant)>,
    iap2_defer: Option<(u32, Instant)>,
}

impl SessionTimers {
    pub(super) fn next_deadline(&self) -> Option<Instant> {
        match (self.coex_watchdog, self.iap2_defer) {
            (Some((_, a)), Some((_, b))) => Some(a.min(b)),
            (Some((_, a)), None) | (None, Some((_, a))) => Some(a),
            (None, None) => None,
        }
    }

    pub(super) fn poll_timeout_ms(
        &self,
        now: Instant,
        base_ms: libc::c_int,
    ) -> Option<libc::c_int> {
        match self.next_deadline() {
            Some(deadline) if deadline <= now => None,
            Some(deadline) => {
                let rem_ms = deadline.saturating_duration_since(now).as_millis();
                Some(rem_ms.clamp(1, base_ms as u128) as libc::c_int)
            }
            None => Some(base_ms),
        }
    }

    pub(super) fn take_due(&mut self, now: Instant) -> (Option<u32>, Option<u32>) {
        let coex = if self
            .coex_watchdog
            .is_some_and(|(_, deadline)| now >= deadline)
        {
            self.coex_watchdog.take().map(|(gen_id, _)| gen_id)
        } else {
            None
        };
        let iap2 = if self.iap2_defer.is_some_and(|(_, deadline)| now >= deadline) {
            self.iap2_defer.take().map(|(sess_gen, _)| sess_gen)
        } else {
            None
        };
        (coex, iap2)
    }
}

impl SharedRuntimeState {
    pub(super) fn arm_coex_watchdog(&self, gen_id: u32, dur: Duration) {
        // Lock order `timers -> policy` is strictly acyclic (`policy` is a leaf lock).
        // Checking `coex_gen()` under `timers` prevents a preempted older caller from
        // clobbering a newer generation's watchdog or resurrecting a cancelled one.
        let armed = self.timers.lock().is_ok_and(|mut t| {
            if self.policy.coex_gen() != gen_id {
                return false;
            }
            t.coex_watchdog = Some((gen_id, Instant::now() + dur));
            true
        });
        if armed {
            self.continuity_out.signal_wake();
        }
    }

    pub(super) fn cancel_coex_watchdog(&self) {
        if let Ok(mut t) = self.timers.lock() {
            t.coex_watchdog = None;
        }
    }

    pub(super) fn arm_iap2_defer(&self, sess_gen: u32, dur: Duration) {
        let armed = self.timers.lock().is_ok_and(|mut t| {
            if self.session_gen.load(Ordering::SeqCst) != sess_gen {
                return false;
            }
            t.iap2_defer = Some((sess_gen, Instant::now() + dur));
            true
        });
        if armed {
            self.continuity_out.signal_wake();
        }
    }

    pub(super) fn cancel_iap2_defer(&self) {
        if let Ok(mut t) = self.timers.lock() {
            t.iap2_defer = None;
        }
    }

    #[cfg(test)]
    pub(super) fn next_timer_deadline(&self) -> Option<Instant> {
        self.timers.lock().ok().and_then(|t| t.next_deadline())
    }

    /// Computes the `poll(2)` timeout in milliseconds capped to the earliest armed session timer
    /// deadline, or `None` if a deadline is already due and the loop should service timers immediately.
    pub(super) fn control_poll_timeout_ms(&self, now: Instant) -> Option<libc::c_int> {
        const BASE_MS: libc::c_int = 500;
        self.timers
            .lock()
            .ok()
            .map_or(Some(BASE_MS), |t| t.poll_timeout_ms(now, BASE_MS))
    }

    pub(super) fn poll_session_timers(&self, now: Instant) {
        self.drain_revoked_provisional_controllers("first_pair_expired");
        let (coex_due, iap2_due) = match self.timers.lock() {
            Ok(mut t) => t.take_due(now),
            Err(_) => return,
        };
        if let Some(my_gen) = coex_due
            && !self.stop.load(Ordering::SeqCst)
            && self
                .policy
                .restore_coex_if_gen(my_gen, "connect_watchdog", || self.is_session_active())
        {
            log::inc_coex_watchdog();
            self.emit_radio_priority(false);
        }
        if let Some(sess_gen) = iap2_due
            && !self.stop.load(Ordering::SeqCst)
            && self.session_gen.load(Ordering::SeqCst) == sess_gen
            && self.session_ctl.is_active()
        {
            self.session_ctl.start_wifi_iap2();
        }
    }
}
