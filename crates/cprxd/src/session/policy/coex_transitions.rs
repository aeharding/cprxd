// SPDX-License-Identifier: GPL-3.0-or-later
//! Call-hijack and logical radio-coexistence transitions on [`ConnectionPolicy`].

use super::{
    BootstrapCompleteOutcome, CallHijackEdge, CallHijackTransition, CoexEnterOutcome,
    ConnectionPolicy,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

impl ConnectionPolicy {
    pub fn set_audio_output_ready_with<R>(
        &self,
        ready: bool,
        on_sync: impl FnOnce(bool) -> R,
    ) -> (CallHijackTransition, R) {
        let st = self.lock();
        let bt_call_active = st.bt_call_active;
        let prev_audio_ready = self.audio_output_ready.swap(ready, Ordering::AcqRel);
        let sync_res = on_sync(ready);
        drop(st);
        (
            CallHijackTransition {
                audio_ready_changed: prev_audio_ready != ready,
                audio_ready: ready,
                bt_call_active,
                edge: CallHijackEdge::from_flags(
                    !prev_audio_ready && bt_call_active,
                    !ready && bt_call_active,
                ),
            },
            sync_res,
        )
    }

    pub fn set_bt_call_active(&self, active: bool) -> CallHijackTransition {
        let mut st = self.lock();
        let audio_ready = self.audio_output_ready.load(Ordering::Acquire);
        let was_deferred = !audio_ready && st.bt_call_active;
        st.bt_call_active = active;
        CallHijackTransition {
            audio_ready_changed: false,
            audio_ready,
            bt_call_active: active,
            edge: CallHijackEdge::from_flags(was_deferred, !audio_ready && active),
        }
    }

    pub fn set_adapter_pairing(&self, active: bool, stop: &AtomicBool) -> Option<bool> {
        let now = Instant::now();
        let mut st = self.lock();
        st.adapter_pairing = active;
        let coex_suppressed = st.is_coex_suppressed(now);
        st.coex.on_pairing_changed(coex_suppressed, active, stop)
    }

    pub fn on_bt_bootstrap_complete(
        &self,
        wifi_creds_sent: bool,
        stop: &AtomicBool,
        is_active: impl FnOnce() -> bool,
    ) -> BootstrapCompleteOutcome {
        let now = Instant::now();
        let mut st = self.lock();
        let audio_ready = self.audio_output_ready.load(Ordering::Acquire);
        let was_deferred = !audio_ready && st.bt_call_active;
        st.bt_call_active = false;
        let call_transition = CallHijackTransition {
            audio_ready_changed: false,
            audio_ready,
            bt_call_active: false,
            edge: CallHijackEdge::from_flags(was_deferred, false),
        };
        let pending_gen = st.coex.take_pending_bootstrap();
        let coex_suppressed = st.is_coex_suppressed(now);
        let (run_wd, transitioned) = if wifi_creds_sent && let Some(my_gen) = pending_gen {
            st.coex
                .set_off_for_handoff(my_gen, "post_wifi_creds", coex_suppressed, stop, is_active)
        } else {
            (false, false)
        };
        BootstrapCompleteOutcome {
            call_transition,
            coex_transitioned_to_true: transitioned,
            watchdog_gen: if run_wd { pending_gen } else { None },
        }
    }

    pub fn enter_coex_off_if_needed(
        &self,
        reason: &str,
        stop: &AtomicBool,
        is_active: impl FnOnce() -> bool,
    ) -> CoexEnterOutcome {
        let now = Instant::now();
        let mut st = self.lock();
        if st.coex.is_bootstrap_in_flight() {
            return CoexEnterOutcome::DeferredForBootstrap;
        }
        let coex_suppressed = st.is_coex_suppressed(now);
        let (wd_gen, transitioned) =
            st.coex
                .enter_off_if_needed(reason, coex_suppressed, stop, is_active);
        if transitioned {
            CoexEnterOutcome::Entered {
                watchdog_gen: wd_gen,
            }
        } else {
            CoexEnterOutcome::Unchanged
        }
    }

    pub fn restore_coex_if_gen(
        &self,
        expected_gen: u32,
        reason: &str,
        is_active: impl FnOnce() -> bool,
    ) -> bool {
        self.lock()
            .coex
            .restore_if_gen(expected_gen, reason, is_active)
    }

    pub fn restore_coex_unconditional(&self, reason: &str) -> bool {
        self.lock().coex.restore_unconditional(reason)
    }
}
