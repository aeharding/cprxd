// SPDX-License-Identifier: GPL-3.0-or-later
//! Thread-safe active RTSP session control handle (`ActiveSessionControl`).

mod audio_hold;

pub(super) use audio_hold::InboundMainAudioAction;
pub use audio_hold::{
    AudioOutputReadyTransition, AudioReadyWireAction, HostChangeModesOutcome, HostChangeModesStatus,
};

use super::modes::{MainAudioHoldGuard, WireModesState};
use crate::events::ReverseEventSender;
use crate::rtsp_wire::{SessionLiveness, SessionLivenessSnapshot, SessionStopSignal, StopReason};
use crate::timesync::TimeSyncBoostHandle;
use cprx_iap2::link::Iap2Link;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Active session handle for external commands (Continuity `DisconnectSession`, `SendLocation`, etc.).
#[derive(Clone, Default)]
pub struct ActiveSessionControl {
    pub(super) inner: Arc<Mutex<ActiveSessionControlState>>,
}

pub(super) struct ActiveSessionControlState {
    pub(super) next_session_id: u64,
    pub(super) audio_output_ready: bool,
    pub(super) active: Option<ActiveSessionInner>,
}

impl Default for ActiveSessionControlState {
    fn default() -> Self {
        Self {
            next_session_id: 1,
            audio_output_ready: true,
            active: None,
        }
    }
}

pub(super) struct ActiveSessionInner {
    pub(super) session_id: u64,
    pub(super) stop: Arc<SessionStopSignal>,
    pub(super) liveness: Arc<SessionLiveness>,
    pub(super) live: bool,
    pub(super) event_tx: Option<ReverseEventSender>,
    pub(super) timesync_boost: Option<TimeSyncBoostHandle>,
    pub(super) wifi_iap2_link: Arc<Mutex<Option<Iap2Link>>>,
    pub(super) modes: Arc<Mutex<WireModesState>>,
    pub(super) main_audio_hold: MainAudioHoldGuard,
}

impl ActiveSessionControl {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_active(&self) -> bool {
        self.inner
            .lock()
            .map(|g| g.active.as_ref().is_some_and(|a| !a.stop.is_stopped()))
            .unwrap_or(false)
    }

    /// Returns the monotonic `session_id` (`>= 1`) of the currently live (`RECORD` completed,
    /// not stopped) RTSP session, or `None` when idle or still pre-`RECORD`.
    pub fn live_session_id(&self) -> Option<u64> {
        self.inner.lock().ok().and_then(|g| {
            g.active
                .as_ref()
                .filter(|a| !a.stop.is_stopped() && a.live && a.session_id >= 1)
                .map(|a| a.session_id)
        })
    }

    pub fn is_audio_output_ready(&self) -> bool {
        self.inner
            .lock()
            .map(|g| g.audio_output_ready)
            .unwrap_or(true)
    }

    pub fn disconnect_active(&self) {
        self.disconnect_with_reason(StopReason::IpcDisconnect);
    }

    pub fn disconnect_for_shutdown(&self) {
        self.disconnect_with_reason(StopReason::DaemonShutdown);
    }

    fn disconnect_with_reason(&self, reason: StopReason) {
        if let Ok(mut guard) = self.inner.lock()
            && let Some(ref mut active) = guard.active
        {
            // Keep `active` populated until the session thread wins `clear_if_same(&sess_stop)`
            // so `RtspConnection` executes full screen/audio/session teardown cleanly.
            active.stop.trigger(reason);
            if let Some(tx) = active.event_tx.take() {
                tx.close();
            }
            if let Some(boost) = active.timesync_boost.take() {
                boost.clear();
            }
        }
    }

    /// Records Screen TCP video/keepalive activity on the currently active session's liveness tracker.
    pub fn record_screen_activity(&self) {
        if let Ok(guard) = self.inner.lock()
            && let Some(ref active) = guard.active
        {
            active.liveness.record_screen(Instant::now());
        }
    }

    /// Returns a snapshot of the currently active session's multi-channel liveness counters.
    pub fn liveness_snapshot(&self) -> Option<SessionLivenessSnapshot> {
        self.inner.lock().ok().and_then(|g| {
            g.active
                .as_ref()
                .map(|a| a.liveness.snapshot(Instant::now()))
        })
    }

    /// Drains the current session's TimeSync RTT window as `(avg_us, max_us)` for `SCREEN_CADENCE`.
    pub fn take_timesync_rtt_window(&self) -> Option<(u32, u32)> {
        self.inner.lock().ok().and_then(|g| {
            g.active
                .as_ref()
                .and_then(|a| a.liveness.take_timesync_rtt_window())
        })
    }

    pub fn event_sender(&self) -> Option<ReverseEventSender> {
        self.inner
            .lock()
            .ok()
            .and_then(|g| g.active.as_ref().and_then(|a| a.event_tx.clone()))
    }

    /// Returns both the active `ReverseEventSender` and optional `TimeSyncBoostHandle` under one
    /// lock acquisition for low-overhead touch/knob HID dispatch and radio keep-awake boosting.
    pub fn hid_dispatch_handles(
        &self,
    ) -> Option<(ReverseEventSender, Option<TimeSyncBoostHandle>)> {
        self.inner.lock().ok().and_then(|g| {
            g.active
                .as_ref()
                .and_then(|a| a.event_tx.clone().map(|tx| (tx, a.timesync_boost.clone())))
        })
    }

    /// Starts in-session Wi-Fi iAP2 by initializing the link state and sending `IAP2_DETECT`.
    pub fn start_wifi_iap2(&self) {
        let Ok(guard) = self.inner.lock() else {
            return;
        };
        let Some(ref active) = guard.active else {
            return;
        };
        let Some(ref tx) = active.event_tx else {
            return;
        };
        if let Ok(mut link_g) = active.wifi_iap2_link.lock()
            && link_g.is_none()
        {
            let mut link = Iap2Link::new(0x01);
            let det = link.start_detect();
            if tx.send_iap2_message(&det) {
                *link_g = Some(link);
            }
        }
    }

    /// Sends an iAP2 Control Session payload (e.g. `LocationInformation 0xFFFB`) over Wi-Fi `iAPSendMessage`.
    ///
    /// Checks both Reverse Event queue headroom (`can_queue_iap2()`) AND `Iap2Link` unacked window
    /// headroom (`unacked_count() < max_outstanding`) strictly BEFORE advancing `link.tx_seq`,
    /// guaranteeing zero link-sequence gaps under backpressure.
    pub fn send_wifi_iap2_csm(&self, csm_bytes: &[u8]) -> Result<(), &'static str> {
        let (tx, wifi_iap2_link) = {
            let Ok(guard) = self.inner.lock() else {
                return Err("session_lock_poisoned");
            };
            let Some(ref active) = guard.active else {
                return Err("no_active_session");
            };
            if active.stop.is_stopped() {
                return Err("session_stopping");
            }
            let Some(ref tx) = active.event_tx else {
                return Err("no_event_tx");
            };
            (tx.clone(), Arc::clone(&active.wifi_iap2_link))
        };
        if !tx.can_queue_iap2() {
            return Err("event_iap2_queue_full_or_closed");
        }
        let framed = {
            let Ok(mut link_g) = wifi_iap2_link.lock() else {
                return Err("iap2_link_lock_poisoned");
            };
            let Some(ref mut link) = *link_g else {
                return Err("iap2_not_started");
            };
            if link.phase() != cprx_iap2::link::LinkPhase::Open {
                return Err("iap2_not_open");
            }
            if !link.can_send_more() {
                return Err("iap2_window_full");
            }
            link.send_control_payload(csm_bytes)
        };
        if tx.send_iap2_message(&framed) {
            Ok(())
        } else {
            Err("event_queue_closed")
        }
    }

    /// Returns the currently active (non-stopped) session's monotonic ID, if any.
    pub fn active_session_id(&self) -> Option<u64> {
        self.inner.lock().ok().and_then(|g| {
            g.active
                .as_ref()
                .filter(|a| !a.stop.is_stopped())
                .map(|a| a.session_id)
        })
    }

    /// Atomically allocates the next strictly monotonic non-zero session ID (mutex-protected;
    /// zero 64-bit atomics on 32-bit ARMv7) and installs the newly verified session under one
    /// lock so concurrent Pair-Verify completions can never invert IDs or evict newer sessions.
    /// Returns `(session_id, replaced_prior_session)`.
    pub(super) fn install_new_session(
        &self,
        stop: Arc<SessionStopSignal>,
        liveness: Arc<SessionLiveness>,
        wifi_iap2_link: Arc<Mutex<Option<Iap2Link>>>,
        modes: Arc<Mutex<WireModesState>>,
    ) -> (u64, bool) {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let session_id = guard.next_session_id.max(1);
        guard.next_session_id = session_id.wrapping_add(1).max(1);
        let replaced = if let Some(prev) = guard.active.take() {
            prev.stop.trigger(StopReason::SessionReplaced);
            if let Some(tx) = prev.event_tx {
                tx.close();
            }
            if let Some(boost) = prev.timesync_boost {
                boost.clear();
            }
            true
        } else {
            false
        };
        guard.active = Some(ActiveSessionInner {
            session_id,
            stop,
            liveness,
            live: false,
            event_tx: None,
            timesync_boost: None,
            wifi_iap2_link,
            modes,
            main_audio_hold: MainAudioHoldGuard::default(),
        });
        (session_id, replaced)
    }

    pub(super) fn set_event_tx(
        &self,
        stop: &Arc<SessionStopSignal>,
        tx: ReverseEventSender,
    ) -> bool {
        if let Ok(mut guard) = self.inner.lock()
            && let Some(ref mut active) = guard.active
            && Arc::ptr_eq(&active.stop, stop)
        {
            active.event_tx = Some(tx);
            return true;
        }
        tx.close();
        false
    }

    pub(super) fn set_timesync_boost(
        &self,
        stop: &Arc<SessionStopSignal>,
        boost: TimeSyncBoostHandle,
    ) -> bool {
        if let Ok(mut guard) = self.inner.lock()
            && let Some(ref mut active) = guard.active
            && Arc::ptr_eq(&active.stop, stop)
        {
            active.timesync_boost = Some(boost);
            return true;
        }
        boost.clear();
        false
    }

    /// Triggers a bounded TimeSync radio keep-awake boost on the active session.
    pub fn boost_timesync(&self, dur: Duration) {
        if let Ok(guard) = self.inner.lock()
            && let Some(ref active) = guard.active
            && let Some(ref boost) = active.timesync_boost
        {
            boost.boost_for(dur);
        }
    }

    /// Updates the active-screen keep-awake flag on the active session's TimeSync loop.
    pub fn set_timesync_screen_active(&self, active_screen: bool) {
        if let Ok(guard) = self.inner.lock()
            && let Some(ref active) = guard.active
            && let Some(ref boost) = active.timesync_boost
        {
            boost.set_screen_active(active_screen);
        }
    }

    /// Updates the duplex speech keep-awake flag on the active session's TimeSync loop.
    pub fn set_timesync_speech_active(&self, active_speech: bool) {
        if let Ok(guard) = self.inner.lock()
            && let Some(ref active) = guard.active
            && let Some(ref boost) = active.timesync_boost
        {
            boost.set_speech_active(active_speech);
        }
    }

    pub(super) fn clear_if_same(&self, stop: &Arc<SessionStopSignal>) -> bool {
        if let Ok(mut guard) = self.inner.lock()
            && guard
                .active
                .as_ref()
                .is_some_and(|a| Arc::ptr_eq(&a.stop, stop))
        {
            if let Some(prev) = guard.active.take()
                && let Some(boost) = prev.timesync_boost
            {
                boost.clear();
            }
            return true;
        }
        false
    }
}
