// SPDX-License-Identifier: GPL-3.0-or-later
//! Thread-safe `AudioMixerHandle` facade and `MixerCallbacks` trait.

use super::core::MixerCore;
use super::duck_split::{AutoUnduckReason, DuckTelemetry};
use super::worker::{MixerWorker, dispatch_edges, mono_ms};
use super::{AudioRingStats, MediaLaneProfile, MixerLane};
use crate::aec::AecRefRing;
use crate::alsa::{AlsaStreamInfo, StereoPlaybackSink};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;

/// Callbacks emitted by the audio mixer on state edges and diagnostics.
pub trait MixerCallbacks: Send + Sync + 'static {
    /// Fired on `AltAudioState` transitions with the elapsed pre-split + DMA drain wait (`ms`).
    fn on_alt_audio_state(&self, active: bool, wait_ms: u64);
    fn on_nav_split_state(&self, active: bool);
    /// Fired when the mixer automatically clears a duck via post-`AltPrompt` grace or 25 s watchdog.
    fn on_auto_unduck(&self, _reason: AutoUnduckReason) {}
    fn on_audio_error(&self, msg: &str);
    /// Fired once each time the lazy ALSA playback sink transitions from closed to open.
    fn on_alsa_opened(&self, _info: AlsaStreamInfo) {}
    /// Rate-limited (`5 s`) callback fired whenever ALSA playback recovers from XRUN (`EPIPE`/`ESTRPIPE`).
    fn on_alsa_xrun(&self, _delta: u32, _total: u32, _suppressed: u32) {}
    /// Rate-limited (`30 s` periodic while `Media` is open, or `5 s` on new underruns/trims)
    /// telemetry callback reporting `Media` ring depth, drift ppm, underruns, and trims.
    fn on_audio_ring_stats(&self, _stats: AudioRingStats) {}
}

pub(super) struct MixerShared {
    pub(super) core: Mutex<MixerCore>,
    pub(super) wake: Condvar,
    pub(super) cb: Arc<dyn MixerCallbacks>,
    pub(super) flush_pending: AtomicBool,
    pub(super) alsa_xruns: AtomicU32,
    pub(super) rt_sched_fifo: AtomicBool,
    pub(super) aec_ref: Arc<AecRefRing>,
}

/// Thread-safe handle to the shared 48 kHz stereo ALSA mixer engine.
#[derive(Clone)]
pub struct AudioMixerHandle {
    shared: Arc<MixerShared>,
}

impl AudioMixerHandle {
    pub fn spawn<S: StereoPlaybackSink + 'static>(
        nav_split: bool,
        sink: S,
        cb: Arc<dyn MixerCallbacks>,
        stop: Arc<AtomicBool>,
    ) -> Self {
        let shared = Arc::new(MixerShared {
            core: Mutex::new(MixerCore::new(nav_split)),
            wake: Condvar::new(),
            cb,
            flush_pending: AtomicBool::new(false),
            alsa_xruns: AtomicU32::new(0),
            rt_sched_fifo: AtomicBool::new(false),
            aec_ref: Arc::new(AecRefRing::new()),
        });

        let worker = MixerWorker::new(Arc::clone(&shared), stop, sink);
        if let Err(e) = thread::Builder::new()
            .name("cprx-alsa-mix".into())
            .spawn(move || worker.run())
        {
            shared
                .cb
                .on_audio_error(&format!("spawn cprx-alsa-mix thread failed: {e}"));
        }

        Self { shared }
    }

    /// Returns the shared lock-free 48 kHz mono far-end playback reference ring used by
    /// duplex telephony AEC (zero overhead when no telephony stream is active).
    pub fn aec_ref_ring(&self) -> Arc<AecRefRing> {
        Arc::clone(&self.shared.aec_ref)
    }

    /// Returns the achieved scheduling policy label for `cprx-alsa-mix` (`fifo:50` or `nice:-15`).
    pub fn sched_label(&self) -> &'static str {
        #[cfg(target_os = "linux")]
        {
            if self.shared.rt_sched_fifo.load(Ordering::Acquire) {
                "fifo:50"
            } else {
                "nice:-15"
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = &self.shared.rt_sched_fifo;
            "default"
        }
    }

    /// Returns a live snapshot of `Media` ring depth, drift ppm, underruns, trims, and
    /// `AltPrompt` mid-stream underruns.
    pub fn ring_stats(&self) -> AudioRingStats {
        self.shared
            .core
            .lock()
            .map(|c| c.ring_stats_snapshot())
            .unwrap_or_default()
    }

    /// Monotonic count of `AltPrompt` mid-stream underrun episodes across daemon uptime.
    pub fn alt_underrun_count(&self) -> u32 {
        self.shared
            .core
            .lock()
            .map(|c| c.alt_underrun_count())
            .unwrap_or(0)
    }

    /// Wakes the idle mixer thread immediately (used during daemon shutdown).
    pub fn signal_wake(&self) {
        if let Ok(_guard) = self.shared.core.lock() {
            self.shared.wake.notify_all();
        }
    }

    pub fn push_pcm(&self, lane: MixerLane, stereo_48k: &[i16]) {
        if let Ok(mut c) = self.shared.core.lock() {
            let edges = c.push_pcm(lane, stereo_48k, mono_ms());
            self.shared.wake.notify_one();
            drop(c);
            dispatch_edges(&*self.shared.cb, edges);
        }
    }

    pub fn on_stream_opened(&self, lane: MixerLane) {
        self.on_stream_opened_with_profile(lane, None);
    }

    pub fn on_stream_opened_with_profile(
        &self,
        lane: MixerLane,
        media_profile: Option<MediaLaneProfile>,
    ) {
        if let Ok(mut c) = self.shared.core.lock() {
            let edges = c.on_stream_opened_with_profile(lane, media_profile, mono_ms());
            self.shared.wake.notify_one();
            drop(c);
            dispatch_edges(&*self.shared.cb, edges);
        }
    }

    pub fn on_stream_closed(&self, lane: MixerLane) {
        if let Ok(mut c) = self.shared.core.lock() {
            let edges = c.on_stream_closed(lane, mono_ms());
            self.shared.wake.notify_one();
            drop(c);
            dispatch_edges(&*self.shared.cb, edges);
        }
    }

    pub fn set_modes_preemption(&self, siri_or_call: bool) {
        if let Ok(mut c) = self.shared.core.lock() {
            let edges = c.set_modes_preemption(siri_or_call, mono_ms());
            self.shared.wake.notify_one();
            drop(c);
            dispatch_edges(&*self.shared.cb, edges);
        }
    }

    /// Applies an incoming AirPlay `duckAudio` command and returns atomic telemetry
    /// (`hw_split_bypass`, `media_muted`) for `CARPLAY_AUDIO_DUCK`.
    pub fn on_duck_audio(&self, volume_db: f64, duration_ms: f64) -> DuckTelemetry {
        if let Ok(mut c) = self.shared.core.lock() {
            let now = mono_ms();
            let edges = c.on_duck_audio(volume_db, duration_ms, now);
            let tel = DuckTelemetry {
                hw_split_bypass: volume_db.is_finite() && c.hw_split_bypass_active(now),
                media_muted: c.is_media_muted(),
            };
            self.shared.wake.notify_one();
            drop(c);
            dispatch_edges(&*self.shared.cb, edges);
            tel
        } else {
            DuckTelemetry::default()
        }
    }

    /// Applies an incoming AirPlay `unduckAudio` command and returns the current `media_muted` state.
    pub fn on_unduck_audio(&self, volume_db: f64, duration_ms: f64) -> bool {
        if let Ok(mut c) = self.shared.core.lock() {
            let edges = c.on_unduck_audio(volume_db, duration_ms, mono_ms());
            let media_muted = c.is_media_muted();
            self.shared.wake.notify_one();
            drop(c);
            dispatch_edges(&*self.shared.cb, edges);
            media_muted
        } else {
            false
        }
    }

    pub fn set_nav_gain_db(&self, gain_db: f32) {
        if let Ok(mut c) = self.shared.core.lock() {
            c.set_nav_gain_db(gain_db);
        }
    }

    pub fn set_nav_split(&self, enabled: bool, hold: bool) {
        if let Ok(mut c) = self.shared.core.lock() {
            let edges = c.set_nav_split(enabled, hold, mono_ms());
            self.shared.wake.notify_one();
            drop(c);
            dispatch_edges(&*self.shared.cb, edges);
        }
    }

    pub fn set_media_muted(&self, muted: bool) {
        if let Ok(mut c) = self.shared.core.lock() {
            let edges = c.set_media_muted(muted, mono_ms());
            self.shared.wake.notify_one();
            drop(c);
            dispatch_edges(&*self.shared.cb, edges);
        }
    }

    pub fn is_media_muted(&self) -> bool {
        self.shared
            .core
            .lock()
            .map(|c| c.is_media_muted())
            .unwrap_or(false)
    }

    pub fn nav_split_config(&self) -> (bool, bool) {
        self.shared
            .core
            .lock()
            .map(|c| c.nav_split_config())
            .unwrap_or((false, false))
    }

    pub fn flush(&self) {
        self.shared.flush_pending.store(true, Ordering::Release);
        self.signal_wake();
    }

    pub fn reset_session(&self) {
        if let Ok(mut c) = self.shared.core.lock() {
            let edges = c.reset_session(mono_ms());
            self.shared.flush_pending.store(true, Ordering::Release);
            self.shared.wake.notify_one();
            drop(c);
            dispatch_edges(&*self.shared.cb, edges);
        } else {
            self.shared.flush_pending.store(true, Ordering::Release);
            self.signal_wake();
        }
    }

    pub fn trim_count(&self) -> u64 {
        self.shared
            .core
            .lock()
            .map(|c| c.total_trim_count())
            .unwrap_or(0)
    }

    /// Monotonic count of ALSA playback XRUN (`EPIPE`/`ESTRPIPE`) recoveries across daemon uptime.
    pub fn xrun_count(&self) -> u32 {
        self.shared.alsa_xruns.load(Ordering::Relaxed)
    }
}
