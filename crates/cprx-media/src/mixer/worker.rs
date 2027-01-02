// SPDX-License-Identifier: GPL-3.0-or-later
//! Background `cprx-alsa-mix` real-time worker loop, XRUN rate-limiting, and ring stats polling.

use super::core::MixerCore;
use super::duck_split::{DmaCommit, DmaPeriodFlags};
use super::engine::{MixerCallbacks, MixerShared};
use super::{
    AudioRingStats, MAX_COLD_DMA_PRIME_FRAMES, MAX_NAV_PRE_SPLIT_DMA_DRAIN_MS, MixerEdgeEvents,
    NAV_PRE_SPLIT_DMA_DRAIN_MS, PERIOD_FRAMES, RING_STATS_ALERT_INTERVAL, RING_STATS_LOG_INTERVAL,
    XRUN_LOG_INTERVAL, frames_to_ms_ceil,
};
use crate::alsa::StereoPlaybackSink;
pub(super) use cprx_os::time::mono_ms;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

pub(super) struct RingStatsTracker {
    was_media_open: bool,
    last_periodic: Option<Instant>,
    last_alert: Option<Instant>,
    last_logged_underruns: u32,
    last_logged_trims: u32,
    last_logged_alt_underruns: u32,
}

impl RingStatsTracker {
    pub(super) fn new() -> Self {
        Self {
            was_media_open: false,
            last_periodic: None,
            last_alert: None,
            last_logged_underruns: 0,
            last_logged_trims: 0,
            last_logged_alt_underruns: 0,
        }
    }

    fn poll(&mut self, core: &mut MixerCore, now_i: Instant) -> Option<AudioRingStats> {
        let snap = core.ring_stats_snapshot();
        let media_alert = snap.media_underruns > self.last_logged_underruns
            || snap.media_trims > self.last_logged_trims;
        let alt_alert = snap.alt_underruns > self.last_logged_alt_underruns;
        let alert_due = (media_alert || alt_alert)
            && self
                .last_alert
                .is_none_or(|t| now_i.saturating_duration_since(t) >= RING_STATS_ALERT_INTERVAL);
        let periodic_due = if snap.media_open {
            if !self.was_media_open {
                self.was_media_open = true;
                self.last_periodic = Some(now_i);
            }
            self.last_periodic
                .is_some_and(|t| now_i.saturating_duration_since(t) >= RING_STATS_LOG_INTERVAL)
        } else {
            self.was_media_open = false;
            false
        };
        if !(alert_due || periodic_due) {
            return None;
        }
        let win = core.take_ring_stats_window();
        if snap.media_open {
            self.last_periodic = Some(now_i);
        }
        if alert_due {
            self.last_alert = Some(now_i);
        }
        self.last_logged_underruns = win.media_underruns;
        self.last_logged_trims = win.media_trims;
        self.last_logged_alt_underruns = win.alt_underruns;
        Some(win)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PrimeOutcome {
    Primed,
    Interrupted,
    SinkError,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DmaWriteFeedback {
    None,
    Cleared,
    Committed(DmaCommit),
}

pub(super) struct MixerWorker<S: StereoPlaybackSink> {
    shared: Arc<MixerShared>,
    stop: Arc<AtomicBool>,
    sink: S,
    open_err_logged: bool,
    was_open: bool,
    dma_primed: bool,
    dma_filled_frames: usize,
    dma_feedback: DmaWriteFeedback,
    observed_buf_ms: Option<u64>,
    last_xrun_log: Option<Instant>,
    suppressed_xruns: u32,
    ring_stats: RingStatsTracker,
}

impl<S: StereoPlaybackSink> MixerWorker<S> {
    pub(super) fn new(shared: Arc<MixerShared>, stop: Arc<AtomicBool>, sink: S) -> Self {
        let was_open = sink.is_open();
        Self {
            shared,
            stop,
            sink,
            open_err_logged: false,
            was_open,
            dma_primed: was_open,
            dma_filled_frames: 0,
            dma_feedback: DmaWriteFeedback::None,
            observed_buf_ms: None,
            last_xrun_log: None,
            suppressed_xruns: 0,
            ring_stats: RingStatsTracker::new(),
        }
    }

    fn reset_dma_fill(&mut self) {
        self.dma_primed = false;
        self.dma_filled_frames = 0;
        self.dma_feedback = DmaWriteFeedback::Cleared;
    }

    fn current_dma_delay_ms(&self) -> u64 {
        if let Some(delay) = self.sink.delay_frames()
            && delay > 0
        {
            return frames_to_ms_ceil(delay as usize).clamp(1, MAX_NAV_PRE_SPLIT_DMA_DRAIN_MS);
        }
        if let Some(info) = self.sink.stream_info()
            && info.buffer_frames > 0
        {
            return frames_to_ms_ceil(info.buffer_frames).clamp(1, MAX_NAV_PRE_SPLIT_DMA_DRAIN_MS);
        }
        NAV_PRE_SPLIT_DMA_DRAIN_MS
    }

    fn check_alsa_opened(&mut self) {
        let is_open_now = self.sink.is_open();
        if !self.was_open
            && is_open_now
            && let Some(info) = self.sink.stream_info()
        {
            if info.buffer_frames > 0 {
                self.observed_buf_ms = Some(
                    frames_to_ms_ceil(info.buffer_frames).clamp(1, MAX_NAV_PRE_SPLIT_DMA_DRAIN_MS),
                );
            }
            self.shared.cb.on_alsa_opened(info);
        }
        self.was_open = is_open_now;
    }

    fn handle_sink_error(&mut self, err: &std::io::Error) {
        if !self.open_err_logged {
            self.shared
                .cb
                .on_audio_error(&format!("ALSA playback error: {err}"));
            self.open_err_logged = true;
        }
        self.sink.close();
        let _ = self.drain_xruns();
        self.was_open = false;
        self.reset_dma_fill();
        self.backoff_on_write_error();
    }

    fn drain_xruns(&mut self) -> u32 {
        let delta = self.sink.take_xrun_count();
        if delta == 0 {
            return 0;
        }
        let total = self
            .shared
            .alsa_xruns
            .fetch_add(delta, Ordering::Relaxed)
            .saturating_add(delta);
        let now_i = Instant::now();
        if self
            .last_xrun_log
            .is_none_or(|t| now_i.saturating_duration_since(t) >= XRUN_LOG_INTERVAL)
        {
            let suppressed = std::mem::take(&mut self.suppressed_xruns);
            self.last_xrun_log = Some(now_i);
            self.shared.cb.on_alsa_xrun(delta, total, suppressed);
        } else {
            self.suppressed_xruns = self.suppressed_xruns.saturating_add(delta);
        }
        delta
    }

    fn backoff_on_write_error(&self) {
        let backoff_start = Instant::now();
        let backoff_dur = Duration::from_millis(25);
        if let Ok(mut guard) = self.shared.core.lock() {
            while !self.stop.load(Ordering::Acquire) {
                let rem = backoff_dur.saturating_sub(backoff_start.elapsed());
                if rem.is_zero() {
                    break;
                }
                let Ok((next_g, _)) = self.shared.wake.wait_timeout(guard, rem) else {
                    break;
                };
                guard = next_g;
            }
        }
    }

    fn write_frames_checked(
        &mut self,
        period_buf: &[i16],
        reset_dma_on_xrun: bool,
    ) -> Option<(usize, u32)> {
        let written = match self.sink.write_frames(period_buf) {
            Ok(n) => n,
            Err(e) => {
                self.handle_sink_error(&e);
                return None;
            }
        };
        self.shared.aec_ref.push_stereo_48k_if_active(period_buf);
        self.open_err_logged = false;
        self.check_alsa_opened();
        let xrun_delta = self.drain_xruns();
        if xrun_delta > 0 && reset_dma_on_xrun {
            // ALSA XRUN recovery calls `prepare()` (emptying the DMA ring) before writing this
            // single period, so reflect the actual post-recovery fill level (`written` frames).
            self.dma_primed = false;
            self.dma_filled_frames = written;
        } else {
            self.dma_filled_frames = self.dma_filled_frames.saturating_add(written);
        }
        Some((written, xrun_delta))
    }

    /// Pre-fills a freshly opened or dropped ALSA DMA ring with silence before popping
    /// `AltPrompt`/`Media` audio so non-blocking cold DMA writes do not drain the lane's
    /// software jitter prefill cushion in < 1 ms.
    fn prime_cold_dma_with_silence(&mut self) -> PrimeOutcome {
        if let Err(e) = self.sink.ensure_open() {
            self.handle_sink_error(&e);
            return PrimeOutcome::SinkError;
        }
        self.open_err_logged = false;
        self.check_alsa_opened();
        // Re-check once after cold hardware open in case Voice/preemption arrived while open() ran.
        let still_want_prime = self
            .shared
            .core
            .lock()
            .map(|c| c.should_prime_cold_dma(mono_ms()))
            .unwrap_or(false);
        if !still_want_prime {
            return PrimeOutcome::Interrupted;
        }
        let target_frames = self
            .sink
            .stream_info()
            .map_or(0, |info| info.buffer_frames)
            .min(MAX_COLD_DMA_PRIME_FRAMES);
        let max_writes = (target_frames / PERIOD_FRAMES).saturating_mul(2).max(1);
        let silence = [0i16; PERIOD_FRAMES * 2];
        let mut writes = 0usize;
        while self.dma_filled_frames.saturating_add(PERIOD_FRAMES) <= target_frames {
            if writes >= max_writes {
                break;
            }
            if self.stop.load(Ordering::Acquire)
                || self.shared.flush_pending.load(Ordering::Acquire)
            {
                return PrimeOutcome::Interrupted;
            }
            let Some((written, _)) = self.write_frames_checked(&silence, true) else {
                return PrimeOutcome::SinkError;
            };
            writes += 1;
            if written == 0 {
                break;
            }
        }
        self.dma_primed = true;
        PrimeOutcome::Primed
    }

    fn write_period_or_close(
        &mut self,
        period_buf: &[i16],
        should_close: bool,
        had_audio: bool,
        dma_flags: DmaPeriodFlags,
    ) -> bool {
        if should_close {
            self.sink.close();
            let _ = self.drain_xruns();
            self.was_open = false;
            self.open_err_logged = false;
            self.reset_dma_fill();
            return true;
        }
        if let Some((_, xrun_delta)) = self.write_frames_checked(period_buf, !had_audio) {
            if dma_flags.nav_path_media || dma_flags.alt_prompt {
                self.dma_feedback = DmaWriteFeedback::Committed(DmaCommit {
                    at_ms: mono_ms(),
                    dma_ms: self.current_dma_delay_ms(),
                    flags: dma_flags,
                    cleared_prior: xrun_delta > 0,
                });
            } else if xrun_delta > 0 {
                // XRUN recovery called `PREPARE`, purging any prior Media/AltPrompt from ALSA DMA.
                self.dma_feedback = DmaWriteFeedback::Cleared;
            }
        }
        false
    }

    pub(super) fn run(mut self) {
        elevate_mixer_thread_priority(&self.shared.rt_sched_fifo);
        let mut period_buf = [0i16; PERIOD_FRAMES * 2];

        while !self.stop.load(Ordering::Acquire) {
            let Some((had_audio, dma_flags, should_close, skip_write, edges, ring_emit)) = (loop {
                if self.stop.load(Ordering::Acquire) {
                    break None;
                }
                let now = mono_ms();
                if self.shared.flush_pending.swap(false, Ordering::AcqRel) {
                    let can_drop = self
                        .shared
                        .core
                        .lock()
                        .map(|mut c| c.flush_media())
                        .unwrap_or(false);
                    if can_drop {
                        self.sink.drop_and_prepare();
                        self.reset_dma_fill();
                    }
                }

                let Ok(mut c) = self.shared.core.lock() else {
                    self.sink.close();
                    let _ = self.drain_xruns();
                    return;
                };
                apply_pending_dma_feedback(
                    &mut self.observed_buf_ms,
                    &mut self.dma_feedback,
                    &mut c,
                );
                if c.take_preempt_alsa_drop(self.sink.is_open()) {
                    drop(c);
                    self.sink.drop_and_prepare();
                    self.reset_dma_fill();
                    continue;
                }
                let mut skip_write = false;
                if !self.dma_primed && c.should_prime_cold_dma(now) {
                    drop(c);
                    match self.prime_cold_dma_with_silence() {
                        PrimeOutcome::Primed | PrimeOutcome::Interrupted => continue,
                        PrimeOutcome::SinkError => {
                            if self.stop.load(Ordering::Acquire) {
                                break None;
                            }
                            // Sink is already closed and backoff elapsed; still run `mix_period()`
                            // (skipping `write_period_or_close()`) so rings, watchdogs, and
                            // `AltAudioState` edges always progress fail-soft.
                            skip_write = true;
                            let Ok(mut next_c) = self.shared.core.lock() else {
                                self.sink.close();
                                let _ = self.drain_xruns();
                                return;
                            };
                            apply_pending_dma_feedback(
                                &mut self.observed_buf_ms,
                                &mut self.dma_feedback,
                                &mut next_c,
                            );
                            c = next_c;
                        }
                    }
                }
                let now_mix = if skip_write { mono_ms() } else { now };
                let mix = c.mix_period_for_worker(&mut period_buf, now_mix);
                let idle = c.should_close_idle(now_mix);
                let emit = self.ring_stats.poll(&mut c, Instant::now());
                break Some((
                    mix.had_audio,
                    mix.dma_flags,
                    idle,
                    skip_write,
                    mix.edges,
                    emit,
                ));
            }) else {
                continue;
            };
            dispatch_edges(&*self.shared.cb, edges);
            if let Some(stats) = ring_emit {
                self.shared.cb.on_audio_ring_stats(stats);
            }

            let park_idle = if skip_write {
                self.dma_feedback = DmaWriteFeedback::Cleared;
                !had_audio && !self.sink.is_open()
            } else if had_audio || self.sink.is_open() {
                self.write_period_or_close(&period_buf, should_close, had_audio, dma_flags)
            } else {
                true
            };

            if park_idle
                && let Ok(guard) = self.shared.core.lock()
                && !self.stop.load(Ordering::Acquire)
                && !self.shared.flush_pending.load(Ordering::Acquire)
                && !guard.has_drainable_audio()
            {
                let wait_dur = guard
                    .next_idle_wait(mono_ms())
                    .unwrap_or(Duration::from_millis(500));
                let _ = self.shared.wake.wait_timeout(guard, wait_dur);
            }
        }
        self.sink.close();
        let _ = self.drain_xruns();
    }
}

fn apply_pending_dma_feedback(
    observed_buf_ms: &mut Option<u64>,
    dma_feedback: &mut DmaWriteFeedback,
    c: &mut MixerCore,
) {
    if let Some(buf_ms) = observed_buf_ms.take() {
        c.set_dma_drain_ms(buf_ms);
    }
    match std::mem::replace(dma_feedback, DmaWriteFeedback::None) {
        DmaWriteFeedback::None => {}
        DmaWriteFeedback::Cleared => c.clear_dma_history(),
        DmaWriteFeedback::Committed(commit) => c.note_dma_committed(commit),
    }
}

fn elevate_mixer_thread_priority(rt_sched_fifo: &AtomicBool) {
    // Attempt real-time SCHED_FIFO (prio 50) on Linux for rock-solid 10 ms ALSA pacing;
    // cleanly fall back to nice -15 when CAP_SYS_NICE is unavailable.
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `libc::sched_param` is a plain-old-data C struct where all-zero bits are valid,
        // `pthread_self()` returns the current thread ID, and `setpriority(PRIO_PROCESS, 0, -15)`
        // targets only the calling thread/process with valid arguments.
        unsafe {
            let mut param: libc::sched_param = std::mem::zeroed();
            param.sched_priority = 50;
            if libc::pthread_setschedparam(libc::pthread_self(), libc::SCHED_FIFO, &param) == 0 {
                rt_sched_fifo.store(true, Ordering::Release);
            } else {
                libc::setpriority(libc::PRIO_PROCESS, 0, -15);
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = rt_sched_fifo;
}

pub(super) fn dispatch_edges(cb: &dyn MixerCallbacks, edges: MixerEdgeEvents) {
    if let Some(reason) = edges.auto_unduck {
        cb.on_auto_unduck(reason);
    }
    if let Some(a) = edges.alt_audio_state {
        cb.on_alt_audio_state(a, edges.alt_audio_wait_ms);
    }
    if let Some(s) = edges.nav_split_state {
        cb.on_nav_split_state(s);
    }
}
