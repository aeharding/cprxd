// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure deterministic 48 kHz stereo audio mixer core (`MixerCore`).

use super::duck_split::{
    AutoUnduckReason, DmaCommit, DmaPeriodFlags, DuckController, MediaMuteController,
    NavSplitController,
};
use super::lanes::{AltPromptState, MediaTrackState, build_ring_stats_snapshot};
use super::ring::LaneRing;
use super::{
    ALT_PREFILL_FRAMES, AudioRingStats, IDLE_CLOSE_MS, MAX_RING_FRAMES, MEDIA_ALSA_DMA_WINDOW_MS,
    MEDIA_MAX_RING_FRAMES, MediaLaneProfile, MixerEdgeEvents, MixerLane, db_to_linear,
};
use std::time::Duration;

#[cfg(test)]
use super::duck_split::{DuckActivity, PreSplitPhase};
#[cfg(test)]
use super::ring::MediaDeclickFade;

/// Per-period output metadata returned by `MixerCore::mix_period_for_worker`.
pub(super) struct WorkerMixOutcome {
    pub(super) had_audio: bool,
    pub(super) dma_flags: DmaPeriodFlags,
    pub(super) edges: MixerEdgeEvents,
}

/// Core mixer state machine (pure deterministic logic, testable without threads or ALSA).
pub struct MixerCore {
    pub(super) media: LaneRing,
    pub(super) alt: LaneRing,
    pub(super) voice: LaneRing,
    media_state: MediaTrackState,
    alt_state: AltPromptState,
    open_voice_streams: u32,
    pub(super) nav_gain_linear: f32,
    duck: DuckController,
    media_mute: MediaMuteController,
    nav_split: NavSplitController,
    modes_siri_or_call: bool,
    preempt_drop_pending: bool,
    effective_alt: bool,
    last_audio_ms: Option<u64>,
}

impl MixerCore {
    pub fn new(nav_split: bool) -> Self {
        let default_profile = MediaLaneProfile::MainLowLatency;
        Self {
            media: LaneRing::new(MEDIA_MAX_RING_FRAMES, default_profile.prefill_frames()),
            alt: LaneRing::new(MAX_RING_FRAMES, ALT_PREFILL_FRAMES),
            voice: LaneRing::new(MAX_RING_FRAMES, 0),
            media_state: MediaTrackState::new(default_profile),
            alt_state: AltPromptState::new(),
            open_voice_streams: 0,
            nav_gain_linear: 1.0,
            duck: DuckController::new(),
            media_mute: MediaMuteController::new(),
            nav_split: NavSplitController::new(nav_split),
            modes_siri_or_call: false,
            preempt_drop_pending: false,
            effective_alt: false,
            last_audio_ms: None,
        }
    }

    #[inline]
    pub fn is_siri_or_call(&self) -> bool {
        self.open_voice_streams > 0 || self.modes_siri_or_call
    }

    fn on_preemption_engaged(&mut self, now_ms: u64) {
        let fade_start = self
            .nav_split
            .split_media_sample(self.media_state.last_sample());
        let had_recent_media = self
            .media_state
            .had_recent_output(now_ms, MEDIA_ALSA_DMA_WINDOW_MS);
        let was_draining = self
            .media_state
            .silence_for_preemption(&mut self.media, fade_start);
        // Gate ALSA DMA drop on `self.voice.is_empty()` at preemption entry so any pre-existing
        // undrained Voice tail is never clipped; Voice packets arriving *after* preemption entry
        // sit safely in `self.voice` until `mix_period()`, so dropping stale Media DMA before
        // `mix_period()` never touches them.
        if (was_draining || had_recent_media) && self.voice.is_empty() {
            self.preempt_drop_pending = true;
        }
        if self.alt.is_empty() {
            self.nav_split.clear_alt_prompt_dma();
        }
    }

    /// Consumes a pending preemption ALSA drop request for `MixerWorker`.
    /// Returns `true` iff `sink_is_open` and `alt` is empty so dropping ALSA DMA purges stale
    /// `Media` frames immediately without popping active `AltPrompt` audio (unmixed post-preemption
    /// `Voice` frames remain intact in `self.voice` for the immediate `mix_period()`).
    pub(super) fn take_preempt_alsa_drop(&mut self, sink_is_open: bool) -> bool {
        if !self.preempt_drop_pending {
            return false;
        }
        self.preempt_drop_pending = false;
        if sink_is_open && self.alt.is_empty() {
            self.media_state.cancel_declick_fade();
            self.nav_split.clear_dma_history();
            true
        } else {
            if !sink_is_open {
                self.media_state.cancel_declick_fade();
                self.nav_split.clear_dma_history();
            }
            false
        }
    }

    #[cfg(test)]
    pub(super) fn duck_activity(&self) -> DuckActivity {
        self.duck.activity()
    }

    #[cfg(test)]
    pub(super) fn pre_split_phase(&self) -> PreSplitPhase {
        self.nav_split.pre_split_phase()
    }

    #[cfg(test)]
    pub(super) fn media_declick_fade(&self) -> MediaDeclickFade {
        self.media_state.declick_fade()
    }

    pub fn set_nav_gain_db(&mut self, gain_db: f32) {
        if !gain_db.is_finite() {
            return;
        }
        let clamped = gain_db.clamp(-24.0, 12.0);
        self.nav_gain_linear = 10f32.powf(clamped / 20.0);
    }

    /// Dynamically enables/disables L/R navigation channel split and post-prompt hold.
    ///
    /// When `enabled && hold && !siri_or_call`, keeps `split_alpha` ramped to `1.0` (Ch 0 Left clear
    /// of Media, Media mono-summed on Ch 1 Right) even after `AltPrompt` finishes so a host can hold
    /// an external amplifier's Nav interrupt open (e.g. during a Volume HUD hold) without Music
    /// bleeding back onto Ch 0 Left.
    pub fn set_nav_split(&mut self, enabled: bool, hold: bool, now_ms: u64) -> MixerEdgeEvents {
        self.nav_split.set_config(enabled, hold);
        self.recompute_edges(now_ms)
    }

    /// Synchronizes head-unit entertainment mute state onto the `Media` lane (`20 ms` smooth
    /// software ramp when draining, immediate settle when idle; `AltPrompt` and `Voice` untouched).
    pub fn set_media_muted(&mut self, muted: bool, now_ms: u64) -> MixerEdgeEvents {
        let media_draining = self.media_state.has_draining_or_fade(&self.media);
        self.media_mute.set_muted(muted, media_draining);
        self.recompute_edges(now_ms)
    }

    #[inline]
    pub fn is_media_muted(&self) -> bool {
        self.media_mute.is_muted()
    }

    #[inline]
    pub fn media_mute_gain(&self) -> f32 {
        self.media_mute.gain()
    }

    pub(super) fn set_dma_drain_ms(&mut self, dma_ms: u64) {
        self.nav_split.set_dma_drain_ms(dma_ms);
    }

    pub(super) fn note_dma_committed(&mut self, commit: DmaCommit) {
        self.nav_split.note_dma_committed(commit);
    }

    pub(super) fn clear_dma_history(&mut self) {
        self.nav_split.clear_dma_history();
    }

    pub fn nav_split_config(&self) -> (bool, bool) {
        self.nav_split.config()
    }

    pub fn split_alpha(&self) -> f32 {
        self.nav_split.alpha()
    }

    pub fn on_stream_opened(&mut self, lane: MixerLane, now_ms: u64) -> MixerEdgeEvents {
        self.on_stream_opened_with_profile(lane, None, now_ms)
    }

    /// Registers an opened audio stream on `lane`, optionally configuring a typed
    /// [`MediaLaneProfile`] (`MainHighBurst` for `stream_type = 102`, `MainLowLatency` for
    /// `stream_type = 100`; `AltPrompt` uses `ALT_PREFILL_FRAMES` = 80 ms jitter buffer, and
    /// `Voice` remains at 0 ms instant attack).
    pub fn on_stream_opened_with_profile(
        &mut self,
        lane: MixerLane,
        media_profile: Option<MediaLaneProfile>,
        now_ms: u64,
    ) -> MixerEdgeEvents {
        let was_preempted = self.is_siri_or_call();
        match lane {
            MixerLane::AltPrompt => self.alt_state.on_opened(&self.alt),
            MixerLane::Voice => {
                self.open_voice_streams += 1;
                if !was_preempted {
                    self.on_preemption_engaged(now_ms);
                }
            }
            MixerLane::Media => self.media_state.on_opened(&mut self.media, media_profile),
        }
        self.recompute_edges(now_ms)
    }

    pub fn media_profile(&self) -> MediaLaneProfile {
        self.media_state.profile()
    }

    pub fn on_stream_closed(&mut self, lane: MixerLane, now_ms: u64) -> MixerEdgeEvents {
        match lane {
            MixerLane::AltPrompt => self.alt_state.on_closed(&mut self.alt, now_ms),
            MixerLane::Voice => {
                self.open_voice_streams = self.open_voice_streams.saturating_sub(1);
                if !self.is_siri_or_call() {
                    self.preempt_drop_pending = false;
                }
            }
            MixerLane::Media => {
                self.media_state.on_closed();
                if self.is_siri_or_call()
                    && (!self.media.is_empty() || self.media_state.has_buffered_resampler())
                {
                    self.media_state.clear_lane(&mut self.media);
                }
            }
        }
        self.recompute_edges(now_ms)
    }

    pub fn set_modes_preemption(&mut self, siri_or_call: bool, now_ms: u64) -> MixerEdgeEvents {
        let was_preempted = self.is_siri_or_call();
        self.modes_siri_or_call = siri_or_call;
        let now_preempted = self.is_siri_or_call();
        if !was_preempted && now_preempted {
            self.on_preemption_engaged(now_ms);
        } else if !now_preempted {
            self.preempt_drop_pending = false;
        }
        self.recompute_edges(now_ms)
    }

    pub fn on_duck_audio(
        &mut self,
        volume_db: f64,
        duration_ms: f64,
        now_ms: u64,
    ) -> MixerEdgeEvents {
        if !volume_db.is_finite() {
            return MixerEdgeEvents::default();
        }
        let target = db_to_linear(volume_db);
        self.duck.apply_target(target, duration_ms, now_ms);
        self.alt_state.clear_closed_at();
        self.recompute_edges(now_ms)
    }

    pub fn on_unduck_audio(
        &mut self,
        volume_db: f64,
        duration_ms: f64,
        now_ms: u64,
    ) -> MixerEdgeEvents {
        let target = if volume_db.is_finite() {
            db_to_linear(volume_db)
        } else {
            1.0
        };
        self.duck.apply_target(target, duration_ms, now_ms);
        self.alt_state.clear_closed_at();
        self.recompute_edges(now_ms)
    }

    /// Public query matching `mix_period()`'s exact hardware-split polite-duck bypass predicate
    /// for unambiguous `CARPLAY_AUDIO_DUCK` telemetry.
    pub fn hw_split_bypass_active(&self, now_ms: u64) -> bool {
        let (siri_or_call, _effective_alt_raw, want_split) = self.compute_split_state(now_ms);
        self.nav_split
            .is_hw_split_bypass_active(siri_or_call, want_split, &self.duck)
    }

    /// Clears all three lanes (used on full session reset).
    pub fn flush(&mut self) {
        self.preempt_drop_pending = false;
        self.media_state.clear_lane(&mut self.media);
        self.alt.clear();
        self.alt_state.clear_forced_flush();
        self.voice.clear();
        self.nav_split.clear_dma_history();
    }

    /// Lane-isolated flush for RTSP `FLUSH` / `flushAudio` / `FLUSHBUFFERED`:
    /// clears `Media` without killing an active spoken navigation prompt or Siri/call stream
    /// (unless `Media` is already empty and `AltPrompt` is the sole open prompt stream).
    /// Returns `true` iff both `alt` and `voice` rings are empty so ALSA `DROP` won't pop them.
    pub fn flush_media(&mut self) -> bool {
        self.preempt_drop_pending = false;
        if !self.media.is_empty()
            || self.media_state.has_buffered_resampler()
            || self.media_state.is_declick_active()
            || !self.alt_state.is_open()
        {
            self.media_state.clear_lane(&mut self.media);
        } else {
            self.alt.clear();
            self.alt_state.clear_forced_flush();
        }
        self.alt.is_empty() && self.voice.is_empty()
    }

    pub fn reset_session(&mut self, now_ms: u64) -> MixerEdgeEvents {
        self.media_state.reset_session(&mut self.media);
        self.alt.clear();
        self.alt_state.reset_session();
        self.voice.clear();
        self.open_voice_streams = 0;
        self.modes_siri_or_call = false;
        self.preempt_drop_pending = false;
        self.duck.reset_session();
        self.media_mute.reset_session();
        self.nav_split.reset_session();
        self.last_audio_ms = None;
        self.recompute_edges(now_ms)
    }

    pub fn push_pcm(
        &mut self,
        lane: MixerLane,
        stereo_48k: &[i16],
        now_ms: u64,
    ) -> MixerEdgeEvents {
        if stereo_48k.len() < 2 {
            return MixerEdgeEvents::default();
        }
        if lane == MixerLane::Media && self.is_siri_or_call() {
            return MixerEdgeEvents::default();
        }
        self.last_audio_ms = Some(now_ms);
        match lane {
            MixerLane::Media => self.media.push_stereo(stereo_48k),
            MixerLane::AltPrompt => {
                self.alt.push_stereo(stereo_48k);
                self.alt_state
                    .on_pushed(&self.alt, stereo_48k.len() / 2, now_ms);
            }
            MixerLane::Voice => {
                self.voice.push_stereo(stereo_48k);
                self.voice.force_prime_if_nonempty();
            }
        }
        self.recompute_edges(now_ms)
    }

    pub fn effective_alt(&self) -> bool {
        self.effective_alt
    }

    pub fn nav_split_active(&self) -> bool {
        self.nav_split.active()
    }

    pub fn total_trim_count(&self) -> u64 {
        self.media.trim_count + self.alt.trim_count + self.voice.trim_count
    }

    pub fn media_underrun_count(&self) -> u32 {
        self.media_state.underruns()
    }

    pub fn alt_underrun_count(&self) -> u32 {
        self.alt_state.underruns()
    }

    pub fn media_drift_ppm(&self) -> i32 {
        self.media_state.drift_ppm()
    }

    pub fn media_ring_frames(&self) -> usize {
        self.media_state.ring_frames(&self.media)
    }

    /// Non-destructive snapshot of current `Media` ring depth, drift ppm, underruns, trims, and
    /// `AltPrompt` jitter-buffer headroom / mid-stream underruns.
    pub fn ring_stats_snapshot(&self) -> AudioRingStats {
        build_ring_stats_snapshot(&self.media, &self.alt, &self.media_state, &self.alt_state)
    }

    /// Snapshots `Media`/`AltPrompt` ring telemetry and resets the per-window depth bounds.
    pub fn take_ring_stats_window(&mut self) -> AudioRingStats {
        let snap = self.ring_stats_snapshot();
        self.media_state.reset_window_bounds();
        self.alt_state.reset_window_bounds();
        snap
    }

    pub fn has_pending_audio(&self) -> bool {
        !self.media.is_empty()
            || self.media_state.has_buffered_resampler()
            || self.media_state.is_declick_active()
            || !self.alt.is_empty()
            || !self.voice.is_empty()
    }

    pub fn has_drainable_audio(&self) -> bool {
        self.media_state.has_draining_or_fade(&self.media)
            || self.alt.is_drainable()
            || self.voice.is_drainable()
    }

    /// Returns `true` when `AltPrompt` or `Media` is ready to drain (or about to auto-flush a
    /// short chime) while `Voice` / speech preemption is inactive, signaling `MixerWorker` to
    /// pre-fill an empty ALSA DMA ring with silence before popping `mix_period()`.
    ///
    /// Keeping `Voice` excluded preserves 0 ms instant attack for Siri chimes and telephony.
    pub(super) fn should_prime_cold_dma(&self, now_ms: u64) -> bool {
        if !self.voice.is_empty() || self.is_siri_or_call() {
            return false;
        }
        self.media_state.has_draining_or_fade(&self.media)
            || self.alt.is_drainable()
            || self.alt_state.is_short_chime_flush_due(&self.alt, now_ms)
    }

    pub fn should_close_idle(&self, now_ms: u64) -> bool {
        if self.has_drainable_audio() {
            return false;
        }
        match self.last_audio_ms {
            Some(t) => now_ms.saturating_sub(t) >= IDLE_CLOSE_MS,
            None => true,
        }
    }

    /// Computes the soonest pending mixer watchdog deadline while idle (or `None` when completely
    /// quiescent so the mixer thread can park on its `Condvar` with near-zero CPU wakeups).
    pub fn next_idle_wait(&self, now_ms: u64) -> Option<Duration> {
        let mut min_ms: Option<u64> = None;
        let mut consider = |deadline_ms: u64| {
            let rem = deadline_ms.saturating_sub(now_ms).max(1);
            min_ms = Some(match min_ms {
                Some(cur) => cur.min(rem),
                None => rem,
            });
        };
        if self.duck.is_active()
            && let Some(deadline) = self.alt_state.auto_unduck_deadline_ms(&self.alt)
        {
            consider(deadline);
        }
        if let Some(deadline) = self.alt_state.short_chime_deadline_ms(&self.alt) {
            consider(deadline);
        }
        if let Some(deadline) = self.alt_state.stall_watchdog_deadline_ms(&self.alt) {
            consider(deadline);
        }
        if let Some(deadline) = self.duck.watchdog_deadline_ms() {
            consider(deadline);
        }
        if let Some(deadline) = self.nav_split.pre_split_deadline_ms() {
            consider(deadline);
        }
        if let Some(deadline) = self.nav_split.alt_dma_deadline_ms() {
            consider(deadline);
        }
        min_ms.map(|ms| Duration::from_millis(ms.min(250)))
    }

    /// Computes `(siri_or_call, effective_alt_raw, want_split)` from current stream/duck/hold state.
    fn compute_split_state(&self, now_ms: u64) -> (bool, bool, bool) {
        let live_alt_stream = self.alt_state.is_live(&self.alt, now_ms)
            || self.nav_split.has_alt_prompt_in_dma(now_ms);
        let siri_or_call = self.is_siri_or_call();
        let effective_alt_raw = !siri_or_call && (live_alt_stream || self.duck.is_active());
        let want_split = self.nav_split.want_split(siri_or_call, effective_alt_raw);
        (siri_or_call, effective_alt_raw, want_split)
    }

    pub fn recompute_edges(&mut self, now_ms: u64) -> MixerEdgeEvents {
        let mut events = MixerEdgeEvents::default();
        self.nav_split.prune_expired_dma(now_ms);
        self.alt_state
            .maybe_flush_short_chime(&mut self.alt, now_ms);

        // Auto-unduck safety net: if an AltPrompt closed and drained cleanly but the nav app
        // omitted `unduckAudio`, smoothly restore media after 500 ms.
        if self.duck.is_active() && self.alt_state.auto_unduck_due(&self.alt, now_ms) {
            self.duck.clear_to_unity_ramp();
            self.alt_state.clear_closed_at();
            events.auto_unduck = Some(AutoUnduckReason::AltGrace);
        }

        // 25.0 s duck watchdog
        if self.duck.watchdog_expired(now_ms) {
            self.duck.clear_to_unity_ramp();
            self.alt_state.clear_closed_at();
            events.auto_unduck = Some(AutoUnduckReason::Watchdog);
        }

        let (siri_or_call, effective_alt_raw, want_split) = self.compute_split_state(now_ms);
        let media_draining = self.media_state.has_draining_or_fade(&self.media);
        self.media_mute.sync_idle(media_draining);
        let audible_media_draining = media_draining && !self.media_mute.is_silenced();
        self.nav_split
            .sync_idle_alpha(want_split, audible_media_draining, self.alt.is_empty());

        let (next_alt, wait_ms) = self.nav_split.resolve_effective_alt(
            effective_alt_raw,
            self.effective_alt,
            &mut self.media_mute,
            now_ms,
        );
        if next_alt != self.effective_alt {
            self.effective_alt = next_alt;
            events.alt_audio_state = Some(next_alt);
            if next_alt {
                events.alt_audio_wait_ms = wait_ms;
            }
        }

        events.nav_split_state = self.nav_split.update_active_edge(want_split, siri_or_call);
        events
    }

    /// Mixes one period (`out_lr.len() / 2` stereo frames) at 48 kHz.
    /// Returns `(had_any_audio, edge_events)`.
    pub fn mix_period(&mut self, out_lr: &mut [i16], now_ms: u64) -> (bool, MixerEdgeEvents) {
        let out = self.mix_period_for_worker(out_lr, now_ms);
        (out.had_audio, out.edges)
    }

    pub(super) fn mix_period_for_worker(
        &mut self,
        out_lr: &mut [i16],
        now_ms: u64,
    ) -> WorkerMixOutcome {
        self.preempt_drop_pending = false;
        let frames = out_lr.len() / 2;
        let mut had_audio = false;
        let mut dma_flags = DmaPeriodFlags::default();

        self.nav_split.prune_expired_dma(now_ms);
        self.alt_state
            .maybe_flush_short_chime(&mut self.alt, now_ms);
        self.alt_state.observe_depth(&self.alt);
        let (siri_or_call, effective_alt_raw, want_split) = self.compute_split_state(now_ms);
        let media_draining = self.media_state.has_draining_or_fade(&self.media);
        self.media_mute.sync_idle(media_draining);
        let audible_media_draining = media_draining && !self.media_mute.is_silenced();
        self.nav_split
            .sync_idle_alpha(want_split, audible_media_draining, self.alt.is_empty());
        let hold_alt_for_presplit = self.nav_split.should_hold_alt_for_presplit(
            effective_alt_raw,
            self.effective_alt,
            &self.media_mute,
        );

        let media_was_primed = self.media.primed || self.media_state.has_buffered_resampler();
        let alt_was_primed = self.alt.primed;
        let media_ratio = self.media_state.compute_drift_ratio(&self.media);

        let hw_split_bypass =
            self.nav_split
                .is_hw_split_bypass_active(siri_or_call, want_split, &self.duck);
        let effective_duck_target = self.duck.prepare_period(hw_split_bypass);

        for i in 0..frames {
            let duck_gain = self.duck.advance_frame(effective_duck_target);
            let mute_gain = self.media_mute.advance_frame();
            let total_media_gain = duck_gain * mute_gain;
            let (ml_raw, mr_raw) =
                self.media_state
                    .pop_frame(&mut self.media, media_ratio, now_ms, &mut had_audio);
            let a = if hold_alt_for_presplit {
                None
            } else {
                self.alt.pop_frame()
            };
            let v = self.voice.pop_frame();
            if a.is_some() {
                dma_flags.alt_prompt = true;
                had_audio = true;
            } else if v.is_some() {
                had_audio = true;
            }
            let (al_raw, ar_raw) = a.unwrap_or((0, 0));
            let (vl_raw, vr_raw) = v.unwrap_or((0, 0));

            self.nav_split.advance_frame(want_split);

            let media = (
                f32::from(ml_raw) * total_media_gain,
                f32::from(mr_raw) * total_media_gain,
            );
            let nav_path_ch0_scale = if !siri_or_call && self.nav_split.enabled() {
                1.0 - self.nav_split.alpha()
            } else {
                1.0
            };
            if (media.0 * nav_path_ch0_scale).abs() >= 0.5
                || (!self.nav_split.enabled() && media.1.abs() >= 0.5)
            {
                dma_flags.nav_path_media = true;
            }

            let nav = (
                f32::from(al_raw) * self.nav_gain_linear,
                f32::from(ar_raw) * self.nav_gain_linear,
            );
            let voice = (f32::from(vl_raw), f32::from(vr_raw));
            let (out_l, out_r) = self.nav_split.mix_channels(siri_or_call, media, nav, voice);

            out_lr[i * 2] = out_l.round().clamp(-32768.0, 32767.0) as i16;
            out_lr[i * 2 + 1] = out_r.round().clamp(-32768.0, 32767.0) as i16;
        }

        if dma_flags.nav_path_media || dma_flags.alt_prompt {
            self.nav_split.note_dma_mixed(now_ms, dma_flags);
        }
        self.media_state
            .note_post_period(&self.media, media_was_primed);
        self.alt_state
            .note_post_period(&self.alt, alt_was_primed, now_ms);
        if had_audio {
            self.last_audio_ms = Some(now_ms);
        }
        let edges = self.recompute_edges(now_ms);
        WorkerMixOutcome {
            had_audio,
            dma_flags,
            edges,
        }
    }
}
