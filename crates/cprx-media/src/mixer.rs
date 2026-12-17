// SPDX-License-Identifier: GPL-3.0-or-later
//! Shared 48 kHz Stereo Real-Time Audio Mixer, `AltAudioState` Classifier, Media Ducking,
//! `SetNavGain`, and 20 ms Smooth Bose L/R Navigation Channel Split (`docs/WIRE_SPEC.md` §§11.2–11.3).

use crate::alsa::{AlsaStreamInfo, StereoPlaybackSink};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub const MIXER_RATE_HZ: u32 = 48_000;
pub const PERIOD_FRAMES: usize = 480; // 10 ms @ 48 kHz
/// Ring capacity for tight low-latency `AltPrompt` and `Voice` lanes (`400 ms` @ 48 kHz).
pub const MAX_RING_FRAMES: usize = 19_200;
/// Widened ring capacity for `Media` lane (`1,500 ms` @ 48 kHz, ~288 KiB) so `MainHighAudio`
/// (`stream_type = 102`, `JBL = 1000 ms`) initial bursts never trim song starts.
pub const MEDIA_MAX_RING_FRAMES: usize = 72_000;
/// 50 ms initial jitter prefill for `MainAudio (100)` PCM `Media` streams (`AltPrompt` and `Voice`
/// always bypass prefill at 0 ms instant attack).
pub const PREFILL_FRAMES: usize = 2_400; // 50 ms @ 48 kHz
/// 100 ms initial jitter prefill for `MainHighAudio (102)` AAC-LC `Media` streams (`JBL = 1000 ms`).
pub const MAIN_HIGH_PREFILL_FRAMES: usize = 4_800; // 100 ms @ 48 kHz
pub const XRUN_LOG_INTERVAL: Duration = Duration::from_secs(5);
pub const ALT_STALL_WATCHDOG_MS: u64 = 2_500;
pub const ALT_AUTO_UNDUCK_GRACE_MS: u64 = 500;
pub const DUCK_WATCHDOG_MS: u64 = 25_000;
pub const IDLE_CLOSE_MS: u64 = 1_500;
pub const NAV_SPLIT_RAMP_FRAMES: f32 = 960.0; // 20 ms @ 48 kHz
pub const NAV_SILENCE_HOLD_MS: u64 = 180;
pub const NON_SILENT_PEAK_THRESHOLD: i16 = 64;

/// Converts AirPlay `duckAudio` / `unduckAudio` decibel attenuation (`-144.0..=0.0 dB`) to linear
/// amplitude gain (`0.0..=1.0`). Values `<= -144.0 dB` map to exact silence (`0.0`).
#[inline]
pub fn db_to_linear(db: f64) -> f32 {
    if !db.is_finite() || db <= -144.0 {
        return 0.0;
    }
    10f32.powf((db as f32).clamp(-144.0, 0.0) / 20.0)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MixerLane {
    Media,
    AltPrompt,
    Voice,
}

/// Exact `WIRE_SPEC.md §11.2` spoken navigation / alert classifier.
pub fn classify_is_alt_prompt(stream_type: u8, input: bool, audio_type: &str) -> bool {
    if stream_type == 101 {
        return true;
    }
    if stream_type == 100 && !input && matches!(audio_type, "alert" | "default") {
        return true;
    }
    false
}

/// Classifies an AirPlay audio stream into its mixer lane and Siri/Call preemption flag.
pub fn classify_stream_lane(stream_type: u8, input: bool, audio_type: &str) -> (MixerLane, bool) {
    if input || matches!(audio_type, "speechRecognition" | "telephony") {
        (MixerLane::Voice, true)
    } else if classify_is_alt_prompt(stream_type, input, audio_type) {
        (MixerLane::AltPrompt, false)
    } else {
        (MixerLane::Media, false)
    }
}

struct LaneRing {
    /// Interleaved `[L, R]` samples (`frames * 2`).
    samples: VecDeque<i16>,
    max_frames: usize,
    prefill_frames: usize,
    primed: bool,
    trim_count: u64,
}

impl LaneRing {
    fn new(max_frames: usize, prefill_frames: usize) -> Self {
        let initial_cap = max_frames.min(PREFILL_FRAMES * 4) * 2;
        Self {
            samples: VecDeque::with_capacity(initial_cap),
            max_frames,
            prefill_frames: prefill_frames.min(max_frames),
            primed: false,
            trim_count: 0,
        }
    }

    fn set_prefill_frames(&mut self, prefill_frames: usize) {
        self.prefill_frames = prefill_frames.min(self.max_frames);
    }

    fn push_stereo(&mut self, interleaved_lr: &[i16]) {
        let even_len = interleaved_lr.len() & !1;
        if even_len == 0 {
            return;
        }
        let slice = &interleaved_lr[..even_len];
        let max_samples = self.max_frames * 2;
        if self.samples.len() + slice.len() > max_samples {
            let drop_n = ((self.samples.len() + slice.len()) - max_samples) & !1;
            let actual = drop_n.min(self.samples.len());
            self.samples.drain(..actual);
            if actual > 0 {
                self.trim_count += 1;
            }
        }
        if slice.len() > max_samples {
            let keep_start = (slice.len() - max_samples) & !1;
            self.samples.extend(slice[keep_start..].iter().copied());
            self.trim_count += 1;
        } else {
            self.samples.extend(slice.iter().copied());
        }
        if self.samples.len() >= self.prefill_frames * 2 {
            self.primed = true;
        }
    }

    fn pop_frame(&mut self) -> Option<(i16, i16)> {
        if !self.primed && self.samples.len() < self.prefill_frames * 2 {
            return None;
        }
        if self.samples.len() >= 2 {
            let l = self.samples.pop_front().unwrap();
            let r = self.samples.pop_front().unwrap();
            Some((l, r))
        } else {
            self.primed = false;
            None
        }
    }

    fn force_prime_if_nonempty(&mut self) {
        if self.samples.len() >= 2 {
            self.primed = true;
        }
    }

    fn clear(&mut self) {
        self.samples.clear();
        self.primed = false;
    }

    fn is_empty(&self) -> bool {
        self.samples.len() < 2
    }

    fn is_drainable(&self) -> bool {
        self.samples.len() >= 2 && (self.primed || self.samples.len() >= self.prefill_frames * 2)
    }
}

/// Core mixer state machine (pure deterministic logic, testable without threads or ALSA).
pub struct MixerCore {
    media: LaneRing,
    alt: LaneRing,
    voice: LaneRing,

    bose_nav_split: bool,
    nav_gain_linear: f32,

    // Smooth media ducking ramp
    duck_gain: f32,
    duck_target: f32,
    duck_step_per_frame: f32,

    // AltAudioState tracking (§11.2)
    open_alt_streams: u32,
    open_voice_streams: u32,
    modes_siri_or_call: bool,
    last_alt_pkt_ms: Option<u64>,
    alt_closed_at_ms: Option<u64>,
    duck_active: bool,
    duck_started_ms: u64,
    effective_alt: bool,

    // Bose L/R channel split (§11.3)
    last_alt_nonsilent_ms: Option<u64>,
    split_alpha: f32,
    nav_split_active: bool,

    // Idle tracking for lazy ALSA release
    last_audio_ms: Option<u64>,
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MixerEdgeEvents {
    pub alt_audio_state: Option<bool>,
    pub nav_split_state: Option<bool>,
}

impl MixerCore {
    pub fn new(bose_nav_split: bool) -> Self {
        Self {
            media: LaneRing::new(MEDIA_MAX_RING_FRAMES, PREFILL_FRAMES),
            alt: LaneRing::new(MAX_RING_FRAMES, 0),
            voice: LaneRing::new(MAX_RING_FRAMES, 0),
            bose_nav_split,
            nav_gain_linear: 1.0,
            duck_gain: 1.0,
            duck_target: 1.0,
            duck_step_per_frame: 0.0,
            open_alt_streams: 0,
            open_voice_streams: 0,
            modes_siri_or_call: false,
            last_alt_pkt_ms: None,
            alt_closed_at_ms: None,
            duck_active: false,
            duck_started_ms: 0,
            effective_alt: false,
            last_alt_nonsilent_ms: None,
            split_alpha: 0.0,
            nav_split_active: false,
            last_audio_ms: None,
        }
    }

    pub fn set_nav_gain_db(&mut self, gain_db: f32) {
        if !gain_db.is_finite() {
            return;
        }
        let clamped = gain_db.clamp(-24.0, 12.0);
        self.nav_gain_linear = 10f32.powf(clamped / 20.0);
    }

    pub fn on_stream_opened(&mut self, lane: MixerLane, now_ms: u64) -> MixerEdgeEvents {
        self.on_stream_opened_with_prefill(lane, None, now_ms)
    }

    /// Registers an opened audio stream on `lane`, optionally overriding the `Media` lane prefill
    /// threshold (e.g. `MAIN_HIGH_PREFILL_FRAMES` for `stream_type = 102`, `PREFILL_FRAMES` for
    /// `stream_type = 100`; `AltPrompt` and `Voice` always remain at 0 ms instant attack).
    pub fn on_stream_opened_with_prefill(
        &mut self,
        lane: MixerLane,
        media_prefill_frames: Option<usize>,
        now_ms: u64,
    ) -> MixerEdgeEvents {
        match lane {
            MixerLane::AltPrompt => {
                self.open_alt_streams += 1;
                self.alt_closed_at_ms = None;
            }
            MixerLane::Voice => self.open_voice_streams += 1,
            MixerLane::Media => {
                if let Some(pf) = media_prefill_frames {
                    self.media.set_prefill_frames(pf);
                }
            }
        }
        self.recompute_edges(now_ms)
    }

    pub fn on_stream_closed(&mut self, lane: MixerLane, now_ms: u64) -> MixerEdgeEvents {
        match lane {
            MixerLane::AltPrompt => {
                self.open_alt_streams = self.open_alt_streams.saturating_sub(1);
                if self.open_alt_streams == 0 && self.alt.is_empty() {
                    self.last_alt_pkt_ms = None;
                    self.alt_closed_at_ms = Some(now_ms);
                }
            }
            MixerLane::Voice => {
                self.open_voice_streams = self.open_voice_streams.saturating_sub(1);
            }
            MixerLane::Media => {}
        }
        self.recompute_edges(now_ms)
    }

    pub fn set_modes_preemption(&mut self, siri_or_call: bool, now_ms: u64) -> MixerEdgeEvents {
        self.modes_siri_or_call = siri_or_call;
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
        self.set_duck_ramp(target, duration_ms);
        if target < 0.99 {
            self.duck_active = true;
            self.duck_started_ms = now_ms;
            self.alt_closed_at_ms = None;
        } else {
            self.duck_active = false;
            self.alt_closed_at_ms = None;
        }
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
        self.set_duck_ramp(target, duration_ms);
        if target < 0.99 {
            self.duck_active = true;
            self.duck_started_ms = now_ms;
            self.alt_closed_at_ms = None;
        } else {
            self.duck_active = false;
            self.alt_closed_at_ms = None;
        }
        self.recompute_edges(now_ms)
    }

    fn set_duck_ramp(&mut self, target: f32, duration_ms: f64) {
        let safe_dur = if duration_ms.is_finite() {
            duration_ms
        } else {
            200.0
        };
        let dur_ms = safe_dur.clamp(10.0, 2_000.0) as f32;
        let frames = ((MIXER_RATE_HZ as f32) * dur_ms / 1000.0).max(1.0);
        self.duck_target = target;
        self.duck_step_per_frame = (target - self.duck_gain) / frames;
    }

    /// Clears all three lanes (used on full session reset).
    pub fn flush(&mut self) {
        self.media.clear();
        self.alt.clear();
        self.voice.clear();
    }

    /// Lane-isolated flush for RTSP `FLUSH` / `flushAudio` / `FLUSHBUFFERED`:
    /// clears `Media` without killing an active spoken navigation prompt or Siri/call stream
    /// (unless `Media` is already empty and `AltPrompt` is the sole open prompt stream).
    /// Returns `true` iff both `alt` and `voice` rings are empty so ALSA `DROP` won't pop them.
    pub fn flush_media(&mut self) -> bool {
        if !self.media.is_empty() || self.open_alt_streams == 0 {
            self.media.clear();
        } else {
            self.alt.clear();
        }
        self.alt.is_empty() && self.voice.is_empty()
    }

    pub fn reset_session(&mut self, now_ms: u64) -> MixerEdgeEvents {
        self.flush();
        self.media.set_prefill_frames(PREFILL_FRAMES);
        self.open_alt_streams = 0;
        self.open_voice_streams = 0;
        self.modes_siri_or_call = false;
        self.last_alt_pkt_ms = None;
        self.alt_closed_at_ms = None;
        self.duck_active = false;
        self.duck_gain = 1.0;
        self.duck_target = 1.0;
        self.duck_step_per_frame = 0.0;
        self.last_alt_nonsilent_ms = None;
        self.split_alpha = 0.0;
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
        self.last_audio_ms = Some(now_ms);
        match lane {
            MixerLane::Media => self.media.push_stereo(stereo_48k),
            MixerLane::AltPrompt => {
                self.alt.push_stereo(stereo_48k);
                self.alt.force_prime_if_nonempty();
                self.last_alt_pkt_ms = Some(now_ms);
                self.alt_closed_at_ms = None;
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
        self.nav_split_active
    }

    pub fn total_trim_count(&self) -> u64 {
        self.media.trim_count + self.alt.trim_count + self.voice.trim_count
    }

    pub fn has_pending_audio(&self) -> bool {
        !self.media.is_empty() || !self.alt.is_empty() || !self.voice.is_empty()
    }

    pub fn has_drainable_audio(&self) -> bool {
        self.media.is_drainable() || self.alt.is_drainable() || self.voice.is_drainable()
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
        if self.duck_active
            && self.open_alt_streams == 0
            && self.alt.is_empty()
            && let Some(t) = self.alt_closed_at_ms
        {
            consider(t.saturating_add(ALT_AUTO_UNDUCK_GRACE_MS));
        }
        if (self.open_alt_streams > 0 || !self.alt.is_empty())
            && let Some(t) = self.last_alt_pkt_ms
        {
            consider(t.saturating_add(ALT_STALL_WATCHDOG_MS).saturating_add(1));
        }
        if self.duck_active {
            consider(
                self.duck_started_ms
                    .saturating_add(DUCK_WATCHDOG_MS)
                    .saturating_add(1),
            );
        }
        if self.nav_split_active
            && let Some(t) = self.last_alt_nonsilent_ms
        {
            consider(t.saturating_add(NAV_SILENCE_HOLD_MS).saturating_add(1));
        }
        min_ms.map(|ms| Duration::from_millis(ms.min(250)))
    }

    pub fn recompute_edges(&mut self, now_ms: u64) -> MixerEdgeEvents {
        let mut events = MixerEdgeEvents::default();

        // Auto-unduck safety net: if an AltPrompt closed and drained cleanly but the nav app
        // (e.g. Waze / Google Maps) omitted `unduckAudio`, smoothly restore media after 500 ms.
        if self.duck_active
            && self.open_alt_streams == 0
            && self.alt.is_empty()
            && self
                .alt_closed_at_ms
                .is_some_and(|t| now_ms.saturating_sub(t) >= ALT_AUTO_UNDUCK_GRACE_MS)
        {
            self.duck_active = false;
            self.alt_closed_at_ms = None;
            self.set_duck_ramp(1.0, 200.0);
        }

        // 2.5 s AltAudio stall watchdog (keep live while buffered tail drains after TEARDOWN!)
        let alt_recent = self
            .last_alt_pkt_ms
            .is_some_and(|t| now_ms.saturating_sub(t) <= ALT_STALL_WATCHDOG_MS);
        let alt_has_source = self.open_alt_streams > 0 || !self.alt.is_empty();
        let live_alt_stream = alt_recent && alt_has_source;

        // 25.0 s duck watchdog
        if self.duck_active && now_ms.saturating_sub(self.duck_started_ms) > DUCK_WATCHDOG_MS {
            self.duck_active = false;
            self.alt_closed_at_ms = None;
            self.set_duck_ramp(1.0, 200.0);
        }

        let siri_or_call = self.open_voice_streams > 0 || self.modes_siri_or_call;
        let next_alt = !siri_or_call && (live_alt_stream || self.duck_active);
        if next_alt != self.effective_alt {
            self.effective_alt = next_alt;
            events.alt_audio_state = Some(next_alt);
        }

        // Bose L/R split active ONLY when live is_alt_prompt stream (or its draining tail) is
        // actively producing non-silent audio!
        let next_split = self.bose_nav_split
            && !siri_or_call
            && alt_has_source
            && self
                .last_alt_nonsilent_ms
                .is_some_and(|t| now_ms.saturating_sub(t) <= NAV_SILENCE_HOLD_MS);
        if next_split != self.nav_split_active {
            self.nav_split_active = next_split;
            events.nav_split_state = Some(next_split);
        }

        events
    }

    /// Mixes one period (`out_lr.len() / 2` stereo frames) at 48 kHz.
    /// Returns `(had_any_audio, edge_events)`.
    pub fn mix_period(&mut self, out_lr: &mut [i16], now_ms: u64) -> (bool, MixerEdgeEvents) {
        let frames = out_lr.len() / 2;
        let mut had_audio = false;
        let mut alt_had_nonsilent = false;

        let siri_or_call = self.open_voice_streams > 0 || self.modes_siri_or_call;
        let split_step = 1.0 / NAV_SPLIT_RAMP_FRAMES;

        for i in 0..frames {
            // Advance smooth media duck ramp
            if self.duck_step_per_frame != 0.0 {
                let next = self.duck_gain + self.duck_step_per_frame;
                if (self.duck_step_per_frame > 0.0 && next >= self.duck_target)
                    || (self.duck_step_per_frame < 0.0 && next <= self.duck_target)
                {
                    self.duck_gain = self.duck_target;
                    self.duck_step_per_frame = 0.0;
                } else {
                    self.duck_gain = next;
                }
            }

            let m = self.media.pop_frame();
            let a = self.alt.pop_frame();
            let v = self.voice.pop_frame();

            if m.is_some() || a.is_some() || v.is_some() {
                had_audio = true;
            }

            let (ml_raw, mr_raw) = m.unwrap_or((0, 0));
            let (al_raw, ar_raw) = a.unwrap_or((0, 0));
            let (vl_raw, vr_raw) = v.unwrap_or((0, 0));

            if al_raw.saturating_abs() >= NON_SILENT_PEAK_THRESHOLD
                || ar_raw.saturating_abs() >= NON_SILENT_PEAK_THRESHOLD
            {
                alt_had_nonsilent = true;
            }

            // Determine Bose L/R split target for this frame (including draining tail post-TEARDOWN!)
            let alt_has_source = self.open_alt_streams > 0 || !self.alt.is_empty() || a.is_some();
            let want_split = self.bose_nav_split
                && !siri_or_call
                && alt_has_source
                && (alt_had_nonsilent
                    || self
                        .last_alt_nonsilent_ms
                        .is_some_and(|t| now_ms.saturating_sub(t) <= NAV_SILENCE_HOLD_MS));
            if want_split {
                self.split_alpha = (self.split_alpha + split_step).min(1.0);
            } else {
                self.split_alpha = (self.split_alpha - split_step).max(0.0);
            }

            let m_l = f32::from(ml_raw) * self.duck_gain;
            let m_r = f32::from(mr_raw) * self.duck_gain;
            let n_l = f32::from(al_raw) * self.nav_gain_linear;
            let n_r = f32::from(ar_raw) * self.nav_gain_linear;
            let v_l = f32::from(vl_raw);
            let v_r = f32::from(vr_raw);

            let (out_l, out_r) = if self.bose_nav_split && !siri_or_call {
                // Bose L/R split: ALWAYS route spoken Nav strictly to Ch 0 LEFT with full
                // unattenuated attack (zero Ch 1 RIGHT bleed on frame 0!) and crossfade Media ONLY:
                // alpha=0 -> (m_l + nav_mono, m_r); alpha=1 -> (nav_mono, 0.5*(m_l + m_r)).
                let nav_mono = 0.5 * (n_l + n_r);
                let alpha = self.split_alpha;
                let l = m_l * (1.0 - alpha) + nav_mono + v_l;
                let r = (0.5 * alpha * m_l + (1.0 - 0.5 * alpha) * m_r) + v_r;
                (l, r)
            } else {
                // Pure stereo media + optional non-split alt + voice
                (m_l + n_l + v_l, m_r + n_r + v_r)
            };

            out_lr[i * 2] = out_l.round().clamp(-32768.0, 32767.0) as i16;
            out_lr[i * 2 + 1] = out_r.round().clamp(-32768.0, 32767.0) as i16;
        }

        if alt_had_nonsilent {
            self.last_alt_nonsilent_ms = Some(now_ms);
        }
        // Once a closed AltPrompt finishes draining its final buffered syllable, mark close time
        // so AltAudioState clears cleanly and the 500 ms auto-unduck grace timer starts.
        if self.open_alt_streams == 0
            && self.alt.is_empty()
            && self.alt_closed_at_ms.is_none()
            && self.last_alt_pkt_ms.is_some()
        {
            self.last_alt_pkt_ms = None;
            self.alt_closed_at_ms = Some(now_ms);
        }
        if had_audio {
            self.last_audio_ms = Some(now_ms);
        }
        let edges = self.recompute_edges(now_ms);
        (had_audio, edges)
    }
}

/// Callbacks emitted by the audio mixer on state edges and diagnostics.
pub trait MixerCallbacks: Send + Sync + 'static {
    fn on_alt_audio_state(&self, active: bool);
    fn on_nav_split_state(&self, active: bool);
    fn on_audio_error(&self, msg: &str);
    /// Fired once each time the lazy ALSA playback sink transitions from closed to open.
    fn on_alsa_opened(&self, _info: AlsaStreamInfo) {}
    /// Rate-limited (`5 s`) callback fired whenever ALSA playback recovers from XRUN (`EPIPE`/`ESTRPIPE`).
    fn on_alsa_xrun(&self, _delta: u32, _total: u32, _suppressed: u32) {}
}

/// Thread-safe handle to the shared 48 kHz stereo ALSA mixer engine.
#[derive(Clone)]
pub struct AudioMixerHandle {
    core: Arc<Mutex<MixerCore>>,
    wake: Arc<Condvar>,
    cb: Arc<dyn MixerCallbacks>,
    flush_pending: Arc<AtomicBool>,
    alsa_xruns: Arc<AtomicU32>,
}

impl AudioMixerHandle {
    pub fn spawn<S: StereoPlaybackSink + 'static>(
        bose_nav_split: bool,
        mut sink: S,
        cb: Arc<dyn MixerCallbacks>,
        stop: Arc<AtomicBool>,
    ) -> Self {
        let core = Arc::new(Mutex::new(MixerCore::new(bose_nav_split)));
        let wake = Arc::new(Condvar::new());
        let flush_pending = Arc::new(AtomicBool::new(false));
        let alsa_xruns = Arc::new(AtomicU32::new(0));

        let core_t = Arc::clone(&core);
        let wake_t = Arc::clone(&wake);
        let cb_t = Arc::clone(&cb);
        let flush_t = Arc::clone(&flush_pending);
        let xruns_t = Arc::clone(&alsa_xruns);

        if let Err(e) = thread::Builder::new()
            .name("cprx-alsa-mix".into())
            .spawn(move || {
                // Gently elevate audio mixer thread priority on Linux if permitted
                #[cfg(target_os = "linux")]
                unsafe {
                    libc::setpriority(libc::PRIO_PROCESS, 0, -15);
                }

                let mut period_buf = [0i16; PERIOD_FRAMES * 2];
                let mut open_err_logged = false;
                let mut was_open = sink.is_open();
                let mut last_xrun_log: Option<Instant> = None;
                let mut suppressed_xruns = 0u32;

                let mut drain_xruns = |sink_ref: &mut S| {
                    let delta = sink_ref.take_xrun_count();
                    if delta == 0 {
                        return;
                    }
                    let total = xruns_t
                        .fetch_add(delta, Ordering::Relaxed)
                        .saturating_add(delta);
                    let now_i = Instant::now();
                    if last_xrun_log
                        .is_none_or(|t| now_i.saturating_duration_since(t) >= XRUN_LOG_INTERVAL)
                    {
                        let suppressed = std::mem::take(&mut suppressed_xruns);
                        last_xrun_log = Some(now_i);
                        cb_t.on_alsa_xrun(delta, total, suppressed);
                    } else {
                        suppressed_xruns = suppressed_xruns.saturating_add(delta);
                    }
                };

                while !stop.load(Ordering::Acquire) {
                    let now = mono_ms();
                    if flush_t.swap(false, Ordering::AcqRel) {
                        let can_drop = core_t.lock().map(|mut c| c.flush_media()).unwrap_or(false);
                        if can_drop {
                            sink.drop_and_prepare();
                        }
                    }

                    let (had_audio, should_close, edges) = {
                        let Ok(mut c) = core_t.lock() else {
                            break;
                        };
                        let (had, ed) = c.mix_period(&mut period_buf, now);
                        let idle = c.should_close_idle(now);
                        (had, idle, ed)
                    };
                    dispatch_edges(&*cb_t, edges);

                    let mut park_idle = false;
                    if had_audio || sink.is_open() {
                        if should_close {
                            sink.close();
                            drain_xruns(&mut sink);
                            was_open = false;
                            open_err_logged = false;
                            park_idle = true;
                        } else if let Err(e) = sink.write_frames(&period_buf) {
                            if !open_err_logged {
                                cb_t.on_audio_error(&format!("ALSA playback error: {e}"));
                                open_err_logged = true;
                            }
                            sink.close();
                            drain_xruns(&mut sink);
                            was_open = false;
                            let backoff_start = Instant::now();
                            let backoff_dur = Duration::from_millis(25);
                            if let Ok(mut guard) = core_t.lock() {
                                while !stop.load(Ordering::Acquire) {
                                    let rem = backoff_dur.saturating_sub(backoff_start.elapsed());
                                    if rem.is_zero() {
                                        break;
                                    }
                                    let Ok((next_g, _)) = wake_t.wait_timeout(guard, rem) else {
                                        break;
                                    };
                                    guard = next_g;
                                }
                            }
                        } else {
                            open_err_logged = false;
                            let is_open_now = sink.is_open();
                            if !was_open
                                && is_open_now
                                && let Some(info) = sink.stream_info()
                            {
                                cb_t.on_alsa_opened(info);
                            }
                            was_open = is_open_now;
                            drain_xruns(&mut sink);
                        }
                    } else {
                        park_idle = true;
                    }

                    if park_idle
                        && let Ok(guard) = core_t.lock()
                        && !stop.load(Ordering::Acquire)
                        && !flush_t.load(Ordering::Acquire)
                        && !guard.has_drainable_audio()
                    {
                        let wait_dur = guard
                            .next_idle_wait(mono_ms())
                            .unwrap_or(Duration::from_millis(500));
                        let _ = wake_t.wait_timeout(guard, wait_dur);
                    }
                }
                sink.close();
                drain_xruns(&mut sink);
            })
        {
            cb.on_audio_error(&format!("spawn cprx-alsa-mix thread failed: {e}"));
        }

        Self {
            core,
            wake,
            cb,
            flush_pending,
            alsa_xruns,
        }
    }

    /// Wakes the idle mixer thread immediately (used during daemon shutdown).
    pub fn signal_wake(&self) {
        if let Ok(_guard) = self.core.lock() {
            self.wake.notify_all();
        }
    }

    pub fn push_pcm(&self, lane: MixerLane, stereo_48k: &[i16]) {
        if let Ok(mut c) = self.core.lock() {
            let edges = c.push_pcm(lane, stereo_48k, mono_ms());
            self.wake.notify_one();
            drop(c);
            dispatch_edges(&*self.cb, edges);
        }
    }

    pub fn on_stream_opened(&self, lane: MixerLane) {
        self.on_stream_opened_with_prefill(lane, None);
    }

    pub fn on_stream_opened_with_prefill(
        &self,
        lane: MixerLane,
        media_prefill_frames: Option<usize>,
    ) {
        if let Ok(mut c) = self.core.lock() {
            let edges = c.on_stream_opened_with_prefill(lane, media_prefill_frames, mono_ms());
            self.wake.notify_one();
            drop(c);
            dispatch_edges(&*self.cb, edges);
        }
    }

    pub fn on_stream_closed(&self, lane: MixerLane) {
        if let Ok(mut c) = self.core.lock() {
            let edges = c.on_stream_closed(lane, mono_ms());
            self.wake.notify_one();
            drop(c);
            dispatch_edges(&*self.cb, edges);
        }
    }

    pub fn set_modes_preemption(&self, siri_or_call: bool) {
        if let Ok(mut c) = self.core.lock() {
            let edges = c.set_modes_preemption(siri_or_call, mono_ms());
            self.wake.notify_one();
            drop(c);
            dispatch_edges(&*self.cb, edges);
        }
    }

    pub fn on_duck_audio(&self, volume_db: f64, duration_ms: f64) {
        if let Ok(mut c) = self.core.lock() {
            let edges = c.on_duck_audio(volume_db, duration_ms, mono_ms());
            self.wake.notify_one();
            drop(c);
            dispatch_edges(&*self.cb, edges);
        }
    }

    pub fn on_unduck_audio(&self, volume_db: f64, duration_ms: f64) {
        if let Ok(mut c) = self.core.lock() {
            let edges = c.on_unduck_audio(volume_db, duration_ms, mono_ms());
            self.wake.notify_one();
            drop(c);
            dispatch_edges(&*self.cb, edges);
        }
    }

    pub fn set_nav_gain_db(&self, gain_db: f32) {
        if let Ok(mut c) = self.core.lock() {
            c.set_nav_gain_db(gain_db);
        }
    }

    pub fn flush(&self) {
        self.flush_pending.store(true, Ordering::Release);
        self.signal_wake();
    }

    pub fn reset_session(&self) {
        if let Ok(mut c) = self.core.lock() {
            let edges = c.reset_session(mono_ms());
            self.flush_pending.store(true, Ordering::Release);
            self.wake.notify_one();
            drop(c);
            dispatch_edges(&*self.cb, edges);
        } else {
            self.flush_pending.store(true, Ordering::Release);
            self.signal_wake();
        }
    }

    pub fn trim_count(&self) -> u64 {
        self.core.lock().map(|c| c.total_trim_count()).unwrap_or(0)
    }

    /// Monotonic count of ALSA playback XRUN (`EPIPE`/`ESTRPIPE`) recoveries across daemon uptime.
    pub fn xrun_count(&self) -> u32 {
        self.alsa_xruns.load(Ordering::Relaxed)
    }
}

fn dispatch_edges(cb: &dyn MixerCallbacks, edges: MixerEdgeEvents) {
    if let Some(a) = edges.alt_audio_state {
        cb.on_alt_audio_state(a);
    }
    if let Some(s) = edges.nav_split_state {
        cb.on_nav_split_state(s);
    }
}

fn mono_ms() -> u64 {
    unsafe {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        if libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) == 0 && ts.tv_sec >= 0 {
            return (ts.tv_sec as u64)
                .saturating_mul(1_000)
                .saturating_add((ts.tv_nsec.max(0) as u64) / 1_000_000);
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alt_audio_classifier_covers_all_three_patterns_watchdogs_and_siri_preemption() {
        // Pattern 1: AltAudio 101
        assert!(classify_is_alt_prompt(101, false, "default"));
        // Pattern 2: MainAudio 100 alert
        assert!(classify_is_alt_prompt(100, false, "alert"));
        // Pattern 3: MainAudio 100 output-only default (Apple Maps when music paused!)
        assert!(classify_is_alt_prompt(100, false, "default"));
        // Must NOT match media, Siri duplex, or PhoneCall duplex
        assert!(!classify_is_alt_prompt(102, false, "media"));
        assert!(!classify_is_alt_prompt(100, false, "media"));
        assert!(!classify_is_alt_prompt(100, true, "speechRecognition"));
        assert!(!classify_is_alt_prompt(100, true, "telephony"));
        assert!(!classify_is_alt_prompt(100, true, "default"));

        let mut m = MixerCore::new(true);
        // Open AltPrompt and push packet at t=1000
        let _ = m.on_stream_opened(MixerLane::AltPrompt, 1_000);
        let e1 = m.push_pcm(MixerLane::AltPrompt, &[1000, 1000, 1000, 1000], 1_000);
        assert_eq!(e1.alt_audio_state, Some(true));

        // 2.5 s stall watchdog clears live_alt_stream at t=3600
        let e2 = m.recompute_edges(3_600);
        assert_eq!(e2.alt_audio_state, Some(false));

        // duckAudio (-14.0 dB = ~0.20 linear) triggers AltAudioState=true even without alt stream,
        // and 25 s watchdog clears it
        let e3 = m.on_duck_audio(-14.0, 200.0, 4_000);
        assert_eq!(e3.alt_audio_state, Some(true));
        // Still true at +20 s
        assert_eq!(m.recompute_edges(24_000).alt_audio_state, None);
        assert!(m.effective_alt());
        // Siri preemption suppresses AltAudioState to false immediately!
        let e4 = m.set_modes_preemption(true, 25_000);
        assert_eq!(e4.alt_audio_state, Some(false));
        let e5 = m.set_modes_preemption(false, 25_500);
        assert_eq!(e5.alt_audio_state, Some(true));
        // 25 s watchdog expires at 4_000 + 25_001 = 29_001
        let e6 = m.recompute_edges(29_001);
        assert_eq!(e6.alt_audio_state, Some(false));
    }

    #[test]
    fn bose_nav_split_routes_left_nav_right_media_mono_only_when_live_alt_active() {
        let mut m = MixerCore::new(true);
        let mut out = [0i16; PERIOD_FRAMES * 2];

        // Media only (stereo L=10000, R=-10000) + duck-only (-6.0206 dB = 0.50 linear, NO live alt stream!)
        // -> MUST stay pure stereo!
        let mut media_pcm = Vec::with_capacity(PREFILL_FRAMES * 4);
        for _ in 0..(PREFILL_FRAMES * 2) {
            media_pcm.push(10_000);
            media_pcm.push(-10_000);
        }
        m.push_pcm(MixerLane::Media, &media_pcm, 100);
        m.on_duck_audio(-6.0206, 10.0, 100);
        let (had, _) = m.mix_period(&mut out, 110);
        assert!(had);
        assert!(!m.nav_split_active());
        // Last frame of period: duck ramped to 0.5, pure stereo preserved (+5000, -5000)
        let last_l = out[(PERIOD_FRAMES - 1) * 2];
        let last_r = out[(PERIOD_FRAMES - 1) * 2 + 1];
        assert!((last_l - 5000).abs() <= 10, "expected +5000, got {last_l}");
        assert!((last_r + 5000).abs() <= 10, "expected -5000, got {last_r}");

        // Now open live AltPrompt with spoken nav = 8000 (mono) alongside stereo media
        // (L=10000, R=2000 -> ducked 0.5: L=5000, R=1000 -> mono=3000)
        m.on_stream_opened(MixerLane::AltPrompt, 200);
        let media2_frames = PREFILL_FRAMES + PERIOD_FRAMES * 4;
        let mut media2 = Vec::with_capacity(media2_frames * 2);
        for _ in 0..media2_frames {
            media2.push(10_000);
            media2.push(2_000);
        }
        let mut alt_pcm = Vec::with_capacity(PERIOD_FRAMES * 8);
        for _ in 0..(PERIOD_FRAMES * 4) {
            alt_pcm.push(8_000);
            alt_pcm.push(8_000);
        }
        m.flush();
        m.push_pcm(MixerLane::Media, &media2, 200);
        m.push_pcm(MixerLane::AltPrompt, &alt_pcm, 200);
        // Frame 0 (split_alpha ~= 0): full unattenuated nav attack on L (5000 + 8000 = 13000)
        // and ZERO nav bleed on R (pure R media = 1000)!
        let _ = m.mix_period(&mut out, 210);
        assert!(
            (out[0] - 13_000).abs() <= 20,
            "frame 0 must deliver full nav attack on L, got {}",
            out[0]
        );
        assert!(
            (out[1] - 1_000).abs() <= 20,
            "frame 0 must have zero nav bleed on R, got {}",
            out[1]
        );
        // Mix 2 more periods (total 30 ms > 20 ms ramp) so split_alpha reaches 1.0
        for step in 1..3 {
            let _ = m.mix_period(&mut out, 210 + step * 10);
        }
        assert!(m.nav_split_active());
        let split_l = out[(PERIOD_FRAMES - 1) * 2];
        let split_r = out[(PERIOD_FRAMES - 1) * 2 + 1];
        // Left = nav_mono (8000), Right = ducked media_mono (0.5 * (5000 + 1000) = 3000)
        assert!(
            (split_l - 8000).abs() <= 10,
            "expected nav L=8000, got {split_l}"
        );
        assert!(
            (split_r - 3000).abs() <= 10,
            "expected media mono R=3000, got {split_r}"
        );
    }

    #[test]
    fn duck_audio_decibels_alt_tail_teardown_and_auto_unduck() {
        assert_eq!(db_to_linear(-144.0), 0.0);
        assert_eq!(db_to_linear(-200.0), 0.0);
        assert!((db_to_linear(-14.0) - 0.1995).abs() < 0.002);
        assert!((db_to_linear(-6.0206) - 0.5).abs() < 0.002);
        assert_eq!(db_to_linear(0.0), 1.0);

        let mut m = MixerCore::new(true);
        let mut out = [0i16; PERIOD_FRAMES * 2];
        // Prime media (10000 stereo) and duck with real iOS -14.0 dB (must NOT mute to 0!)
        let media = vec![10_000i16; PERIOD_FRAMES * 20];
        m.push_pcm(MixerLane::Media, &media, 100);
        m.on_duck_audio(-14.0, 10.0, 100);
        let _ = m.mix_period(&mut out, 110);
        let ducked = out[(PERIOD_FRAMES - 1) * 2];
        assert!(
            (ducked - 1995).abs() <= 30,
            "-14 dB duck must yield ~1995 (not muted 0!), got {ducked}"
        );

        // Open AltPrompt, buffer 2 periods (20 ms), then immediately close stream (TEARDOWN!)
        m.on_stream_opened(MixerLane::AltPrompt, 200);
        let alt_tail = vec![6_000i16; PERIOD_FRAMES * 4]; // 2 periods
        m.push_pcm(MixerLane::AltPrompt, &alt_tail, 200);
        let e_close = m.on_stream_closed(MixerLane::AltPrompt, 205);
        // Tail still buffered -> AltAudioState MUST remain active!
        assert_eq!(e_close.alt_audio_state, None);
        assert!(m.effective_alt());

        // Period 1 of tail drains -> still has buffered tail, still split
        let _ = m.mix_period(&mut out, 210);
        assert!(m.nav_split_active());
        // Period 2 drains final syllable -> marks alt_closed_at_ms = 220
        let _ = m.mix_period(&mut out, 220);

        // Simulate missing `unduckAudio`: 400 ms later still ducked; at +500 ms (720 ms) auto-unducks!
        assert!(m.effective_alt());
        let e_auto = m.recompute_edges(720);
        assert_eq!(e_auto.alt_audio_state, Some(false));
        assert!(!m.effective_alt());

        // Partial unduck (-6.0206 dB) keeps duck_active=true; 0.0 dB clears it
        let e_part = m.on_unduck_audio(-6.0206, 10.0, 800);
        assert_eq!(e_part.alt_audio_state, Some(true));
        let e_full = m.on_unduck_audio(0.0, 10.0, 820);
        assert_eq!(e_full.alt_audio_state, Some(false));
    }

    #[test]
    fn flush_media_isolates_alt_and_voice_lanes_and_odd_slices() {
        let mut m = MixerCore::new(true);
        let media = vec![4000i16; PREFILL_FRAMES * 4];
        let alt = vec![6000i16; PERIOD_FRAMES * 4];
        let voice = vec![5000i16; PERIOD_FRAMES * 4];
        m.on_stream_opened(MixerLane::AltPrompt, 100);
        m.push_pcm(MixerLane::Media, &media, 100);
        m.push_pcm(MixerLane::AltPrompt, &alt, 100);
        m.push_pcm(MixerLane::Voice, &voice, 100);

        // FLUSH with active Alt + Voice clears Media ONLY and refuses ALSA DROP (returns false)
        assert!(!m.flush_media());
        assert!(m.media.is_empty());
        assert!(!m.alt.is_empty());
        assert!(!m.voice.is_empty());

        // When Alt & Voice are empty, flush_media clears Media and allows ALSA DROP (returns true)
        m.flush();
        m.on_stream_closed(MixerLane::AltPrompt, 110);
        m.push_pcm(MixerLane::Media, &media, 120);
        assert!(m.flush_media());
        assert!(m.media.is_empty());

        // Odd-length stereo slice must never desync L/R channel alignment
        let mut odd = vec![1000i16, -1000];
        odd.push(9999); // stray odd sample
        m.push_pcm(MixerLane::AltPrompt, &odd, 130);
        assert_eq!(m.alt.samples.len(), 2);
    }

    #[test]
    fn non_finite_duck_and_nav_gain_inputs_are_ignored() {
        let mut m = MixerCore::new(true);
        m.set_nav_gain_db(f32::NAN);
        m.set_nav_gain_db(f32::INFINITY);
        assert!(m.nav_gain_linear.is_finite());

        m.on_duck_audio(f64::NAN, f64::NAN, 100);
        m.on_unduck_audio(f64::NAN, f64::INFINITY, 200);
        let mut out = [0i16; PERIOD_FRAMES * 2];
        let media = vec![4000i16; PREFILL_FRAMES * 4];
        m.push_pcm(MixerLane::Media, &media, 200);
        let (had, _) = m.mix_period(&mut out, 210);
        assert!(had);
        assert_eq!(out[0], 4000);
    }

    #[test]
    fn mixer_condvar_wakes_immediately_on_pcm_push_and_tracks_watchdog_deadlines() {
        use std::sync::atomic::AtomicU32;
        use std::time::Instant;

        let mut core = MixerCore::new(false);
        assert_eq!(core.next_idle_wait(1_000), None);
        core.on_duck_audio(-14.0, 100.0, 1_000);
        assert!(core.next_idle_wait(1_050).is_some());

        struct CountingSink {
            writes: Arc<AtomicU32>,
            open: bool,
        }
        impl StereoPlaybackSink for CountingSink {
            fn ensure_open(&mut self) -> std::io::Result<()> {
                self.open = true;
                Ok(())
            }
            fn is_open(&self) -> bool {
                self.open
            }
            fn write_frames(&mut self, buf: &[i16]) -> std::io::Result<usize> {
                self.open = true;
                self.writes.fetch_add(1, Ordering::Release);
                Ok(buf.len() / 2)
            }
            fn delay_frames(&self) -> Option<isize> {
                Some(0)
            }
            fn drop_and_prepare(&mut self) {}
            fn close(&mut self) {
                self.open = false;
            }
        }
        struct NoopCb;
        impl MixerCallbacks for NoopCb {
            fn on_alt_audio_state(&self, _active: bool) {}
            fn on_nav_split_state(&self, _active: bool) {}
            fn on_audio_error(&self, _msg: &str) {}
        }

        let writes = Arc::new(AtomicU32::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let mixer = AudioMixerHandle::spawn(
            false,
            CountingSink {
                writes: Arc::clone(&writes),
                open: false,
            },
            Arc::new(NoopCb),
            Arc::clone(&stop),
        );

        // Let mixer enter Condvar idle wait (500 ms timeout)
        thread::sleep(Duration::from_millis(30));
        assert_eq!(writes.load(Ordering::Acquire), 0);

        // Push audio -> Condvar must wake well under 50 ms (vs 500 ms idle timeout)!
        let t0 = Instant::now();
        let pcm = vec![2000i16; PERIOD_FRAMES * 4];
        mixer.push_pcm(MixerLane::AltPrompt, &pcm);
        while writes.load(Ordering::Acquire) == 0 && t0.elapsed() < Duration::from_millis(250) {
            thread::sleep(Duration::from_millis(2));
        }
        assert!(
            writes.load(Ordering::Acquire) >= 1,
            "mixer failed to wake on Condvar"
        );
        assert!(
            t0.elapsed() < Duration::from_millis(100),
            "mixer took too long to wake: {:?}",
            t0.elapsed()
        );

        stop.store(true, Ordering::Release);
        mixer.signal_wake();
    }

    #[test]
    fn media_prefill_requires_50ms_while_alt_and_voice_attack_immediately() {
        assert_eq!(PREFILL_FRAMES, 2_400);
        let mut out = [0i16; PERIOD_FRAMES * 2];

        // Media stays unprimed below 2,400 frames (50 ms @ 48 kHz) and does not spin as drainable.
        let mut m = MixerCore::new(false);
        let below = vec![3_000i16; (PREFILL_FRAMES - 1) * 2];
        m.push_pcm(MixerLane::Media, &below, 100);
        assert!(m.has_pending_audio());
        assert!(!m.has_drainable_audio());
        let (had_before, _) = m.mix_period(&mut out, 110);
        assert!(!had_before);
        assert_eq!(out[0], 0);

        // 1 additional stereo frame reaches 2,400 frames -> primes and drains cleanly (FIFO).
        m.push_pcm(MixerLane::Media, &[3_000, -3_000], 120);
        assert!(m.has_drainable_audio());
        let (had_after, _) = m.mix_period(&mut out, 130);
        assert!(had_after);
        assert_eq!((out[0], out[1]), (3_000, 3_000));

        // AltPrompt bypasses Media prefill -> 0 ms instant attack on even 1 stereo frame!
        let mut m_alt = MixerCore::new(false);
        m_alt.on_stream_opened(MixerLane::AltPrompt, 100);
        m_alt.push_pcm(MixerLane::AltPrompt, &[4_200, 4_200], 100);
        assert!(m_alt.has_drainable_audio());
        let (had_alt, _) = m_alt.mix_period(&mut out, 110);
        assert!(had_alt);
        assert_eq!((out[0], out[1]), (4_200, 4_200));

        // Voice (Siri / phone call) also bypasses Media prefill -> 0 ms instant attack!
        let mut m_voice = MixerCore::new(false);
        m_voice.on_stream_opened(MixerLane::Voice, 100);
        m_voice.push_pcm(MixerLane::Voice, &[-2_500, -2_500], 100);
        assert!(m_voice.has_drainable_audio());
        let (had_voice, _) = m_voice.mix_period(&mut out, 110);
        assert!(had_voice);
        assert_eq!((out[0], out[1]), (-2_500, -2_500));
    }

    #[test]
    fn mixer_handle_logs_alsa_open_once_per_open_and_tracks_rate_limited_xruns() {
        struct XrunMockSink {
            open: bool,
            writes: Arc<AtomicU32>,
            pending_xruns: u32,
        }
        impl StereoPlaybackSink for XrunMockSink {
            fn ensure_open(&mut self) -> std::io::Result<()> {
                self.open = true;
                Ok(())
            }
            fn is_open(&self) -> bool {
                self.open
            }
            fn write_frames(&mut self, buf: &[i16]) -> std::io::Result<usize> {
                self.open = true;
                let n = self.writes.fetch_add(1, Ordering::AcqRel) + 1;
                if n == 1 {
                    self.pending_xruns += 2;
                } else if n == 2 {
                    self.pending_xruns += 3;
                }
                Ok(buf.len() / 2)
            }
            fn delay_frames(&self) -> Option<isize> {
                Some(0)
            }
            fn drop_and_prepare(&mut self) {}
            fn close(&mut self) {
                self.open = false;
            }
            fn stream_info(&self) -> Option<AlsaStreamInfo> {
                self.open.then(|| AlsaStreamInfo {
                    device: "hw:0,0".into(),
                    rate_hz: 48_000,
                    channels: 2,
                    period_frames: 480,
                    buffer_frames: 1_920,
                })
            }
            fn take_xrun_count(&mut self) -> u32 {
                std::mem::take(&mut self.pending_xruns)
            }
        }

        struct RecordingCb {
            opened: Mutex<Vec<AlsaStreamInfo>>,
            xrun_logs: Mutex<Vec<(u32, u32, u32)>>,
        }
        impl MixerCallbacks for RecordingCb {
            fn on_alt_audio_state(&self, _active: bool) {}
            fn on_nav_split_state(&self, _active: bool) {}
            fn on_audio_error(&self, _msg: &str) {}
            fn on_alsa_opened(&self, info: AlsaStreamInfo) {
                self.opened.lock().unwrap().push(info);
            }
            fn on_alsa_xrun(&self, delta: u32, total: u32, suppressed: u32) {
                self.xrun_logs
                    .lock()
                    .unwrap()
                    .push((delta, total, suppressed));
            }
        }

        let writes = Arc::new(AtomicU32::new(0));
        let cb = Arc::new(RecordingCb {
            opened: Mutex::new(Vec::new()),
            xrun_logs: Mutex::new(Vec::new()),
        });
        let stop = Arc::new(AtomicBool::new(false));
        let mixer = AudioMixerHandle::spawn(
            false,
            XrunMockSink {
                open: false,
                writes: Arc::clone(&writes),
                pending_xruns: 0,
            },
            Arc::clone(&cb) as Arc<dyn MixerCallbacks>,
            Arc::clone(&stop),
        );

        let pcm = vec![1_500i16; PERIOD_FRAMES * 6];
        mixer.push_pcm(MixerLane::AltPrompt, &pcm);

        let deadline = Instant::now() + Duration::from_millis(500);
        while (writes.load(Ordering::Acquire) < 3 || mixer.xrun_count() < 5)
            && Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(5));
        }

        assert!(writes.load(Ordering::Acquire) >= 3);
        assert_eq!(
            mixer.xrun_count(),
            5,
            "all XRUN recoveries across writes must be counted"
        );
        let opened = cb.opened.lock().unwrap();
        assert_eq!(
            opened.len(),
            1,
            "ALSA_PLAYBACK_OPEN must fire exactly once per open"
        );
        assert_eq!(opened[0].device, "hw:0,0");
        assert_eq!(opened[0].rate_hz, 48_000);
        assert_eq!(opened[0].period_frames, 480);
        assert_eq!(opened[0].buffer_frames, 1_920);
        let xlogs = cb.xrun_logs.lock().unwrap();
        assert_eq!(
            xlogs.as_slice(),
            &[(2, 2, 0)],
            "second XRUN burst within 5 s must be counted in xrun_count() but rate-limited in logs"
        );

        stop.store(true, Ordering::Release);
        mixer.signal_wake();
    }

    #[test]
    fn media_ring_absorbs_1000ms_main_high_burst_without_trims_and_prefills_100ms() {
        assert_eq!(MEDIA_MAX_RING_FRAMES, 72_000);
        assert_eq!(MAIN_HIGH_PREFILL_FRAMES, 4_800);
        assert_eq!(MAX_RING_FRAMES, 19_200);

        let mut m = MixerCore::new(false);
        let mut out = [0i16; PERIOD_FRAMES * 2];
        m.on_stream_opened_with_prefill(MixerLane::Media, Some(MAIN_HIGH_PREFILL_FRAMES), 100);

        // At 4,799 frames (< 100 ms), MainHighAudio stays unprimed.
        let below = vec![2_000i16; (MAIN_HIGH_PREFILL_FRAMES - 1) * 2];
        m.push_pcm(MixerLane::Media, &below, 100);
        assert!(!m.has_drainable_audio());
        let (had_before, _) = m.mix_period(&mut out, 110);
        assert!(!had_before);

        // Crossing 4,800 frames primes and drains cleanly.
        m.push_pcm(MixerLane::Media, &[2_000, -2_000], 120);
        assert!(m.has_drainable_audio());
        let (had_after, _) = m.mix_period(&mut out, 130);
        assert!(had_after);

        // Full 1,000 ms (48,000 frames) + 400 ms headroom burst (total <= 72,000) -> ZERO trims!
        m.flush();
        let burst_1000ms = vec![1_234i16; 48_000 * 2];
        m.push_pcm(MixerLane::Media, &burst_1000ms, 200);
        let burst_400ms = vec![5_678i16; 19_200 * 2];
        m.push_pcm(MixerLane::Media, &burst_400ms, 210);
        assert_eq!(
            m.total_trim_count(),
            0,
            "1,400 ms MainHighAudio burst must fit within 72,000-frame Media ring with 0 trims"
        );

        // Exceeding 72,000 frames trims oldest frames cleanly without growing unbounded.
        let overflow = vec![9_000i16; 8_000 * 2];
        m.push_pcm(MixerLane::Media, &overflow, 220);
        assert_eq!(m.total_trim_count(), 1);
        assert_eq!(m.media.samples.len(), MEDIA_MAX_RING_FRAMES * 2);

        // AltPrompt & Voice remain bounded at 19,200 frames (400 ms) and 0 ms prefill.
        let alt_over = vec![1_000i16; (MAX_RING_FRAMES + 100) * 2];
        m.push_pcm(MixerLane::AltPrompt, &alt_over, 230);
        assert_eq!(m.alt.samples.len(), MAX_RING_FRAMES * 2);
        assert!(m.alt.trim_count >= 1);
    }
}
