// SPDX-License-Identifier: GPL-3.0-or-later
//! Shared 48 kHz Stereo Real-Time Audio Mixer, `AltAudioState` Classifier, Media Ducking,
//! `SetNavGain`, and 20 ms Smooth Bose L/R Navigation Channel Split (`docs/WIRE_SPEC.md` §§11.2–11.3).

use crate::aec::AecRefRing;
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
/// Widened ring capacity for `Media` lane (`2,000 ms` @ 48 kHz, ~384 KiB) so `MainHighAudio`
/// (`stream_type = 102`, `JBL = 1000 ms`) `550 ms` prefill + `450 ms` bursts have `1,000 ms`
/// headroom with zero trims.
pub const MEDIA_MAX_RING_FRAMES: usize = 96_000;
/// 70 ms initial jitter prefill for `MainAudio (100)` PCM `Media` streams (`100 ms` target,
/// `±40 ms` deadband).
pub const PREFILL_FRAMES: usize = 3_360; // 70 ms @ 48 kHz
/// 550 ms initial jitter prefill for `MainHighAudio (102)` AAC-LC `Media` streams
/// (`JBL = 1000 ms`), absorbing iOS `420–450 ms` burst/quiet cycles with `>= 100 ms` margin.
pub const MAIN_HIGH_PREFILL_FRAMES: usize = 26_400; // 550 ms @ 48 kHz
/// 80 ms jitter prefill for `AltPrompt (101)` spoken nav/alerts (matching iOS negotiated `80 ms`
/// `latency_ms` so `50–80 ms` 2.4 GHz Wi-Fi jitter bursts never hitch spoken navigation).
pub const ALT_PREFILL_FRAMES: usize = 3_840; // 80 ms @ 48 kHz
/// Flush timeout for short `< 80 ms` `AltPrompt` alert chimes if no follow-up packet arrives
/// while the stream remains open (short chimes also flush immediately on stream close).
pub const ALT_SHORT_CHIME_FLUSH_MS: u64 = 80;
/// Steady-state target `Media` ring depth for `MainAudio (100)` PCM streams (`100 ms @ 48 kHz`).
pub const MEDIA_TARGET_FRAMES: usize = 4_800;
/// Steady-state target `Media` ring depth for `MainHighAudio (102)` AAC-LC streams (`600 ms @ 48 kHz`).
pub const MAIN_HIGH_TARGET_FRAMES: usize = 28_800;
/// Half-width of the zero-resampling deadband (`±40 ms` -> `60..140 ms`) for `MainAudio (100)`.
pub const MEDIA_DRIFT_DEADBAND_FRAMES: f64 = 1_920.0;
/// Half-width of the zero-resampling deadband (`±250 ms` -> `350..850 ms`) for `MainHighAudio (102)`
/// so `420 ms` sawtooth bursts stay bit-exact `1.0000x` (`drift_ppm = 0`).
pub const MAIN_HIGH_DRIFT_DEADBAND_FRAMES: f64 = 12_000.0;
/// Maximum inaudible micro-resampling rate nudge (`±1,000 ppm` = `±0.10%` ≈ `±1.7 cents`).
pub const MEDIA_DRIFT_MAX_PPM: f64 = 1_000.0;
/// Depth deviation beyond deadband (`100 ms`) that reaches full-scale `±1,000 ppm` (`10 ppm/ms`,
/// critically overdamped with `tau ≈ 5 s` EMA).
pub const MEDIA_DRIFT_FULL_SCALE_FRAMES: f64 = 4_800.0;
/// Slow EMA smoothing factor (`tau ≈ 5 s` at 10 ms period cadence) filtering 420 ms burst sawtooths
/// while tracking genuine multi-minute crystal drift smoothly.
pub const MEDIA_DEPTH_EMA_ALPHA: f64 = 0.002;
/// Linear gain threshold (`<= -40 dB`) below which `duckAudio` is treated as a deep/full mute
/// that must still be applied in software even when external hardware L/R split handles Ch 1 ducking.
pub const HARDWARE_SPLIT_MUTE_DUCK_THRESHOLD: f32 = 0.01;
/// Periodic `AUDIO_RING_STATS` telemetry cadence while a `Media` stream is open.
pub const RING_STATS_LOG_INTERVAL: Duration = Duration::from_secs(30);
/// Minimum interval between immediate `AUDIO_RING_STATS` alerts when underruns or trims increment.
pub const RING_STATS_ALERT_INTERVAL: Duration = Duration::from_secs(5);
pub const XRUN_LOG_INTERVAL: Duration = Duration::from_secs(5);
pub const ALT_STALL_WATCHDOG_MS: u64 = 2_500;
pub const ALT_AUTO_UNDUCK_GRACE_MS: u64 = 500;
pub const DUCK_WATCHDOG_MS: u64 = 25_000;
pub const IDLE_CLOSE_MS: u64 = 1_500;
pub const NAV_SPLIT_RAMP_FRAMES: f32 = 960.0; // 20 ms @ 48 kHz
/// `split_alpha` completion threshold before emitting `AltAudioState(true)` when L/R split is enabled.
pub const NAV_PRE_SPLIT_ALPHA_THRESHOLD: f32 = 0.99;
/// Safety ceiling (`<= 30 ms`) for completing pre-split before emitting `AltAudioState(true)` if
/// Media stops draining mid-ramp.
pub const NAV_PRE_SPLIT_TIMEOUT_MS: u64 = 30;
pub const NAV_SILENCE_HOLD_MS: u64 = 180;
pub const NON_SILENT_PEAK_THRESHOLD: i16 = 64;
/// Click-free linear fade-out ramp (`2 ms` = `96` frames @ 48 kHz) applied when a freshly
/// reopened `Media` stream (`0 -> 1`, e.g. `44.1 kHz <-> 48 kHz` track switch) clears a
/// draining prior-track tail and re-arms jitter prefill.
pub const MEDIA_DECLICK_FADE_FRAMES: u16 = 96;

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

/// Typed jitter-prefill and proportional clock-drift profile for a `Media` audio stream,
/// coupling `prefill_frames`, steady-state `target_frames`, and zero-resampling
/// `deadband_frames` so they can never silently drift out of lockstep.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MediaLaneProfile {
    /// Low-latency `MainAudio (100)` PCM stream (`70 ms` prefill, `100 ms` target, `±40 ms` deadband).
    MainLowLatency,
    /// High-latency `MainHighAudio (102)` AAC-LC buffered burst stream (`550 ms` prefill,
    /// `600 ms` target, `±250 ms` deadband absorbing `420–450 ms` sawtooth bursts at `0 ppm`).
    MainHighBurst,
}

impl MediaLaneProfile {
    /// Single-source mapping from AirPlay audio `stream_type` to its typed `Media` lane profile.
    #[inline]
    pub const fn for_stream_type(stream_type: u8) -> Self {
        if stream_type == 102 {
            Self::MainHighBurst
        } else {
            Self::MainLowLatency
        }
    }

    #[inline]
    pub const fn prefill_frames(self) -> usize {
        match self {
            Self::MainLowLatency => PREFILL_FRAMES,
            Self::MainHighBurst => MAIN_HIGH_PREFILL_FRAMES,
        }
    }

    #[inline]
    pub const fn target_frames(self) -> usize {
        match self {
            Self::MainLowLatency => MEDIA_TARGET_FRAMES,
            Self::MainHighBurst => MAIN_HIGH_TARGET_FRAMES,
        }
    }

    #[inline]
    pub const fn deadband_frames(self) -> f64 {
        match self {
            Self::MainLowLatency => MEDIA_DRIFT_DEADBAND_FRAMES,
            Self::MainHighBurst => MAIN_HIGH_DRIFT_DEADBAND_FRAMES,
        }
    }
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

    fn len_frames(&self) -> usize {
        self.samples.len() / 2
    }

    fn is_drainable(&self) -> bool {
        self.samples.len() >= 2 && (self.primed || self.samples.len() >= self.prefill_frames * 2)
    }
}

/// Phase-continuous fractional-step micro-resampler used exclusively on the `Media` lane to absorb
/// crystal clock drift (`±50..150 ppm`) and initial buffered bursts without zero-fill underruns or
/// hard trims. Passes samples through bit-exact when `ratio == 1.0` and `phase == 0.0`.
#[derive(Default)]
struct MediaDriftResampler {
    initialized: bool,
    prev: (i16, i16),
    next: Option<(i16, i16)>,
    phase: f64,
}

impl MediaDriftResampler {
    fn reset(&mut self) {
        self.initialized = false;
        self.prev = (0, 0);
        self.next = None;
        self.phase = 0.0;
    }

    fn has_next(&self) -> bool {
        self.next.is_some()
    }

    fn pop_frame(&mut self, ring: &mut LaneRing, ratio: f64) -> Option<(i16, i16)> {
        if !self.initialized {
            let first = ring.pop_frame()?;
            self.prev = first;
            self.next = None;
            self.phase = 0.0;
            self.initialized = true;
            return Some(first);
        }

        let step = ratio.clamp(0.995, 1.005);
        let next_phase = self.phase + step;
        let steps = next_phase.floor() as usize;
        let mut frac = next_phase - (steps as f64);
        if frac < 1e-9 {
            frac = 0.0;
        }

        for _ in 0..steps {
            if let Some(n) = self.next.take() {
                self.prev = n;
            } else if let Some(n) = ring.pop_frame() {
                self.prev = n;
            } else {
                self.reset();
                return None;
            }
        }

        if frac == 0.0 {
            self.phase = 0.0;
            return Some(self.prev);
        }

        if self.next.is_none() {
            match ring.pop_frame() {
                Some(n) => self.next = Some(n),
                None => {
                    if steps > 0 {
                        // `self.prev` is a newly popped final frame — deliver it once, then reset
                        // cleanly so the next call observes the empty ring without repeating it.
                        let last = self.prev;
                        self.reset();
                        return Some(last);
                    }
                    // `steps == 0` means `self.prev` was already emitted; ring is dry.
                    self.reset();
                    return None;
                }
            }
        }

        self.phase = frac;
        let (l0, r0) = self.prev;
        let (l1, r1) = self.next.unwrap();
        let f = frac as f32;
        let l = (f32::from(l0) + (f32::from(l1) - f32::from(l0)) * f)
            .round()
            .clamp(-32768.0, 32767.0) as i16;
        let r = (f32::from(r0) + (f32::from(r1) - f32::from(r0)) * f)
            .round()
            .clamp(-32768.0, 32767.0) as i16;
        Some((l, r))
    }
}

/// Snapshot of `Media` ring depth, proportional clock-drift tracking, underruns, trims, and
/// `AltPrompt` jitter-buffer headroom / mid-stream underrun telemetry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AudioRingStats {
    pub media_open: bool,
    pub alt_open: bool,
    pub media_ring_ms: u32,
    pub media_min_ms: u32,
    pub media_max_ms: u32,
    pub media_target_ms: u32,
    pub media_drift_ppm: i32,
    pub media_underruns: u32,
    pub media_trims: u32,
    pub alt_underruns: u32,
    pub alt_max_ms: u32,
}

#[inline]
fn frames_to_ms(frames: usize) -> u32 {
    ((frames as u64).saturating_mul(1_000) / u64::from(MIXER_RATE_HZ)) as u32
}

/// Core mixer state machine (pure deterministic logic, testable without threads or ALSA).
pub struct MixerCore {
    media: LaneRing,
    alt: LaneRing,
    voice: LaneRing,

    // Adaptive Media clock-drift control & underrun telemetry (never touches AltPrompt/Voice!)
    open_media_streams: u32,
    media_profile: MediaLaneProfile,
    media_resampler: MediaDriftResampler,
    media_depth_ema: f64,
    media_ema_init: bool,
    media_drift_ppm: i32,
    media_underruns: u32,
    media_win_min_frames: Option<usize>,
    media_win_max_frames: usize,
    last_media_sample: (i16, i16),
    media_fade_out_start: (i16, i16),
    media_fade_out_rem: u16,

    // AltPrompt jitter-buffer underrun, window high-water mark & short-chime flush state
    alt_underruns: u32,
    alt_win_max_frames: usize,
    alt_forced_flush: bool,

    bose_nav_split: bool,
    nav_gain_linear: f32,

    // Smooth media ducking ramp (`duck_target` tracks wire AirPlay target; `applied_duck_target`
    // reflects hardware-split polite-duck bypass when `bose_nav_split` handles Ch 1 ducking, with
    // `None` signaling recomputation on the next mixed period).
    duck_gain: f32,
    duck_target: f32,
    applied_duck_target: Option<f32>,
    duck_ramp_frames: f32,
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

    // External-amp L/R nav channel split (§11.3)
    split_hold: bool,
    pre_split_started_ms: Option<u64>,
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
        let default_profile = MediaLaneProfile::MainLowLatency;
        Self {
            media: LaneRing::new(MEDIA_MAX_RING_FRAMES, default_profile.prefill_frames()),
            alt: LaneRing::new(MAX_RING_FRAMES, ALT_PREFILL_FRAMES),
            voice: LaneRing::new(MAX_RING_FRAMES, 0),
            open_media_streams: 0,
            media_profile: default_profile,
            media_resampler: MediaDriftResampler::default(),
            media_depth_ema: 0.0,
            media_ema_init: false,
            media_drift_ppm: 0,
            media_underruns: 0,
            media_win_min_frames: None,
            media_win_max_frames: 0,
            last_media_sample: (0, 0),
            media_fade_out_start: (0, 0),
            media_fade_out_rem: 0,
            alt_underruns: 0,
            alt_win_max_frames: 0,
            alt_forced_flush: false,
            bose_nav_split,
            nav_gain_linear: 1.0,
            duck_gain: 1.0,
            duck_target: 1.0,
            applied_duck_target: Some(1.0),
            duck_ramp_frames: NAV_SPLIT_RAMP_FRAMES,
            duck_step_per_frame: 0.0,
            open_alt_streams: 0,
            open_voice_streams: 0,
            modes_siri_or_call: false,
            last_alt_pkt_ms: None,
            alt_closed_at_ms: None,
            duck_active: false,
            duck_started_ms: 0,
            effective_alt: false,
            split_hold: false,
            pre_split_started_ms: None,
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

    /// Dynamically enables/disables L/R navigation channel split and post-prompt hold.
    ///
    /// When `enabled && hold && !siri_or_call`, keeps `split_alpha` ramped to `1.0` (Ch 0 Left clear
    /// of Media, Media mono-summed on Ch 1 Right) even after `AltPrompt` finishes so a host can hold
    /// an external amplifier's Nav interrupt open (e.g. during a Volume HUD hold) without Music
    /// bleeding back onto Ch 0 Left.
    pub fn set_nav_split(&mut self, enabled: bool, hold: bool, now_ms: u64) -> MixerEdgeEvents {
        self.bose_nav_split = enabled;
        self.split_hold = enabled && hold;
        if !enabled {
            self.pre_split_started_ms = None;
        }
        self.recompute_edges(now_ms)
    }

    pub fn nav_split_config(&self) -> (bool, bool) {
        (self.bose_nav_split, self.split_hold)
    }

    pub fn split_alpha(&self) -> f32 {
        self.split_alpha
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
        match lane {
            MixerLane::AltPrompt => {
                self.open_alt_streams += 1;
                self.alt_closed_at_ms = None;
                self.alt_forced_flush = false;
            }
            MixerLane::Voice => self.open_voice_streams += 1,
            MixerLane::Media => {
                self.open_media_streams += 1;
                if let Some(profile) = media_profile {
                    self.media_profile = profile;
                    self.media.set_prefill_frames(profile.prefill_frames());
                }
                if self.open_media_streams == 1 {
                    // Fresh 0 -> 1 Media stream reopen (e.g. 44.1 kHz <-> 48 kHz track switch):
                    // clear any stale tail from the closed track, reset resampler phase, and
                    // re-arm prefill priming so the new track accumulates its full jitter cushion
                    // (`prefill_frames`) before ALSA begins draining. If the prior track was
                    // actively draining non-zero audio, emit a 2 ms click-free fade-out to zero.
                    let was_draining = self.media.primed || self.media_resampler.has_next();
                    self.media.clear();
                    self.media_resampler.reset();
                    if was_draining && self.last_media_sample != (0, 0) {
                        self.media_fade_out_start = self.last_media_sample;
                        self.media_fade_out_rem = MEDIA_DECLICK_FADE_FRAMES;
                    } else {
                        self.media_fade_out_rem = 0;
                    }
                    self.media_ema_init = false;
                    self.media_drift_ppm = 0;
                    self.media_win_min_frames = None;
                    self.media_win_max_frames = 0;
                }
            }
        }
        self.recompute_edges(now_ms)
    }

    pub fn media_profile(&self) -> MediaLaneProfile {
        self.media_profile
    }

    pub fn on_stream_closed(&mut self, lane: MixerLane, now_ms: u64) -> MixerEdgeEvents {
        match lane {
            MixerLane::AltPrompt => {
                self.open_alt_streams = self.open_alt_streams.saturating_sub(1);
                if self.open_alt_streams == 0 {
                    // Force-prime any short (< 80 ms) chime or final prompt syllable on close so
                    // it always plays out completely.
                    self.alt.force_prime_if_nonempty();
                    if self.alt.is_empty() {
                        self.last_alt_pkt_ms = None;
                        self.alt_closed_at_ms = Some(now_ms);
                    }
                }
            }
            MixerLane::Voice => {
                self.open_voice_streams = self.open_voice_streams.saturating_sub(1);
            }
            MixerLane::Media => {
                self.open_media_streams = self.open_media_streams.saturating_sub(1);
                if self.open_media_streams == 0 {
                    self.media_ema_init = false;
                    self.media_drift_ppm = 0;
                }
            }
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
        self.duck_ramp_frames = frames;
        // Signal `mix_period()` to recompute `duck_step_per_frame` against the updated duration
        // and active hardware-split polite-duck bypass state.
        self.applied_duck_target = None;
        self.duck_step_per_frame = (target - self.duck_gain) / frames;
    }

    /// Returns `true` when external hardware L/R channel split is actively handling polite Ch 1
    /// Media ducking (`duck_target > HARDWARE_SPLIT_MUTE_DUCK_THRESHOLD`, i.e. `> -40 dB`), so
    /// software Media ducking is bypassed to unity `1.0` to prevent double-ducking.
    #[inline]
    fn is_hw_split_bypass_active(&self, siri_or_call: bool, want_split: bool) -> bool {
        self.bose_nav_split
            && !siri_or_call
            && self.duck_active
            && (want_split || self.split_alpha > 0.0)
            && self.duck_target > HARDWARE_SPLIT_MUTE_DUCK_THRESHOLD
    }

    /// Public query matching `mix_period()`'s exact hardware-split polite-duck bypass predicate
    /// for unambiguous `CARPLAY_AUDIO_DUCK` telemetry.
    pub fn hw_split_bypass_active(&self, now_ms: u64) -> bool {
        let (siri_or_call, _effective_alt_raw, want_split) = self.compute_split_state(now_ms);
        self.is_hw_split_bypass_active(siri_or_call, want_split)
    }

    /// Clears all three lanes (used on full session reset).
    pub fn flush(&mut self) {
        self.media.clear();
        self.media_resampler.reset();
        self.last_media_sample = (0, 0);
        self.media_fade_out_rem = 0;
        self.media_ema_init = false;
        self.media_drift_ppm = 0;
        self.alt.clear();
        self.alt_forced_flush = false;
        self.voice.clear();
    }

    /// Lane-isolated flush for RTSP `FLUSH` / `flushAudio` / `FLUSHBUFFERED`:
    /// clears `Media` without killing an active spoken navigation prompt or Siri/call stream
    /// (unless `Media` is already empty and `AltPrompt` is the sole open prompt stream).
    /// Returns `true` iff both `alt` and `voice` rings are empty so ALSA `DROP` won't pop them.
    pub fn flush_media(&mut self) -> bool {
        if !self.media.is_empty() || self.media_resampler.has_next() || self.open_alt_streams == 0 {
            self.media.clear();
            self.media_resampler.reset();
            self.last_media_sample = (0, 0);
            self.media_fade_out_rem = 0;
            self.media_ema_init = false;
            self.media_drift_ppm = 0;
        } else {
            self.alt.clear();
            self.alt_forced_flush = false;
        }
        self.alt.is_empty() && self.voice.is_empty()
    }

    pub fn reset_session(&mut self, now_ms: u64) -> MixerEdgeEvents {
        self.flush();
        self.media_profile = MediaLaneProfile::MainLowLatency;
        self.media
            .set_prefill_frames(self.media_profile.prefill_frames());
        self.open_media_streams = 0;
        self.media_win_min_frames = None;
        self.media_win_max_frames = 0;
        self.alt_win_max_frames = 0;
        self.open_alt_streams = 0;
        self.open_voice_streams = 0;
        self.modes_siri_or_call = false;
        self.last_alt_pkt_ms = None;
        self.alt_closed_at_ms = None;
        self.duck_active = false;
        self.duck_gain = 1.0;
        self.duck_target = 1.0;
        self.applied_duck_target = Some(1.0);
        self.duck_ramp_frames = NAV_SPLIT_RAMP_FRAMES;
        self.duck_step_per_frame = 0.0;
        self.split_hold = false;
        self.pre_split_started_ms = None;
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
                // Accumulate `ALT_PREFILL_FRAMES` (80 ms) before draining so `50–80 ms` 2.4 GHz
                // wireless gaps mid-sentence never hitch spoken navigation; short < 80 ms chimes
                // flush via `on_stream_closed` or the 80 ms `ALT_SHORT_CHIME_FLUSH_MS` deadline.
                self.alt.push_stereo(stereo_48k);
                self.alt_win_max_frames = self.alt_win_max_frames.max(self.alt.len_frames());
                self.alt_forced_flush = false;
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

    pub fn media_underrun_count(&self) -> u32 {
        self.media_underruns
    }

    pub fn alt_underrun_count(&self) -> u32 {
        self.alt_underruns
    }

    pub fn media_drift_ppm(&self) -> i32 {
        self.media_drift_ppm
    }

    pub fn media_ring_frames(&self) -> usize {
        self.media.len_frames() + usize::from(self.media_resampler.has_next())
    }

    /// Non-destructive snapshot of current `Media` ring depth, drift ppm, underruns, trims, and
    /// `AltPrompt` jitter-buffer headroom / mid-stream underruns.
    pub fn ring_stats_snapshot(&self) -> AudioRingStats {
        let cur = self.media_ring_frames();
        let min_f = self.media_win_min_frames.unwrap_or(cur);
        let max_f = self.media_win_max_frames.max(cur);
        let alt_max_f = self.alt_win_max_frames.max(self.alt.len_frames());
        AudioRingStats {
            media_open: self.open_media_streams > 0,
            alt_open: self.open_alt_streams > 0,
            media_ring_ms: frames_to_ms(cur),
            media_min_ms: frames_to_ms(min_f),
            media_max_ms: frames_to_ms(max_f),
            media_target_ms: frames_to_ms(self.media_profile.target_frames()),
            media_drift_ppm: self.media_drift_ppm,
            media_underruns: self.media_underruns,
            media_trims: u32::try_from(self.media.trim_count).unwrap_or(u32::MAX),
            alt_underruns: self.alt_underruns,
            alt_max_ms: frames_to_ms(alt_max_f),
        }
    }

    /// Snapshots `Media`/`AltPrompt` ring telemetry and resets the per-window depth bounds.
    pub fn take_ring_stats_window(&mut self) -> AudioRingStats {
        let snap = self.ring_stats_snapshot();
        self.media_win_min_frames = None;
        self.media_win_max_frames = 0;
        self.alt_win_max_frames = 0;
        snap
    }

    pub fn has_pending_audio(&self) -> bool {
        !self.media.is_empty()
            || self.media_resampler.has_next()
            || self.media_fade_out_rem > 0
            || !self.alt.is_empty()
            || !self.voice.is_empty()
    }

    pub fn has_drainable_audio(&self) -> bool {
        self.media.is_drainable()
            || self.media_resampler.has_next()
            || self.media_fade_out_rem > 0
            || self.alt.is_drainable()
            || self.voice.is_drainable()
    }

    /// Computes proportional micro-resampling ratio (`1.0 ± 0.001`) for the active `Media` stream
    /// from its slow EMA-smoothed ring depth (`tau ≈ 5 s`) so crystal clock mismatch corrects
    /// smoothly while `MainHighAudio (102)` `420 ms` burst sawtooths stay bit-exact `1.0000x`
    /// inside the wide `±250 ms` deadband (`±40 ms` for `MainAudio (100)`).
    fn compute_media_drift_ratio(&mut self) -> f64 {
        if self.open_media_streams == 0
            || (!self.media.is_drainable() && !self.media_resampler.has_next())
        {
            self.media_drift_ppm = 0;
            return 1.0;
        }
        let depth = self.media_ring_frames();
        self.media_win_min_frames = Some(match self.media_win_min_frames {
            Some(prev) => prev.min(depth),
            None => depth,
        });
        self.media_win_max_frames = self.media_win_max_frames.max(depth);

        let depth_f = depth as f64;
        if !self.media_ema_init {
            self.media_depth_ema = depth_f;
            self.media_ema_init = true;
        } else {
            self.media_depth_ema += MEDIA_DEPTH_EMA_ALPHA * (depth_f - self.media_depth_ema);
        }

        let deadband = self.media_profile.deadband_frames();
        let err = self.media_depth_ema - (self.media_profile.target_frames() as f64);
        let ppm_f = if err > deadband {
            ((err - deadband) / MEDIA_DRIFT_FULL_SCALE_FRAMES * MEDIA_DRIFT_MAX_PPM)
                .min(MEDIA_DRIFT_MAX_PPM)
        } else if err < -deadband {
            ((err + deadband) / MEDIA_DRIFT_FULL_SCALE_FRAMES * MEDIA_DRIFT_MAX_PPM)
                .max(-MEDIA_DRIFT_MAX_PPM)
        } else {
            0.0
        };
        self.media_drift_ppm = ppm_f.round() as i32;
        1.0 + (ppm_f * 1e-6)
    }

    /// Force-primes a short `< 80 ms` `AltPrompt` alert chime if no follow-up packet has arrived
    /// within `ALT_SHORT_CHIME_FLUSH_MS` so short chimes play out completely even when the stream
    /// stays open.
    fn maybe_flush_short_alt_chime(&mut self, now_ms: u64) {
        if !self.alt.primed
            && !self.alt.is_empty()
            && self
                .last_alt_pkt_ms
                .is_some_and(|t| now_ms.saturating_sub(t) >= ALT_SHORT_CHIME_FLUSH_MS)
        {
            self.alt.force_prime_if_nonempty();
            self.alt_forced_flush = true;
        }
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
        if !self.alt.primed
            && !self.alt.is_empty()
            && let Some(t) = self.last_alt_pkt_ms
        {
            consider(t.saturating_add(ALT_SHORT_CHIME_FLUSH_MS));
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
        if let Some(t) = self.pre_split_started_ms {
            consider(t.saturating_add(NAV_PRE_SPLIT_TIMEOUT_MS));
        }
        min_ms.map(|ms| Duration::from_millis(ms.min(250)))
    }

    /// Computes `(siri_or_call, effective_alt_raw, want_split)` from current stream/duck/hold state.
    fn compute_split_state(&self, now_ms: u64) -> (bool, bool, bool) {
        let alt_recent = self
            .last_alt_pkt_ms
            .is_some_and(|t| now_ms.saturating_sub(t) <= ALT_STALL_WATCHDOG_MS);
        let alt_has_source = self.open_alt_streams > 0 || !self.alt.is_empty();
        let live_alt_stream = alt_recent && alt_has_source;
        let siri_or_call = self.open_voice_streams > 0 || self.modes_siri_or_call;
        let effective_alt_raw = !siri_or_call && (live_alt_stream || self.duck_active);
        let want_split =
            self.bose_nav_split && !siri_or_call && (effective_alt_raw || self.split_hold);
        (siri_or_call, effective_alt_raw, want_split)
    }

    pub fn recompute_edges(&mut self, now_ms: u64) -> MixerEdgeEvents {
        let mut events = MixerEdgeEvents::default();
        self.maybe_flush_short_alt_chime(now_ms);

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

        // 25.0 s duck watchdog
        if self.duck_active && now_ms.saturating_sub(self.duck_started_ms) > DUCK_WATCHDOG_MS {
            self.duck_active = false;
            self.alt_closed_at_ms = None;
            self.set_duck_ramp(1.0, 200.0);
        }

        let (siri_or_call, effective_alt_raw, want_split) = self.compute_split_state(now_ms);
        let media_draining = self.media.is_drainable()
            || self.media_resampler.has_next()
            || self.media_fade_out_rem > 0;

        // When no Media is currently draining through the mixer, Ch 0 Left already carries 0.000
        // Media signal, so split_alpha can track `want_split` immediately without a 20 ms stall
        // (and clears back to 0.0 when idle so subsequent music starts cleanly in pure stereo).
        if want_split && !media_draining && self.split_alpha < 1.0 {
            self.split_alpha = 1.0;
        } else if !want_split && !media_draining && self.alt.is_empty() && self.split_alpha > 0.0 {
            self.split_alpha = 0.0;
        }

        let next_alt = if !effective_alt_raw {
            self.pre_split_started_ms = None;
            false
        } else if !self.bose_nav_split || self.effective_alt {
            // Non-split mode or already active: emit immediately (100% unchanged behavior).
            self.pre_split_started_ms = None;
            true
        } else if self.split_alpha >= NAV_PRE_SPLIT_ALPHA_THRESHOLD {
            // Ch 0 Left is fully clear of Media -> safe to emit AltAudioState(true)!
            self.pre_split_started_ms = None;
            true
        } else {
            // Media is actively draining with split_alpha < 0.99: ramp split_alpha 0.0 -> 1.0 over
            // 20 ms FIRST, emitting AltAudioState(true) only once split_alpha >= 0.99 (or <= 30 ms
            // safety cap if Media stops draining mid-ramp).
            let started = *self.pre_split_started_ms.get_or_insert(now_ms);
            if now_ms.saturating_sub(started) >= NAV_PRE_SPLIT_TIMEOUT_MS {
                self.split_alpha = 1.0;
                self.pre_split_started_ms = None;
                true
            } else {
                false
            }
        };

        if next_alt != self.effective_alt {
            self.effective_alt = next_alt;
            events.alt_audio_state = Some(next_alt);
        }

        let next_split = want_split && !siri_or_call;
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

        self.maybe_flush_short_alt_chime(now_ms);
        if self.open_alt_streams > 0 || !self.alt.is_empty() {
            self.alt_win_max_frames = self.alt_win_max_frames.max(self.alt.len_frames());
        }
        let (siri_or_call, _effective_alt_raw, want_split) = self.compute_split_state(now_ms);
        let split_step = 1.0 / NAV_SPLIT_RAMP_FRAMES;
        let media_was_primed = self.media.primed || self.media_resampler.has_next();
        let alt_was_primed = self.alt.primed;
        let media_ratio = self.compute_media_drift_ratio();

        // When external hardware L/R channel split handles Ch 1 Media ducking, bypass polite
        // software ducks (`duck_target > 0.01`, i.e. > -40 dB such as -14 dB) so Music plays at
        // unity 1.0 on Ch 1 Right without double-ducking, while still honoring deep/full-mute
        // ducks (`<= -40 dB`, e.g. -144 dB) and leaving non-split vehicles 100% unchanged.
        let effective_duck_target = if self.is_hw_split_bypass_active(siri_or_call, want_split) {
            1.0
        } else {
            self.duck_target
        };
        if self
            .applied_duck_target
            .is_none_or(|prev| (effective_duck_target - prev).abs() > 1e-6)
        {
            let ramp_frames = if (effective_duck_target - self.duck_target).abs() <= 1e-6 {
                self.duck_ramp_frames.max(1.0)
            } else {
                NAV_SPLIT_RAMP_FRAMES
            };
            self.applied_duck_target = Some(effective_duck_target);
            self.duck_step_per_frame = (effective_duck_target - self.duck_gain) / ramp_frames;
        }

        for i in 0..frames {
            // Advance smooth media duck ramp toward `effective_duck_target`
            if self.duck_step_per_frame != 0.0 {
                let next = self.duck_gain + self.duck_step_per_frame;
                if (self.duck_step_per_frame > 0.0 && next >= effective_duck_target)
                    || (self.duck_step_per_frame < 0.0 && next <= effective_duck_target)
                {
                    self.duck_gain = effective_duck_target;
                    self.duck_step_per_frame = 0.0;
                } else {
                    self.duck_gain = next;
                }
            }

            let m = self.media_resampler.pop_frame(&mut self.media, media_ratio);
            let a = self.alt.pop_frame();
            let v = self.voice.pop_frame();

            let (ml_raw, mr_raw) = if let Some((l, r)) = m {
                self.media_fade_out_rem = 0;
                self.last_media_sample = (l, r);
                had_audio = true;
                (l, r)
            } else if self.media_fade_out_rem > 0 {
                self.media_fade_out_rem -= 1;
                let scale =
                    f32::from(self.media_fade_out_rem) / f32::from(MEDIA_DECLICK_FADE_FRAMES);
                let fl = (f32::from(self.media_fade_out_start.0) * scale)
                    .round()
                    .clamp(-32768.0, 32767.0) as i16;
                let fr = (f32::from(self.media_fade_out_start.1) * scale)
                    .round()
                    .clamp(-32768.0, 32767.0) as i16;
                self.last_media_sample = (fl, fr);
                had_audio = true;
                (fl, fr)
            } else {
                self.last_media_sample = (0, 0);
                (0, 0)
            };

            if a.is_some() || v.is_some() {
                had_audio = true;
            }

            let (al_raw, ar_raw) = a.unwrap_or((0, 0));
            let (vl_raw, vr_raw) = v.unwrap_or((0, 0));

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

            let (out_l, out_r) = if (self.bose_nav_split || self.split_alpha > 0.0) && !siri_or_call
            {
                // L/R channel split: route spoken Nav strictly to Ch 0 LEFT with full unattenuated
                // attack (zero Ch 1 RIGHT bleed on frame 0!) and crossfade Media ONLY:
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

        // Count one Media underrun episode whenever an open, primed Media stream drains completely.
        if self.open_media_streams > 0
            && media_was_primed
            && !self.media.primed
            && !self.media_resampler.has_next()
        {
            self.media_underruns = self.media_underruns.saturating_add(1);
            self.media_ema_init = false;
            self.media_drift_ppm = 0;
            self.media_win_min_frames = Some(0);
        }

        // Count one AltPrompt underrun episode whenever an open, primed AltPrompt stream starves
        // mid-prompt (ignoring intentional short-chime 80 ms flushes and clean close drains).
        if alt_was_primed && !self.alt.primed {
            if self.open_alt_streams > 0 && !self.alt_forced_flush {
                self.alt_underruns = self.alt_underruns.saturating_add(1);
            }
            self.alt_forced_flush = false;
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
    /// Rate-limited (`30 s` periodic while `Media` is open, or `5 s` on new underruns/trims)
    /// telemetry callback reporting `Media` ring depth, drift ppm, underruns, and trims.
    fn on_audio_ring_stats(&self, _stats: AudioRingStats) {}
}

/// Thread-safe handle to the shared 48 kHz stereo ALSA mixer engine.
#[derive(Clone)]
pub struct AudioMixerHandle {
    core: Arc<Mutex<MixerCore>>,
    wake: Arc<Condvar>,
    cb: Arc<dyn MixerCallbacks>,
    flush_pending: Arc<AtomicBool>,
    alsa_xruns: Arc<AtomicU32>,
    rt_sched_fifo: Arc<AtomicBool>,
    aec_ref: Arc<AecRefRing>,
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
        let rt_sched_fifo = Arc::new(AtomicBool::new(false));
        let aec_ref = Arc::new(AecRefRing::new());

        let core_t = Arc::clone(&core);
        let wake_t = Arc::clone(&wake);
        let cb_t = Arc::clone(&cb);
        let flush_t = Arc::clone(&flush_pending);
        let xruns_t = Arc::clone(&alsa_xruns);
        let rt_t = Arc::clone(&rt_sched_fifo);
        let aec_ref_t = Arc::clone(&aec_ref);

        if let Err(e) = thread::Builder::new()
            .name("cprx-alsa-mix".into())
            .spawn(move || {
                // Attempt real-time SCHED_FIFO (prio 50) on Linux for rock-solid 10 ms ALSA pacing;
                // cleanly fall back to nice -15 when CAP_SYS_NICE is unavailable.
                #[cfg(target_os = "linux")]
                unsafe {
                    let mut param: libc::sched_param = std::mem::zeroed();
                    param.sched_priority = 50;
                    if libc::pthread_setschedparam(libc::pthread_self(), libc::SCHED_FIFO, &param)
                        == 0
                    {
                        rt_t.store(true, Ordering::Release);
                    } else {
                        libc::setpriority(libc::PRIO_PROCESS, 0, -15);
                    }
                }
                #[cfg(not(target_os = "linux"))]
                let _ = &rt_t;

                let mut period_buf = [0i16; PERIOD_FRAMES * 2];
                let mut open_err_logged = false;
                let mut was_open = sink.is_open();
                let mut last_xrun_log: Option<Instant> = None;
                let mut suppressed_xruns = 0u32;
                let mut was_media_open = false;
                let mut last_ring_periodic: Option<Instant> = None;
                let mut last_ring_alert: Option<Instant> = None;
                let mut last_logged_underruns = 0u32;
                let mut last_logged_trims = 0u32;
                let mut last_logged_alt_underruns = 0u32;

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

                    let (had_audio, should_close, edges, ring_emit) = {
                        let Ok(mut c) = core_t.lock() else {
                            break;
                        };
                        let (had, ed) = c.mix_period(&mut period_buf, now);
                        let idle = c.should_close_idle(now);
                        let snap = c.ring_stats_snapshot();
                        let now_i = Instant::now();
                        let media_alert = snap.media_underruns > last_logged_underruns
                            || snap.media_trims > last_logged_trims;
                        let alt_alert = snap.alt_underruns > last_logged_alt_underruns;
                        let alert_due = (media_alert || alt_alert)
                            && last_ring_alert.is_none_or(|t| {
                                now_i.saturating_duration_since(t) >= RING_STATS_ALERT_INTERVAL
                            });
                        let periodic_due = if snap.media_open {
                            if !was_media_open {
                                was_media_open = true;
                                last_ring_periodic = Some(now_i);
                            }
                            last_ring_periodic.is_some_and(|t| {
                                now_i.saturating_duration_since(t) >= RING_STATS_LOG_INTERVAL
                            })
                        } else {
                            was_media_open = false;
                            false
                        };
                        let emit = if alert_due || periodic_due {
                            let win = c.take_ring_stats_window();
                            if snap.media_open {
                                last_ring_periodic = Some(now_i);
                            }
                            if alert_due {
                                last_ring_alert = Some(now_i);
                            }
                            last_logged_underruns = win.media_underruns;
                            last_logged_trims = win.media_trims;
                            last_logged_alt_underruns = win.alt_underruns;
                            Some(win)
                        } else {
                            None
                        };
                        (had, idle, ed, emit)
                    };
                    dispatch_edges(&*cb_t, edges);
                    if let Some(stats) = ring_emit {
                        cb_t.on_audio_ring_stats(stats);
                    }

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
                            aec_ref_t.push_stereo_48k_if_active(&period_buf);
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
            rt_sched_fifo,
            aec_ref,
        }
    }

    /// Returns the shared lock-free 48 kHz mono far-end playback reference ring used by
    /// duplex telephony AEC (zero overhead when no telephony stream is active).
    pub fn aec_ref_ring(&self) -> Arc<AecRefRing> {
        Arc::clone(&self.aec_ref)
    }

    /// Returns the achieved scheduling policy label for `cprx-alsa-mix` (`fifo:50` or `nice:-15`).
    pub fn sched_label(&self) -> &'static str {
        #[cfg(target_os = "linux")]
        {
            if self.rt_sched_fifo.load(Ordering::Acquire) {
                "fifo:50"
            } else {
                "nice:-15"
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = &self.rt_sched_fifo;
            "default"
        }
    }

    /// Returns a live snapshot of `Media` ring depth, drift ppm, underruns, trims, and
    /// `AltPrompt` mid-stream underruns.
    pub fn ring_stats(&self) -> AudioRingStats {
        self.core
            .lock()
            .map(|c| c.ring_stats_snapshot())
            .unwrap_or_default()
    }

    /// Monotonic count of `AltPrompt` mid-stream underrun episodes across daemon uptime.
    pub fn alt_underrun_count(&self) -> u32 {
        self.core
            .lock()
            .map(|c| c.alt_underrun_count())
            .unwrap_or(0)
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
        self.on_stream_opened_with_profile(lane, None);
    }

    pub fn on_stream_opened_with_profile(
        &self,
        lane: MixerLane,
        media_profile: Option<MediaLaneProfile>,
    ) {
        if let Ok(mut c) = self.core.lock() {
            let edges = c.on_stream_opened_with_profile(lane, media_profile, mono_ms());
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

    /// Applies an incoming AirPlay `duckAudio` command and returns whether external hardware L/R
    /// split is actively bypassing software ducking to unity `1.0` (`hw_split_bypass`).
    pub fn on_duck_audio(&self, volume_db: f64, duration_ms: f64) -> bool {
        if let Ok(mut c) = self.core.lock() {
            let now = mono_ms();
            let edges = c.on_duck_audio(volume_db, duration_ms, now);
            let hw_split_bypass = volume_db.is_finite() && c.hw_split_bypass_active(now);
            self.wake.notify_one();
            drop(c);
            dispatch_edges(&*self.cb, edges);
            hw_split_bypass
        } else {
            false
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

    pub fn set_nav_split(&self, enabled: bool, hold: bool) {
        if let Ok(mut c) = self.core.lock() {
            let edges = c.set_nav_split(enabled, hold, mono_ms());
            self.wake.notify_one();
            drop(c);
            dispatch_edges(&*self.cb, edges);
        }
    }

    pub fn nav_split_config(&self) -> (bool, bool) {
        self.core
            .lock()
            .map(|c| c.nav_split_config())
            .unwrap_or((false, false))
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
    fn nav_split_pre_splits_media_before_alt_audio_state_and_supports_dynamic_hold() {
        let mut out = [0i16; PERIOD_FRAMES * 2];

        // 1) Non-split vehicle (`bose_nav_split = false`): duck-only keeps pure stereo AND emits
        //    AltAudioState(true) immediately (100% unchanged legacy behavior).
        let mut m_plain = MixerCore::new(false);
        let mut stereo_media = Vec::with_capacity(PREFILL_FRAMES * 4);
        for _ in 0..(PREFILL_FRAMES * 2) {
            stereo_media.push(10_000);
            stereo_media.push(-10_000);
        }
        m_plain.push_pcm(MixerLane::Media, &stereo_media, 100);
        let e_plain = m_plain.on_duck_audio(-6.0206, 10.0, 100);
        assert_eq!(e_plain.alt_audio_state, Some(true));
        let (had, _) = m_plain.mix_period(&mut out, 110);
        assert!(had);
        assert!(!m_plain.nav_split_active());
        let last_l = out[(PERIOD_FRAMES - 1) * 2];
        let last_r = out[(PERIOD_FRAMES - 1) * 2 + 1];
        assert!((last_l - 5000).abs() <= 10, "expected +5000, got {last_l}");
        assert!((last_r + 5000).abs() <= 10, "expected -5000, got {last_r}");

        // 2) Dynamic `SetNavSplit(enabled=true, hold=false)` with active stereo Media:
        //    `duckAudio` MUST ramp `split_alpha` 0.0 -> 1.0 over 20 ms FIRST, keeping
        //    `AltAudioState` false until Ch 0 Left has 0.000 Media signal!
        let mut m = MixerCore::new(false);
        let _ = m.set_nav_split(true, false, 100);
        assert_eq!(m.nav_split_config(), (true, false));
        let media2_frames = PREFILL_FRAMES + PERIOD_FRAMES * 12;
        let mut media2 = Vec::with_capacity(media2_frames * 2);
        for _ in 0..media2_frames {
            media2.push(10_000);
            media2.push(2_000);
        }
        m.push_pcm(MixerLane::Media, &media2, 100);
        let e_duck = m.on_duck_audio(-6.0206, 10.0, 100);
        assert_eq!(
            e_duck.alt_audio_state, None,
            "AltAudioState(true) must wait for 20 ms pre-split while Media is draining"
        );
        assert!(!m.effective_alt());
        assert!(m.nav_split_active());

        // Period 1 (+10 ms): split_alpha reaches 0.5 -> AltAudioState still held false!
        let (_, e_p1) = m.mix_period(&mut out, 110);
        assert_eq!(e_p1.alt_audio_state, None);
        assert!(!m.effective_alt());
        assert!((m.split_alpha() - 0.5).abs() < 0.02);

        // Period 2 (+20 ms): split_alpha reaches 1.0 -> Ch 0 Left has 0 Media AND AltAudioState(true) fires!
        let (_, e_p2) = m.mix_period(&mut out, 120);
        assert_eq!(
            e_p2.alt_audio_state,
            Some(true),
            "AltAudioState(true) must emit once 20 ms pre-split completes"
        );
        assert!(m.effective_alt());
        assert!((m.split_alpha() - 1.0).abs() < 0.001);
        assert_eq!(
            out[(PERIOD_FRAMES - 1) * 2],
            0,
            "Ch 0 Left must have exact 0.000 Media signal before AltAudioState(true) fires"
        );
        let r_mono = out[(PERIOD_FRAMES - 1) * 2 + 1];
        // Hardware split active (`bose_nav_split = true`, polite -6 dB duck > -40 dB):
        // external amp applies hardware duck on Ch 1, so Ch 1 Right carries unity mono Media
        // (`(10_000 + 2_000) / 2 = 6_000`, zero double-ducking!).
        assert!(
            (r_mono - 6000).abs() <= 10,
            "expected unity mono R=6000 under hardware split, got {r_mono}"
        );

        // 3) Spoken AltPrompt arrives while pre-split is already at 1.0 -> once 80 ms jitter
        //    prefill accumulates, pure Nav on Ch 0 Left and unity mono Media on Ch 1 Right!
        m.on_stream_opened(MixerLane::AltPrompt, 125);
        let alt_pcm = vec![8_000i16; ALT_PREFILL_FRAMES * 2];
        m.push_pcm(MixerLane::AltPrompt, &alt_pcm, 125);
        let _ = m.mix_period(&mut out, 130);
        assert!(
            (out[0] - 8_000).abs() <= 10,
            "Ch 0 Left = pure Nav (8000), got {}",
            out[0]
        );
        assert!(
            (out[1] - 6_000).abs() <= 10,
            "Ch 1 Right = unity Media mono (6000), got {}",
            out[1]
        );

        // 4) Host sets `hold=true` for post-prompt Volume HUD hold before prompt/duck ends:
        //    drain remaining buffered AltPrompt tail cleanly (7 periods left of 80 ms), then
        //    AltAudioState drops to false, YET split_alpha stays 1.0 so Ch 0 Left stays 0!
        let _ = m.set_nav_split(true, true, 135);
        let _ = m.on_stream_closed(MixerLane::AltPrompt, 135);
        let _ = m.on_unduck_audio(0.0, 10.0, 135);
        let mut saw_alt_false = false;
        for step in 0..9u64 {
            let (_, ed) = m.mix_period(&mut out, 140 + step * 10);
            if ed.alt_audio_state == Some(false) {
                saw_alt_false = true;
            }
        }
        assert!(
            saw_alt_false,
            "AltAudioState must drop to false once AltPrompt tail drains"
        );
        assert!(!m.effective_alt());
        assert_eq!(
            m.alt_underrun_count(),
            0,
            "clean AltPrompt close must record 0 alt_underruns"
        );
        assert!(
            m.nav_split_active(),
            "hold=true must keep nav_split_active=true post-prompt"
        );
        assert_eq!(
            out[(PERIOD_FRAMES - 1) * 2],
            0,
            "hold=true must keep Music strictly off Ch 0 Left post-prompt"
        );
        // Unducked L=10000, R=2000 -> mono_sum = 6000 on Ch 1 Right
        assert!(
            (out[(PERIOD_FRAMES - 1) * 2 + 1] - 6000).abs() <= 10,
            "hold=true must keep full unducked mono Media on Ch 1 Right, got {}",
            out[(PERIOD_FRAMES - 1) * 2 + 1]
        );

        // 5) Host releases `hold=false` -> split_alpha smoothly ramps 1.0 -> 0.0 over 20 ms,
        //    restoring pure stereo (L=10000, R=2000)!
        let e_rel = m.set_nav_split(true, false, 230);
        assert_eq!(e_rel.nav_split_state, Some(false));
        let _ = m.mix_period(&mut out, 240);
        assert!((m.split_alpha() - 0.5).abs() < 0.02);
        let _ = m.mix_period(&mut out, 250);
        assert!(m.split_alpha() <= 0.001);
        assert!((out[(PERIOD_FRAMES - 1) * 2] - 10_000).abs() <= 10);
        assert!((out[(PERIOD_FRAMES - 1) * 2 + 1] - 2_000).abs() <= 10);

        // 6) Idle/paused Media with `bose_nav_split = true`: Ch 0 is already silent, so
        //    `AltAudioState(true)` fires immediately (0 ms delay, zero pre-split wait!).
        let mut m_idle = MixerCore::new(true);
        let e_idle = m_idle.on_duck_audio(-14.0, 200.0, 500);
        assert_eq!(
            e_idle.alt_audio_state,
            Some(true),
            "idle Media must emit AltAudioState(true) immediately"
        );
        assert!((m_idle.split_alpha() - 1.0).abs() < 0.001);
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
        // Prime media (10000 stereo) and duck with real iOS -14.0 dB: under bose_nav_split=true,
        // hardware split keeps Ch 1 Right at unity (10000, single external-amp duck!) while Ch 0
        // Left pre-splits cleanly to 0 over 20 ms before emitting AltAudioState(true).
        let media = vec![10_000i16; (PREFILL_FRAMES + PERIOD_FRAMES * 20) * 2];
        m.push_pcm(MixerLane::Media, &media, 100);
        m.on_duck_audio(-14.0, 10.0, 100);
        let _ = m.mix_period(&mut out, 110);
        let _ = m.mix_period(&mut out, 120);
        let split_r = out[(PERIOD_FRAMES - 1) * 2 + 1];
        assert!(
            (split_r - 10_000).abs() <= 30,
            "hardware-split polite -14 dB duck must hold unity ~10000 on Ch 1 Right, got {split_r}"
        );
        assert_eq!(out[(PERIOD_FRAMES - 1) * 2], 0);
        assert!(m.effective_alt());

        // Open AltPrompt, buffer 2 periods (20 ms < 40 ms prefill), then immediately close stream:
        // on_stream_closed force-primes the short 20 ms tail so it plays out completely with 0 underruns!
        m.on_stream_opened(MixerLane::AltPrompt, 200);
        let alt_tail = vec![6_000i16; PERIOD_FRAMES * 4]; // 2 periods
        m.push_pcm(MixerLane::AltPrompt, &alt_tail, 200);
        assert!(
            !m.alt.primed,
            "20 ms AltPrompt must remain unprimed before close"
        );
        let e_close = m.on_stream_closed(MixerLane::AltPrompt, 205);
        assert!(
            m.alt.primed,
            "on_stream_closed must force-prime short AltPrompt tail"
        );
        // Tail still buffered -> AltAudioState MUST remain active!
        assert_eq!(e_close.alt_audio_state, None);
        assert!(m.effective_alt());

        // Period 1 of tail drains -> still has buffered tail, still split
        let _ = m.mix_period(&mut out, 210);
        assert!(m.nav_split_active());
        assert_eq!(out[0], 6_000);
        // Period 2 drains final syllable -> marks alt_closed_at_ms = 220
        let _ = m.mix_period(&mut out, 220);
        assert_eq!(m.alt_underrun_count(), 0);

        // Simulate missing `unduckAudio`: 400 ms later still ducked; at +500 ms (720 ms) auto-unducks!
        assert!(m.effective_alt());
        let e_auto = m.recompute_edges(720);
        assert_eq!(e_auto.alt_audio_state, Some(false));
        assert!(!m.effective_alt());
        // Let split_alpha ramp cleanly back to 0.0 (stereo) over 20 ms before testing partial unduck.
        let _ = m.mix_period(&mut out, 730);
        let _ = m.mix_period(&mut out, 740);
        assert!(m.split_alpha() <= 0.001);

        // Partial unduck (-6.0206 dB) while Media is draining pre-splits over 20 ms then emits
        // AltAudioState(true); 0.0 dB clears it immediately!
        let e_part = m.on_unduck_audio(-6.0206, 10.0, 800);
        assert_eq!(e_part.alt_audio_state, None);
        let _ = m.mix_period(&mut out, 810);
        let (_, e_part_done) = m.mix_period(&mut out, 820);
        assert_eq!(e_part_done.alt_audio_state, Some(true));
        let e_full = m.on_unduck_audio(0.0, 10.0, 830);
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

        // Push 80 ms prefill audio -> Condvar must wake well under 50 ms (vs 500 ms idle timeout)!
        let t0 = Instant::now();
        let pcm = vec![2000i16; ALT_PREFILL_FRAMES * 2];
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
    fn lane_prefill_thresholds_media_70ms_alt_80ms_and_voice_immediate() {
        assert_eq!(PREFILL_FRAMES, 3_360);
        assert_eq!(ALT_PREFILL_FRAMES, 3_840);
        assert_eq!(ALT_SHORT_CHIME_FLUSH_MS, 80);
        assert_eq!(
            MediaLaneProfile::for_stream_type(102),
            MediaLaneProfile::MainHighBurst
        );
        assert_eq!(
            MediaLaneProfile::for_stream_type(100),
            MediaLaneProfile::MainLowLatency
        );
        let mut out = [0i16; PERIOD_FRAMES * 2];

        // MainAudio (100) Media stays unprimed below 3,360 frames (70 ms @ 48 kHz).
        let mut m = MixerCore::new(false);
        let below = vec![3_000i16; (PREFILL_FRAMES - 1) * 2];
        m.push_pcm(MixerLane::Media, &below, 100);
        assert!(m.has_pending_audio());
        assert!(!m.has_drainable_audio());
        let (had_before, _) = m.mix_period(&mut out, 110);
        assert!(!had_before);
        assert_eq!(out[0], 0);

        // 1 additional stereo frame reaches 3,360 frames -> primes and drains cleanly (FIFO).
        m.push_pcm(MixerLane::Media, &[3_000, -3_000], 120);
        assert!(m.has_drainable_audio());
        let (had_after, _) = m.mix_period(&mut out, 130);
        assert!(had_after);
        assert_eq!((out[0], out[1]), (3_000, 3_000));

        // AltPrompt accumulates 80 ms (3,840 frames) jitter prefill before priming!
        let mut m_alt = MixerCore::new(false);
        m_alt.on_stream_opened(MixerLane::AltPrompt, 100);
        let alt_below = vec![4_200i16; (ALT_PREFILL_FRAMES - 1) * 2];
        m_alt.push_pcm(MixerLane::AltPrompt, &alt_below, 100);
        assert!(m_alt.has_pending_audio());
        assert!(!m_alt.has_drainable_audio());
        let (had_alt_before, _) = m_alt.mix_period(&mut out, 110);
        assert!(!had_alt_before);
        m_alt.push_pcm(MixerLane::AltPrompt, &[4_200, 4_200], 120);
        assert!(m_alt.has_drainable_audio());
        let (had_alt, _) = m_alt.mix_period(&mut out, 130);
        assert!(had_alt);
        assert_eq!((out[0], out[1]), (4_200, 4_200));

        // Voice (Siri / phone call) stays 0 ms instant attack on even 1 stereo frame!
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

        let pcm = vec![1_500i16; ALT_PREFILL_FRAMES * 2];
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
    fn media_ring_absorbs_2000ms_main_high_burst_without_trims_and_prefills_550ms() {
        assert_eq!(MEDIA_MAX_RING_FRAMES, 96_000);
        assert_eq!(MAIN_HIGH_PREFILL_FRAMES, 26_400);
        assert_eq!(MAIN_HIGH_TARGET_FRAMES, 28_800);
        assert_eq!(MAIN_HIGH_DRIFT_DEADBAND_FRAMES, 12_000.0);
        assert_eq!(MAX_RING_FRAMES, 19_200);

        assert_eq!(
            MediaLaneProfile::MainLowLatency.prefill_frames(),
            PREFILL_FRAMES
        );
        assert_eq!(
            MediaLaneProfile::MainLowLatency.target_frames(),
            MEDIA_TARGET_FRAMES
        );
        assert_eq!(
            MediaLaneProfile::MainLowLatency.deadband_frames(),
            MEDIA_DRIFT_DEADBAND_FRAMES
        );
        assert_eq!(
            MediaLaneProfile::MainHighBurst.prefill_frames(),
            MAIN_HIGH_PREFILL_FRAMES
        );
        assert_eq!(
            MediaLaneProfile::MainHighBurst.target_frames(),
            MAIN_HIGH_TARGET_FRAMES
        );
        assert_eq!(
            MediaLaneProfile::MainHighBurst.deadband_frames(),
            MAIN_HIGH_DRIFT_DEADBAND_FRAMES
        );

        let mut m = MixerCore::new(false);
        assert_eq!(m.media_profile(), MediaLaneProfile::MainLowLatency);
        let mut out = [0i16; PERIOD_FRAMES * 2];
        m.on_stream_opened_with_profile(
            MixerLane::Media,
            Some(MediaLaneProfile::MainHighBurst),
            100,
        );
        assert_eq!(m.media_profile(), MediaLaneProfile::MainHighBurst);

        // At 26,399 frames (< 550 ms), MainHighAudio stays unprimed.
        let below = vec![2_000i16; (MAIN_HIGH_PREFILL_FRAMES - 1) * 2];
        m.push_pcm(MixerLane::Media, &below, 100);
        assert!(!m.has_drainable_audio());
        let (had_before, _) = m.mix_period(&mut out, 110);
        assert!(!had_before);

        // Crossing 26,400 frames (550 ms) primes and drains cleanly.
        m.push_pcm(MixerLane::Media, &[2_000, -2_000], 120);
        assert!(m.has_drainable_audio());
        let (had_after, _) = m.mix_period(&mut out, 130);
        assert!(had_after);

        // Full 1,000 ms (48,000 frames) + 900 ms headroom burst (total 1,900 ms <= 2,000 ms) -> ZERO trims!
        m.flush();
        let burst_1000ms = vec![1_234i16; 48_000 * 2];
        m.push_pcm(MixerLane::Media, &burst_1000ms, 200);
        let burst_900ms = vec![5_678i16; 43_200 * 2];
        m.push_pcm(MixerLane::Media, &burst_900ms, 210);
        assert_eq!(
            m.total_trim_count(),
            0,
            "1,900 ms MainHighAudio burst must fit within 96,000-frame Media ring with 0 trims"
        );

        // Exceeding 96,000 frames trims oldest frames cleanly without growing unbounded.
        let overflow = vec![9_000i16; 8_000 * 2];
        m.push_pcm(MixerLane::Media, &overflow, 220);
        assert_eq!(m.total_trim_count(), 1);
        assert_eq!(m.media.samples.len(), MEDIA_MAX_RING_FRAMES * 2);

        // AltPrompt & Voice remain bounded at 19,200 frames (400 ms).
        let alt_over = vec![1_000i16; (MAX_RING_FRAMES + 100) * 2];
        m.push_pcm(MixerLane::AltPrompt, &alt_over, 230);
        assert_eq!(m.alt.samples.len(), MAX_RING_FRAMES * 2);
        assert!(m.alt.trim_count >= 1);
    }

    #[test]
    fn main_high_420ms_burst_sawtooth_120s_has_zero_underruns_trims_and_drift() {
        // Exact real-car iOS MainHighAudio (102) burst cadence: ~420 ms burst followed by ~420 ms
        // quiet gap over 120 simulated seconds (12,000 × 10 ms periods). Test BOTH:
        // 1) Instantaneous 420.0 ms volleys (20,160 frames every 42 × 10 ms periods), and
        // 2) Realistic packetized 44.1 kHz 1024-spf AAC-LC volleys (18 packets = 18,432 @ 44.1 kHz
        //    ≈ 20,062.04 frames @ 48 kHz = 417.96 ms, delivered as 18 chunks of ~1,115 frames!).
        for &(burst_ms, chunks_per_burst, label) in &[
            (420.0f64, 1usize, "exact_420ms_volley"),
            (
                18.0 * 1024.0 * 1_000.0 / 44_100.0,
                18usize,
                "packetized_18x1024_aac44k1_418ms",
            ),
        ] {
            let mut m = MixerCore::new(false);
            m.on_stream_opened_with_profile(
                MixerLane::Media,
                Some(MediaLaneProfile::MainHighBurst),
                1_000,
            );
            let mut out = [0i16; PERIOD_FRAMES * 2];
            let mut primed_seen = false;
            let mut min_primed_ms = u32::MAX;
            let mut max_primed_ms = 0u32;
            let mut next_burst_ms: f64 = 0.0;
            let mut produced_frames_acc: f64 = 0.0;

            for step in 0..12_000u64 {
                let elapsed_ms = (step * 10) as f64;
                let now_ms = 1_000 + step * 10;
                if elapsed_ms + 1e-6 >= next_burst_ms {
                    next_burst_ms += burst_ms;
                    produced_frames_acc += burst_ms * (MIXER_RATE_HZ as f64) / 1_000.0;
                    let burst_frames = produced_frames_acc.floor() as usize;
                    produced_frames_acc -= burst_frames as f64;
                    let burst_pcm = vec![7_500i16; burst_frames * 2];
                    let chunk_frames = (burst_frames / chunks_per_burst).max(1);
                    for chunk in burst_pcm.chunks(chunk_frames * 2) {
                        m.push_pcm(MixerLane::Media, chunk, now_ms);
                    }
                }
                let (had, _) = m.mix_period(&mut out, now_ms);
                if had {
                    primed_seen = true;
                    let depth_ms = m.ring_stats_snapshot().media_ring_ms;
                    min_primed_ms = min_primed_ms.min(depth_ms);
                    max_primed_ms = max_primed_ms.max(depth_ms);
                    assert_eq!(
                        m.media_drift_ppm(),
                        0,
                        "{label}: step {step} depth={depth_ms}ms must stay bit-exact 0 ppm"
                    );
                } else {
                    assert!(
                        !primed_seen,
                        "{label}: step {step} starved dry after priming!"
                    );
                }
            }

            assert!(primed_seen, "{label}: stream must prime on burst #2");
            let stats = m.ring_stats_snapshot();
            assert_eq!(stats.media_underruns, 0, "{label}: expected 0 underruns");
            assert_eq!(stats.media_trims, 0, "{label}: expected 0 trims");
            assert_eq!(stats.media_drift_ppm, 0, "{label}: expected 0 drift_ppm");
            assert_eq!(stats.media_target_ms, 600, "{label}: target_ms must be 600");
            assert!(
                min_primed_ms >= 350 && max_primed_ms <= 900,
                "{label}: sawtooth depth [{min_primed_ms}..{max_primed_ms}] ms out of healthy band"
            );
        }
    }

    #[test]
    fn media_drift_control_absorbs_plus_and_minus_250ppm_clock_mismatch_with_zero_underruns_or_trims()
     {
        // Verify genuine multi-minute crystal drift past the deadband corrects smoothly on BOTH:
        // 1) MainAudio (100) (`100 ms` target, `±40 ms` deadband -> `60..140 ms`)
        // 2) MainHighAudio (102) (`600 ms` target, `±250 ms` deadband -> `350..850 ms`)
        // with slow `tau ≈ 5 s` EMA and `±1,000 ppm` cap, proving 0 underruns and 0 trims!
        for &(profile, mismatch_ppm, seed_frames, pre_drain_periods, periods, lo_ms, hi_ms) in &[
            // MainAudio (100): -250 ppm from 70 ms prefill (10 ms above lower edge -> 40 s to edge)
            // and +250 ppm from 70 ms prefill (70 ms below upper edge -> 280 s to edge, 450 s total)
            (
                MediaLaneProfile::MainLowLatency,
                -250.0f64,
                PREFILL_FRAMES,
                0u64,
                25_000u64,
                25u32,
                180u32,
            ),
            (
                MediaLaneProfile::MainLowLatency,
                250.0f64,
                PREFILL_FRAMES,
                0u64,
                45_000u64,
                25u32,
                180u32,
            ),
            // MainHighAudio (102): -250 ppm starting near 350 ms lower deadband edge, +250 ppm near 850 ms upper edge
            (
                MediaLaneProfile::MainHighBurst,
                -250.0f64,
                MAIN_HIGH_PREFILL_FRAMES,
                20u64, // drain 200 ms -> 350 ms lower edge
                25_000u64,
                280u32,
                920u32,
            ),
            (
                MediaLaneProfile::MainHighBurst,
                250.0f64,
                40_800usize, // 850 ms upper edge
                0u64,
                25_000u64,
                280u32,
                920u32,
            ),
        ] {
            let mut m = MixerCore::new(false);
            m.on_stream_opened_with_profile(MixerLane::Media, Some(profile), 1_000);
            assert_eq!(m.media_profile(), profile);
            let mut phase_in: usize = 0;
            let mut make_frames = |count: usize| -> Vec<i16> {
                let mut buf = Vec::with_capacity(count * 2);
                for _ in 0..count {
                    let s = ((phase_in as f32 * 0.06283185).sin() * 12_000.0) as i16;
                    buf.push(s);
                    buf.push(-s);
                    phase_in += 1;
                }
                buf
            };

            let seed = make_frames(seed_frames);
            m.push_pcm(MixerLane::Media, &seed, 1_000);

            let mut out = [0i16; PERIOD_FRAMES * 2];
            for d in 0..pre_drain_periods {
                let (had, _) = m.mix_period(&mut out, 1_010 + d * 10);
                assert!(had);
            }

            let mut frac_acc: f64 = 0.0;
            let producer_frames_per_period = (PERIOD_FRAMES as f64) * (1.0 + mismatch_ppm * 1e-6);

            for step in 0..periods {
                frac_acc += producer_frames_per_period;
                let produce = frac_acc.floor() as usize;
                frac_acc -= produce as f64;
                let chunk = make_frames(produce);
                let now_ms = 1_500 + step * 10;
                m.push_pcm(MixerLane::Media, &chunk, now_ms);
                let (had, _) = m.mix_period(&mut out, now_ms);
                assert!(
                    had,
                    "profile={profile:?} step {step} under {mismatch_ppm} ppm must never dry out"
                );
            }

            let stats = m.ring_stats_snapshot();
            assert_eq!(
                stats.media_underruns, 0,
                "profile={profile:?} under {mismatch_ppm} ppm must suffer ZERO underruns"
            );
            assert_eq!(
                stats.media_trims, 0,
                "profile={profile:?} under {mismatch_ppm} ppm must suffer ZERO trims"
            );
            assert!(
                (lo_ms..=hi_ms).contains(&stats.media_ring_ms),
                "profile={profile:?} under {mismatch_ppm} ppm steady depth {} ms outside [{lo_ms}..={hi_ms}]",
                stats.media_ring_ms
            );
            let expected_ppm = mismatch_ppm as i32;
            assert!(
                (stats.media_drift_ppm - expected_ppm).abs() <= 75,
                "profile={profile:?} drift ppm under {mismatch_ppm} ppm should converge near {expected_ppm}, got {}",
                stats.media_drift_ppm
            );
        }
    }

    #[test]
    fn alt_prompt_80ms_prefill_short_chime_flush_and_underrun_telemetry() {
        let mut out = [0i16; PERIOD_FRAMES * 2];

        // 1) Short < 80 ms chime while AltPrompt stream stays open:
        //    stays unprimed for < 80 ms, schedules 80 ms Condvar wakeup, then flushes completely
        //    at +80 ms with ZERO false alt_underruns!
        let mut m = MixerCore::new(false);
        m.on_stream_opened(MixerLane::AltPrompt, 1_000);
        let chime_20ms = vec![5_500i16; PERIOD_FRAMES * 4]; // 960 stereo frames = 20 ms
        m.push_pcm(MixerLane::AltPrompt, &chime_20ms, 1_000);
        assert!(!m.has_drainable_audio());
        assert_eq!(
            m.next_idle_wait(1_000),
            Some(Duration::from_millis(ALT_SHORT_CHIME_FLUSH_MS)),
            "unprimed < 80 ms AltPrompt must schedule exact 80 ms Condvar wakeup"
        );
        let (had_early, _) = m.mix_period(&mut out, 1_070);
        assert!(
            !had_early,
            "chime must wait full 80 ms before auto-flushing"
        );

        // At t = 1_080 (+80 ms), short chime auto-primes and drains both 10 ms periods cleanly!
        let (had_p1, _) = m.mix_period(&mut out, 1_080);
        assert!(had_p1);
        assert_eq!(out[0], 5_500);
        let (had_p2, _) = m.mix_period(&mut out, 1_090);
        assert!(had_p2);
        assert_eq!(out[0], 5_500);
        // Period 3 observes empty ring and clears primed WITHOUT counting a false alt_underrun!
        let (had_p3, _) = m.mix_period(&mut out, 1_100);
        assert!(!had_p3);
        assert_eq!(
            m.alt_underrun_count(),
            0,
            "80 ms short-chime flush must NOT count as a mid-stream alt_underrun"
        );

        // 2) Full 80 ms prefill (4 × 20 ms Opus packets) primes on packet #4, absorbs a 60 ms
        //    Wi-Fi jitter gap with 0 underruns, and only increments `alt_underruns == 1` on a
        //    > 80 ms starvation gap while open!
        let pkt_20ms = vec![7_000i16; PERIOD_FRAMES * 4]; // 960 frames = 20 ms
        for i in 0..3u64 {
            m.push_pcm(MixerLane::AltPrompt, &pkt_20ms, 2_000 + i * 20);
            assert!(
                !m.has_drainable_audio(),
                "packet #{} (< 80 ms) stays unprimed",
                i + 1
            );
        }
        m.push_pcm(MixerLane::AltPrompt, &pkt_20ms, 2_060);
        assert!(
            m.has_drainable_audio(),
            "4th 20 ms packet hits 80 ms prefill"
        );

        // Simulate a 60 ms Wi-Fi jitter burst (6 periods drain, 20 ms still buffered -> 0 underruns!)
        for step in 0..6u64 {
            let (had, _) = m.mix_period(&mut out, 2_060 + step * 10);
            assert!(had);
            assert_eq!(out[0], 7_000);
        }
        assert_eq!(
            m.alt_underrun_count(),
            0,
            "60 ms Wi-Fi jitter burst must be fully absorbed by 80 ms AltPrompt prefill"
        );
        // Drain final 2 periods (total 80 ms) + 1 starved period while stream stays open
        for step in 6..8u64 {
            let (had, _) = m.mix_period(&mut out, 2_060 + step * 10);
            assert!(had);
        }
        let (had_starved, _) = m.mix_period(&mut out, 2_140);
        assert!(!had_starved);
        assert_eq!(
            m.alt_underrun_count(),
            1,
            "mid-stream starvation (> 80 ms) while AltPrompt is open must record alt_underruns=1"
        );
        let win1 = m.take_ring_stats_window();
        assert_eq!(win1.alt_underruns, 1);
        assert!(win1.alt_open);
        assert_eq!(
            win1.alt_max_ms, 80,
            "window high-water mark must report 80 ms peak AltPrompt jitter depth"
        );
        // Next window after drain resets `alt_max_ms` cleanly to 0 until more AltPrompt audio arrives.
        assert_eq!(
            m.ring_stats_snapshot().alt_max_ms,
            0,
            "take_ring_stats_window must reset alt_max_ms to 0 for the next window"
        );

        // 3) Clean close after re-priming (or short tail) drains completely with ZERO extra underruns!
        m.push_pcm(MixerLane::AltPrompt, &pkt_20ms, 2_200);
        assert_eq!(m.ring_stats_snapshot().alt_max_ms, 20);
        assert!(!m.has_drainable_audio());
        m.on_stream_closed(MixerLane::AltPrompt, 2_210);
        assert!(m.has_drainable_audio(), "close must force-prime short tail");
        for step in 0..4u64 {
            let _ = m.mix_period(&mut out, 2_210 + step * 10);
        }
        assert_eq!(
            m.alt_underrun_count(),
            1,
            "clean stream close drain must not increment alt_underruns"
        );
        assert_eq!(
            m.take_ring_stats_window().alt_max_ms,
            20,
            "alt_max_ms must preserve 20 ms high-water mark even after tail finishes draining"
        );
        assert!(!m.ring_stats_snapshot().alt_open);
    }

    #[test]
    fn hardware_split_bypasses_polite_software_duck_honors_deep_mute_and_preserves_non_split() {
        let mut out = [0i16; PERIOD_FRAMES * 2];
        let media_frames = PREFILL_FRAMES + PERIOD_FRAMES * 40;
        let mut media = Vec::with_capacity(media_frames * 2);
        for _ in 0..media_frames {
            media.push(10_000);
            media.push(2_000);
        }

        // 1) Hardware split enabled (`bose_nav_split = true`) + polite `-14.0 dB` duck:
        //    Ch 0 Left pre-splits to 0, AltAudioState fires, Ch 1 Right plays unity mono
        //    (`(10_000 + 2_000)/2 = 6_000`, ZERO double-ducking!), and `unduckAudio(0 dB, 500 ms)`
        //    with `hold = false` transitions cleanly back to stereo with ZERO post-unduck dip!
        let mut m_hw = MixerCore::new(true);
        m_hw.push_pcm(MixerLane::Media, &media, 100);
        m_hw.on_duck_audio(-14.0, 500.0, 100);
        assert!(
            m_hw.hw_split_bypass_active(100),
            "polite -14 dB duck under hardware split must report hw_split_bypass=true"
        );
        let _ = m_hw.mix_period(&mut out, 110);
        let (_, e_split) = m_hw.mix_period(&mut out, 120);
        assert_eq!(e_split.alt_audio_state, Some(true));
        assert_eq!(out[(PERIOD_FRAMES - 1) * 2], 0);
        assert!(
            (out[(PERIOD_FRAMES - 1) * 2 + 1] - 6_000).abs() <= 10,
            "polite -14 dB duck under hardware split must keep Ch 1 Right at unity 6000, got {}",
            out[(PERIOD_FRAMES - 1) * 2 + 1]
        );
        // Stay ducked for 100 ms -> still unity 6000!
        for step in 0..10u64 {
            let _ = m_hw.mix_period(&mut out, 130 + step * 10);
            assert!(
                (out[(PERIOD_FRAMES - 1) * 2 + 1] - 6_000).abs() <= 10,
                "must stay unity 6000 throughout polite duck"
            );
        }
        // Siri preemption disables hardware-split bypass immediately!
        let _ = m_hw.set_modes_preemption(true, 225);
        assert!(
            !m_hw.hw_split_bypass_active(225),
            "Siri/call preemption must report hw_split_bypass=false"
        );
        let _ = m_hw.set_modes_preemption(false, 226);
        assert!(m_hw.hw_split_bypass_active(226));
        // Unduck with hold=false -> split_alpha ramps 1.0 -> 0.0 over 20 ms with ZERO gain dip!
        let e_unduck = m_hw.on_unduck_audio(0.0, 500.0, 230);
        assert_eq!(e_unduck.alt_audio_state, Some(false));
        assert!(
            !m_hw.hw_split_bypass_active(230),
            "unduck must clear hw_split_bypass=false"
        );
        let _ = m_hw.mix_period(&mut out, 240);
        // Mid-ramp (alpha=0.5): L = 5000, R = 0.25*10000 + 0.75*2000 = 4000 (unity gain 1.0!)
        assert!(
            (out[(PERIOD_FRAMES - 1) * 2] - 5_000).abs() <= 20,
            "mid-unsplit L must stay at unity (no post-unduck dip), got {}",
            out[(PERIOD_FRAMES - 1) * 2]
        );
        assert!(
            (out[(PERIOD_FRAMES - 1) * 2 + 1] - 4_000).abs() <= 20,
            "mid-unsplit R must stay at unity (no post-unduck dip), got {}",
            out[(PERIOD_FRAMES - 1) * 2 + 1]
        );
        let _ = m_hw.mix_period(&mut out, 250);
        assert!((out[(PERIOD_FRAMES - 1) * 2] - 10_000).abs() <= 10);
        assert!((out[(PERIOD_FRAMES - 1) * 2 + 1] - 2_000).abs() <= 10);

        // 2) Hardware split enabled (`bose_nav_split = true`) + deep/full-mute duck (`-144 dB` & `-45 dB`):
        //    `duck_target <= 0.01` MUST still apply software mute on Ch 1 Right (`hw_split_bypass=false`)!
        m_hw.on_duck_audio(-144.0, 10.0, 300);
        assert!(
            !m_hw.hw_split_bypass_active(300),
            "-144 dB deep mute must report hw_split_bypass=false"
        );
        let _ = m_hw.mix_period(&mut out, 310);
        let _ = m_hw.mix_period(&mut out, 320);
        assert_eq!(out[(PERIOD_FRAMES - 1) * 2], 0);
        assert_eq!(
            out[(PERIOD_FRAMES - 1) * 2 + 1],
            0,
            "-144 dB deep mute must mute Ch 1 Right even under hardware split"
        );
        m_hw.on_unduck_audio(0.0, 10.0, 330);
        let _ = m_hw.mix_period(&mut out, 340);
        let _ = m_hw.mix_period(&mut out, 350);
        assert!((out[(PERIOD_FRAMES - 1) * 2] - 10_000).abs() <= 10);
        assert!((out[(PERIOD_FRAMES - 1) * 2 + 1] - 2_000).abs() <= 10);

        // 3) Non-split vehicle (`bose_nav_split = false`) + `-14.0 dB` duck:
        //    100% unchanged software ducking (~0.1995 gain on stereo L & R, `hw_split_bypass=false`)!
        let mut m_sw = MixerCore::new(false);
        m_sw.push_pcm(MixerLane::Media, &media, 100);
        m_sw.on_duck_audio(-14.0, 10.0, 100);
        assert!(
            !m_sw.hw_split_bypass_active(100),
            "non-split vehicle must always report hw_split_bypass=false"
        );
        let _ = m_sw.mix_period(&mut out, 110);
        assert!(
            (out[(PERIOD_FRAMES - 1) * 2] - 1_995).abs() <= 30,
            "non-split -14 dB L must yield ~1995, got {}",
            out[(PERIOD_FRAMES - 1) * 2]
        );
        assert!(
            (out[(PERIOD_FRAMES - 1) * 2 + 1] - 399).abs() <= 20,
            "non-split -14 dB R must yield ~399, got {}",
            out[(PERIOD_FRAMES - 1) * 2 + 1]
        );
    }

    #[test]
    fn media_underrun_resets_cleanly_without_stuck_sample_and_alt_lane_stays_bit_exact() {
        let mut m = MixerCore::new(false);
        let mut out = [0i16; PERIOD_FRAMES * 2];

        // 1) Open Media stream (`MainHighAudio` 550 ms prefill / 600 ms target), push exact 550 ms,
        //    then stop feeding so it drains empty -> MUST record exactly 1 underrun episode and
        //    emit pure zero silence once dry (never stuck repeating 5_000!).
        m.on_stream_opened_with_profile(
            MixerLane::Media,
            Some(MediaLaneProfile::MainHighBurst),
            100,
        );
        let media = vec![5_000i16; MAIN_HIGH_PREFILL_FRAMES * 2];
        m.push_pcm(MixerLane::Media, &media, 100);

        let mut saw_silence_after_drain = false;
        for step in 0..60u64 {
            let (had, _) = m.mix_period(&mut out, 110 + step * 10);
            if !had {
                saw_silence_after_drain = true;
                assert!(
                    out.iter().all(|&s| s == 0),
                    "dry Media ring must emit pure silence, never a stuck sample"
                );
            }
        }
        assert!(saw_silence_after_drain);
        assert_eq!(m.media_underrun_count(), 1);
        assert_eq!(m.media_drift_ppm(), 0);

        // 2) Push a massive Media burst past the 850 ms upper deadband (forcing positive drift
        //    nudge up to +1,000 ppm) alongside an exact 40 ms ramp on AltPrompt -> AltPrompt
        //    MUST remain bit-exact 1:1 with zero drift resampling!
        let burst = vec![0i16; 50_000 * 2];
        m.push_pcm(MixerLane::Media, &burst, 800);
        m.on_stream_opened(MixerLane::AltPrompt, 800);
        let mut alt_ramp = Vec::with_capacity(ALT_PREFILL_FRAMES * 2);
        for i in 0..ALT_PREFILL_FRAMES {
            let v = ((i % PERIOD_FRAMES) as i16) * 10;
            alt_ramp.push(v);
            alt_ramp.push(-v);
        }
        m.push_pcm(MixerLane::AltPrompt, &alt_ramp, 800);
        let (had, _) = m.mix_period(&mut out, 810);
        assert!(had);
        assert!(
            m.media_drift_ppm() > 500 && m.media_drift_ppm() <= 1_000,
            "50,000-frame Media burst should engage capped +500..+1000 ppm drift nudge, got {}",
            m.media_drift_ppm()
        );
        assert_eq!(
            out.as_slice(),
            &alt_ramp[..PERIOD_FRAMES * 2],
            "AltPrompt must bypass Media drift control and remain 100% bit-exact"
        );
    }

    #[test]
    fn track_switch_close_then_50ms_reopen_rearms_prefill_click_free_with_zero_underruns() {
        let mut m = MixerCore::new(false);
        let mut out = [0i16; PERIOD_FRAMES * 2];

        // 1) Track 1 (44.1 kHz -> 48 kHz) active on MainHighAudio (102): prime 550 ms + play
        //    so ring sits in the middle of a burst valley (~120 ms remaining, primed == true).
        m.on_stream_opened_with_profile(
            MixerLane::Media,
            Some(MediaLaneProfile::MainHighBurst),
            1_000,
        );
        let track1_tone = vec![12_000i16; MAIN_HIGH_PREFILL_FRAMES * 2];
        m.push_pcm(MixerLane::Media, &track1_tone, 1_000);

        // Drain 430 ms (43 periods) -> ~120 ms (5,760 frames) left in ring, actively playing!
        for step in 0..43u64 {
            let (had, _) = m.mix_period(&mut out, 1_010 + step * 10);
            assert!(had);
        }
        assert_eq!(m.media_underrun_count(), 0);
        assert_eq!(out[0], 12_000);
        assert_eq!(
            m.media_ring_frames(),
            MAIN_HIGH_PREFILL_FRAMES - 43 * PERIOD_FRAMES
        );

        // 2) Track 1 closes (sample-rate switch 44.1 kHz -> 48 kHz), followed by a 50 ms gap
        //    during which Track 1 tail drains naturally (5 periods -> ~70 ms still in ring).
        m.on_stream_closed(MixerLane::Media, 1_440);
        for step in 0..5u64 {
            let (had, _) = m.mix_period(&mut out, 1_450 + step * 10);
            assert!(had, "normal close tail must keep draining cleanly");
            assert_eq!(out[0], 12_000);
        }
        assert!(
            m.media_ring_frames() > 0,
            "stale tail still buffered at 50 ms"
        );
        assert_eq!(m.media_underrun_count(), 0);

        // 3) Track 2 opens 50 ms later (`open_media_streams: 0 -> 1`)!
        //    Must clear stale Track 1 tail, re-arm prefill priming (`primed = false`), and
        //    emit a smooth 2 ms (96-frame) linear de-click fade-out on the first period.
        m.on_stream_opened_with_profile(
            MixerLane::Media,
            Some(MediaLaneProfile::MainHighBurst),
            1_500,
        );
        assert_eq!(
            m.media_ring_frames(),
            0,
            "stale Track 1 tail must be cleared"
        );
        assert!(
            m.has_drainable_audio(),
            "2 ms de-click fade-out must remain drainable so ALSA renders it cleanly"
        );

        let (had_fade, _) = m.mix_period(&mut out, 1_510);
        assert!(had_fade);
        assert!(
            out[0] > 11_000 && out[0] < 12_000,
            "frame 0 of fade-out must step smoothly down from 12,000, got {}",
            out[0]
        );
        assert_eq!(
            out[(usize::from(MEDIA_DECLICK_FADE_FRAMES) - 1) * 2],
            0,
            "final frame of 2 ms de-click ramp must reach exact zero"
        );
        assert!(
            out[usize::from(MEDIA_DECLICK_FADE_FRAMES) * 2..]
                .iter()
                .all(|&s| s == 0),
            "remaining samples in period after 2 ms fade-out must be exact silence"
        );
        assert_eq!(m.media_underrun_count(), 0);

        // 4) Feed Track 2 (48 kHz, tone = -9_000) in realistic 20 ms chunks up to 540 ms
        //    (just under 550 ms prefill): MUST hold back & accumulate (NOT drain early!).
        let chunk_20ms = vec![-9_000i16; PERIOD_FRAMES * 2 * 2]; // 960 frames = 20 ms
        let mut now = 1_520u64;
        for _ in 0..27 {
            m.push_pcm(MixerLane::Media, &chunk_20ms, now);
            let (had, _) = m.mix_period(&mut out, now);
            assert!(
                !had && out.iter().all(|&s| s == 0),
                "Track 2 must buffer silently until prefill_frames (550 ms) is reached"
            );
            now += 10;
        }
        assert_eq!(m.media_ring_frames(), 27 * 960);
        assert_eq!(m.media_underrun_count(), 0);

        // 5) One more 20 ms chunk crosses 550 ms (`26,400` frames) -> Track 2 primes and
        //    survives a full 420 ms wireless burst gap + 420 ms sawtooth refill with 0 underruns!
        m.push_pcm(MixerLane::Media, &chunk_20ms, now);
        assert_eq!(m.media_ring_frames(), 28 * 960); // 26,880 >= 26,400
        let (had_t2, _) = m.mix_period(&mut out, now);
        assert!(had_t2);
        assert_eq!(
            out[0], -9_000,
            "Track 2 must begin cleanly once prefill completes"
        );

        // Simulate 420 ms quiet burst gap (42 periods draining) followed by 420 ms burst arrival
        // repeated 5 times (~4.2 s into Track 2 — directly covering the 0.65-1.34 s window!)
        let burst_420ms = vec![-9_000i16; 42 * PERIOD_FRAMES * 2];
        for cycle in 0..5 {
            for _ in 0..42 {
                now += 10;
                let (had, _) = m.mix_period(&mut out, now);
                assert!(
                    had,
                    "Track 2 must never underrun during 420 ms burst cycle {cycle}"
                );
                assert_eq!(out[0], -9_000);
            }
            m.push_pcm(MixerLane::Media, &burst_420ms, now);
        }
        assert_eq!(m.media_underrun_count(), 0);
        assert!(m.media_ring_frames() >= 100 * 48);
    }

    #[test]
    fn normal_media_close_without_reopen_plays_out_buffered_tail_cleanly() {
        let mut m = MixerCore::new(false);
        let mut out = [0i16; PERIOD_FRAMES * 2];

        m.on_stream_opened_with_profile(
            MixerLane::Media,
            Some(MediaLaneProfile::MainLowLatency),
            100,
        );
        let tail = vec![7_000i16; PREFILL_FRAMES * 2]; // 70 ms = 7 periods
        m.push_pcm(MixerLane::Media, &tail, 100);
        let (had0, _) = m.mix_period(&mut out, 110);
        assert!(had0);
        assert_eq!(out[0], 7_000);

        // User pauses/stops: stream closes with 60 ms still buffered -> MUST play out all 6
        // remaining periods cleanly and then go silent with 0 underruns!
        m.on_stream_closed(MixerLane::Media, 120);
        for step in 0..6u64 {
            let (had, _) = m.mix_period(&mut out, 130 + step * 10);
            assert!(had, "remaining pause tail period {step} must play out");
            assert_eq!(out[0], 7_000);
        }
        let (had_done, _) = m.mix_period(&mut out, 200);
        assert!(!had_done);
        assert!(out.iter().all(|&s| s == 0));
        assert_eq!(m.media_underrun_count(), 0);
    }
}
