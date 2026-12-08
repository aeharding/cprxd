// SPDX-License-Identifier: GPL-3.0-or-later
//! Shared 48 kHz Stereo Real-Time Audio Mixer, `AltAudioState` Classifier, Media Ducking,
//! `SetNavGain`, and 20 ms Smooth Bose L/R Navigation Channel Split (`docs/WIRE_SPEC.md` §§11.2–11.3).

use crate::alsa::StereoPlaybackSink;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

pub const MIXER_RATE_HZ: u32 = 48_000;
pub const PERIOD_FRAMES: usize = 480; // 10 ms @ 48 kHz
pub const MAX_RING_FRAMES: usize = 19_200; // 400 ms headroom -> 0 trims under Wi-Fi jitter
pub const PREFILL_FRAMES: usize = 960; // 20 ms initial jitter prefill before draining
pub const ALT_STALL_WATCHDOG_MS: u64 = 2_500;
pub const DUCK_WATCHDOG_MS: u64 = 25_000;
pub const IDLE_CLOSE_MS: u64 = 1_500;
pub const NAV_SPLIT_RAMP_FRAMES: f32 = 960.0; // 20 ms @ 48 kHz
pub const NAV_SILENCE_HOLD_MS: u64 = 180;
pub const NON_SILENT_PEAK_THRESHOLD: i16 = 64;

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
    primed: bool,
    trim_count: u64,
}

impl LaneRing {
    fn new() -> Self {
        Self {
            samples: VecDeque::with_capacity(MAX_RING_FRAMES * 2),
            primed: false,
            trim_count: 0,
        }
    }

    fn push_stereo(&mut self, interleaved_lr: &[i16]) {
        let max_samples = MAX_RING_FRAMES * 2;
        if self.samples.len() + interleaved_lr.len() > max_samples {
            let drop_n = ((self.samples.len() + interleaved_lr.len()) - max_samples) & !1;
            let actual = drop_n.min(self.samples.len());
            self.samples.drain(..actual);
            if actual > 0 {
                self.trim_count += 1;
            }
        }
        self.samples.extend(interleaved_lr.iter().copied());
        if self.samples.len() >= PREFILL_FRAMES * 2 {
            self.primed = true;
        }
    }

    fn pop_frame(&mut self) -> Option<(i16, i16)> {
        if !self.primed && self.samples.len() < PREFILL_FRAMES * 2 {
            // Allow short prompts (<20ms tail) to play if any samples remain after burst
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
            media: LaneRing::new(),
            alt: LaneRing::new(),
            voice: LaneRing::new(),
            bose_nav_split,
            nav_gain_linear: 1.0,
            duck_gain: 1.0,
            duck_target: 1.0,
            duck_step_per_frame: 0.0,
            open_alt_streams: 0,
            open_voice_streams: 0,
            modes_siri_or_call: false,
            last_alt_pkt_ms: None,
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
        match lane {
            MixerLane::AltPrompt => self.open_alt_streams += 1,
            MixerLane::Voice => self.open_voice_streams += 1,
            MixerLane::Media => {}
        }
        self.recompute_edges(now_ms)
    }

    pub fn on_stream_closed(&mut self, lane: MixerLane, now_ms: u64) -> MixerEdgeEvents {
        match lane {
            MixerLane::AltPrompt => {
                self.open_alt_streams = self.open_alt_streams.saturating_sub(1);
                if self.open_alt_streams == 0 {
                    self.last_alt_pkt_ms = None;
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

    pub fn on_duck_audio(&mut self, volume: f64, duration_ms: f64, now_ms: u64) -> MixerEdgeEvents {
        if !volume.is_finite() {
            return MixerEdgeEvents::default();
        }
        let target = (volume as f32).clamp(0.0, 1.0);
        self.set_duck_ramp(target, duration_ms);
        if target < 0.99 {
            self.duck_active = true;
            self.duck_started_ms = now_ms;
        } else {
            self.duck_active = false;
        }
        self.recompute_edges(now_ms)
    }

    pub fn on_unduck_audio(&mut self, duration_ms: f64, now_ms: u64) -> MixerEdgeEvents {
        self.set_duck_ramp(1.0, duration_ms);
        self.duck_active = false;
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

    pub fn flush(&mut self) {
        self.media.clear();
        self.alt.clear();
        self.voice.clear();
    }

    pub fn reset_session(&mut self, now_ms: u64) -> MixerEdgeEvents {
        self.flush();
        self.open_alt_streams = 0;
        self.open_voice_streams = 0;
        self.modes_siri_or_call = false;
        self.last_alt_pkt_ms = None;
        self.duck_active = false;
        self.duck_gain = 1.0;
        self.duck_target = 1.0;
        self.duck_step_per_frame = 0.0;
        self.last_alt_nonsilent_ms = None;
        self.split_alpha = 0.0;
        self.last_audio_ms = None;
        self.recompute_edges(now_ms)
    }

    pub fn push_pcm(&mut self, lane: MixerLane, stereo_48k: &[i16], now_ms: u64) -> MixerEdgeEvents {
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

    pub fn should_close_idle(&self, now_ms: u64) -> bool {
        if self.has_pending_audio() {
            return false;
        }
        match self.last_audio_ms {
            Some(t) => now_ms.saturating_sub(t) >= IDLE_CLOSE_MS,
            None => true,
        }
    }

    pub fn recompute_edges(&mut self, now_ms: u64) -> MixerEdgeEvents {
        let mut events = MixerEdgeEvents::default();

        // 2.5 s AltAudio stall watchdog
        let live_alt_stream = self.open_alt_streams > 0
            && self
                .last_alt_pkt_ms
                .is_some_and(|t| now_ms.saturating_sub(t) <= ALT_STALL_WATCHDOG_MS);

        // 25.0 s duck watchdog
        if self.duck_active && now_ms.saturating_sub(self.duck_started_ms) > DUCK_WATCHDOG_MS {
            self.duck_active = false;
            self.set_duck_ramp(1.0, 200.0);
        }

        let siri_or_call = self.open_voice_streams > 0 || self.modes_siri_or_call;
        let next_alt = !siri_or_call && (live_alt_stream || self.duck_active);
        if next_alt != self.effective_alt {
            self.effective_alt = next_alt;
            events.alt_audio_state = Some(next_alt);
        }

        // Bose L/R split active ONLY when live is_alt_prompt stream is actually producing non-silent audio!
        let next_split = self.bose_nav_split
            && !siri_or_call
            && self.open_alt_streams > 0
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

            // Determine Bose L/R split target for this frame
            let want_split = self.bose_nav_split
                && !siri_or_call
                && self.open_alt_streams > 0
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

            let (out_l, out_r) = if self.split_alpha <= 0.0001 {
                // Pure stereo media + optional non-split alt + voice
                (m_l + n_l + v_l, m_r + n_r + v_r)
            } else {
                // Smooth Bose L/R channel split: Left = driver spoken Nav, Right = ducked Media mono
                let alpha = self.split_alpha;
                let inv = 1.0 - alpha;
                let media_mono = 0.5 * (m_l + m_r);
                let nav_mono = 0.5 * (n_l + n_r);
                let l = m_l * inv + nav_mono * alpha + v_l;
                let r = m_r * inv + media_mono * alpha + v_r;
                (l, r)
            };

            out_lr[i * 2] = out_l.round().clamp(-32768.0, 32767.0) as i16;
            out_lr[i * 2 + 1] = out_r.round().clamp(-32768.0, 32767.0) as i16;
        }

        if alt_had_nonsilent {
            self.last_alt_nonsilent_ms = Some(now_ms);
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
}

/// Thread-safe handle to the shared 48 kHz stereo ALSA mixer engine.
#[derive(Clone)]
pub struct AudioMixerHandle {
    core: Arc<Mutex<MixerCore>>,
    cb: Arc<dyn MixerCallbacks>,
    flush_pending: Arc<AtomicBool>,
}

impl AudioMixerHandle {
    pub fn spawn<S: StereoPlaybackSink + 'static>(
        bose_nav_split: bool,
        mut sink: S,
        cb: Arc<dyn MixerCallbacks>,
        stop: Arc<AtomicBool>,
    ) -> Self {
        let core = Arc::new(Mutex::new(MixerCore::new(bose_nav_split)));
        let flush_pending = Arc::new(AtomicBool::new(false));

        let core_t = Arc::clone(&core);
        let cb_t = Arc::clone(&cb);
        let flush_t = Arc::clone(&flush_pending);

        let _ = thread::Builder::new()
            .name("cprx-alsa-mix".into())
            .spawn(move || {
                // Gently elevate audio mixer thread priority on Linux if permitted
                #[cfg(target_os = "linux")]
                unsafe {
                    libc::setpriority(libc::PRIO_PROCESS, 0, -15);
                }

                let mut period_buf = [0i16; PERIOD_FRAMES * 2];
                let mut open_err_logged = false;

                while !stop.load(Ordering::Relaxed) {
                    let now = mono_ms();
                    if flush_t.swap(false, Ordering::AcqRel) {
                        if let Ok(mut c) = core_t.lock() {
                            c.flush();
                        }
                        sink.drop_and_prepare();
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

                    if had_audio || sink.is_open() {
                        if should_close {
                            sink.close();
                            open_err_logged = false;
                            thread::sleep(Duration::from_millis(10));
                        } else if let Err(e) = sink.write_frames(&period_buf) {
                            if !open_err_logged {
                                cb_t.on_audio_error(&format!("ALSA playback error: {e}"));
                                open_err_logged = true;
                            }
                            sink.close();
                            thread::sleep(Duration::from_millis(25));
                        } else {
                            open_err_logged = false;
                        }
                    } else {
                        thread::sleep(Duration::from_millis(10));
                    }
                }
                sink.close();
            });

        Self {
            core,
            cb,
            flush_pending,
        }
    }

    pub fn push_pcm(&self, lane: MixerLane, stereo_48k: &[i16]) {
        if let Ok(mut c) = self.core.lock() {
            let edges = c.push_pcm(lane, stereo_48k, mono_ms());
            drop(c);
            dispatch_edges(&*self.cb, edges);
        }
    }

    pub fn on_stream_opened(&self, lane: MixerLane) {
        if let Ok(mut c) = self.core.lock() {
            let edges = c.on_stream_opened(lane, mono_ms());
            drop(c);
            dispatch_edges(&*self.cb, edges);
        }
    }

    pub fn on_stream_closed(&self, lane: MixerLane) {
        if let Ok(mut c) = self.core.lock() {
            let edges = c.on_stream_closed(lane, mono_ms());
            drop(c);
            dispatch_edges(&*self.cb, edges);
        }
    }

    pub fn set_modes_preemption(&self, siri_or_call: bool) {
        if let Ok(mut c) = self.core.lock() {
            let edges = c.set_modes_preemption(siri_or_call, mono_ms());
            drop(c);
            dispatch_edges(&*self.cb, edges);
        }
    }

    pub fn on_duck_audio(&self, volume: f64, duration_ms: f64) {
        if let Ok(mut c) = self.core.lock() {
            let edges = c.on_duck_audio(volume, duration_ms, mono_ms());
            drop(c);
            dispatch_edges(&*self.cb, edges);
        }
    }

    pub fn on_unduck_audio(&self, duration_ms: f64) {
        if let Ok(mut c) = self.core.lock() {
            let edges = c.on_unduck_audio(duration_ms, mono_ms());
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
    }

    pub fn reset_session(&self) {
        if let Ok(mut c) = self.core.lock() {
            let edges = c.reset_session(mono_ms());
            drop(c);
            dispatch_edges(&*self.cb, edges);
        }
        self.flush_pending.store(true, Ordering::Release);
    }

    pub fn trim_count(&self) -> u64 {
        self.core.lock().map(|c| c.total_trim_count()).unwrap_or(0)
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

        // duckAudio triggers AltAudioState=true even without alt stream, and 25 s watchdog clears it
        let e3 = m.on_duck_audio(0.2, 200.0, 4_000);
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

        // Media only (stereo L=10000, R=-10000) + duck-only (NO live alt stream!) -> MUST stay pure stereo!
        let mut media_pcm = Vec::with_capacity(PREFILL_FRAMES * 4);
        for _ in 0..(PREFILL_FRAMES * 2) {
            media_pcm.push(10_000);
            media_pcm.push(-10_000);
        }
        m.push_pcm(MixerLane::Media, &media_pcm, 100);
        m.on_duck_audio(0.5, 10.0, 100);
        let (had, _) = m.mix_period(&mut out, 110);
        assert!(had);
        assert!(!m.nav_split_active());
        // Last frame of period: duck ramped to 0.5, pure stereo preserved (+5000, -5000)
        let last_l = out[(PERIOD_FRAMES - 1) * 2];
        let last_r = out[(PERIOD_FRAMES - 1) * 2 + 1];
        assert!((last_l - 5000).abs() <= 5, "expected +5000, got {last_l}");
        assert!((last_r + 5000).abs() <= 5, "expected -5000, got {last_r}");

        // Now open live AltPrompt with spoken nav = 8000 (mono) alongside stereo media (L=10000, R=2000 -> mono=6000, ducked 0.5 -> 3000)
        m.on_stream_opened(MixerLane::AltPrompt, 200);
        let mut media2 = Vec::with_capacity(PERIOD_FRAMES * 8);
        let mut alt_pcm = Vec::with_capacity(PERIOD_FRAMES * 8);
        for _ in 0..(PERIOD_FRAMES * 4) {
            media2.push(10_000);
            media2.push(2_000);
            alt_pcm.push(8_000);
            alt_pcm.push(8_000);
        }
        m.flush();
        m.push_pcm(MixerLane::Media, &media2, 200);
        m.push_pcm(MixerLane::AltPrompt, &alt_pcm, 200);
        // Mix 3 periods (30 ms > 20 ms ramp) so split_alpha reaches 1.0
        for step in 0..3 {
            let _ = m.mix_period(&mut out, 210 + step * 10);
        }
        assert!(m.nav_split_active());
        let split_l = out[(PERIOD_FRAMES - 1) * 2];
        let split_r = out[(PERIOD_FRAMES - 1) * 2 + 1];
        // Left = nav_mono (8000), Right = ducked media_mono (0.5 * (5000 + 1000) = 3000)
        assert!((split_l - 8000).abs() <= 5, "expected nav L=8000, got {split_l}");
        assert!((split_r - 3000).abs() <= 5, "expected media mono R=3000, got {split_r}");
    }

    #[test]
    fn non_finite_duck_and_nav_gain_inputs_are_ignored() {
        let mut m = MixerCore::new(true);
        m.set_nav_gain_db(f32::NAN);
        m.set_nav_gain_db(f32::INFINITY);
        assert!(m.nav_gain_linear.is_finite());

        m.on_duck_audio(f64::NAN, f64::NAN, 100);
        m.on_unduck_audio(f64::INFINITY, 200);
        let mut out = [0i16; PERIOD_FRAMES * 2];
        let media = vec![4000i16; PREFILL_FRAMES * 4];
        m.push_pcm(MixerLane::Media, &media, 200);
        let (had, _) = m.mix_period(&mut out, 210);
        assert!(had);
        assert_eq!(out[0], 4000);
    }
}
