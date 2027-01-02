// SPDX-License-Identifier: GPL-3.0-or-later
//! Owning sub-controllers for live media handles (Screen/Audio/Nav split) and HID runtime state.

use super::SharedRuntimeState;
use super::hid_sink::{HID_WARN_LOG_INTERVAL, HidLogLimits};
use crate::{cprx_err, cprx_life};
use cprx_hid::descriptors::DISPLAY_MAIN_UUID;
use cprx_hid::pulse::HidPulseQueue;
use cprx_media::mixer::AudioMixerHandle;
use cprx_media::rtp_audio::RtpAudioStreamHandle;
use cprx_media::screen::ScreenStreamHandle;
use cprx_os::wake::WakeNotifier;
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Single-lock audio routing and live mixer state, preventing startup TOCTOU races between
/// `set_audio_mixer` and concurrent `control.sock` `SetNavGain`/`SetNavSplit`/`SetMediaMuted`.
struct AudioControlState {
    nav_gain_db: f32,
    nav_split: (bool, bool),
    media_muted: bool,
    mixer: Option<AudioMixerHandle>,
}

/// Owns live screen receiver, audio mixer, active RTP audio streams, and nav routing settings.
pub(super) struct MediaRuntimeState {
    audio: Mutex<AudioControlState>,
    screen_handle: Mutex<Option<ScreenStreamHandle>>,
    audio_streams: Mutex<Vec<RtpAudioStreamHandle>>,
}

impl MediaRuntimeState {
    pub(super) fn new(init_nav_split: bool) -> Self {
        Self {
            audio: Mutex::new(AudioControlState {
                nav_gain_db: 0.0,
                nav_split: (init_nav_split, false),
                media_muted: false,
                mixer: None,
            }),
            screen_handle: Mutex::new(None),
            audio_streams: Mutex::new(Vec::new()),
        }
    }

    pub(super) fn replace_screen(&self, handle: ScreenStreamHandle) {
        if let Ok(mut g) = self.screen_handle.lock() {
            *g = Some(handle);
        }
    }

    pub(super) fn take_screen(&self) -> Option<ScreenStreamHandle> {
        self.screen_handle.lock().ok().and_then(|mut g| g.take())
    }

    pub(super) fn push_audio_stream(&self, handle: RtpAudioStreamHandle) {
        if let Ok(mut g) = self.audio_streams.lock() {
            g.push(handle);
        }
    }

    pub(super) fn drain_audio_streams(&self) -> Vec<RtpAudioStreamHandle> {
        self.audio_streams
            .lock()
            .map(|mut g| g.drain(..).collect())
            .unwrap_or_default()
    }

    pub(super) fn remove_audio_streams_by_type(
        &self,
        stream_type: u8,
    ) -> Vec<RtpAudioStreamHandle> {
        let mut removed = Vec::new();
        if let Ok(mut g) = self.audio_streams.lock() {
            let mut i = 0;
            while i < g.len() {
                if g[i].stream_type == stream_type {
                    removed.push(g.swap_remove(i));
                } else {
                    i += 1;
                }
            }
        }
        removed
    }

    /// Atomically caches `nav_gain_db` and forwards it to the live mixer if attached.
    pub(super) fn apply_nav_gain_db(&self, gain_db: f32) {
        if let Ok(mut a) = self.audio.lock() {
            a.nav_gain_db = gain_db;
            if let Some(ref m) = a.mixer {
                m.set_nav_gain_db(gain_db);
            }
        }
    }

    /// Atomically caches `nav_split` and forwards it to the live mixer if attached.
    pub(super) fn apply_nav_split(&self, enabled: bool, hold: bool) {
        if let Ok(mut a) = self.audio.lock() {
            a.nav_split = (enabled, enabled && hold);
            if let Some(ref m) = a.mixer {
                m.set_nav_split(enabled, hold);
            }
        }
    }

    /// Atomically updates head-unit entertainment mute state, forwards it to the live mixer if
    /// attached, and returns `true` iff the state changed.
    pub(super) fn apply_media_muted(&self, muted: bool) -> bool {
        if let Ok(mut a) = self.audio.lock() {
            let changed = a.media_muted != muted;
            a.media_muted = muted;
            if let Some(ref m) = a.mixer {
                m.set_media_muted(muted);
            }
            changed
        } else {
            false
        }
    }

    pub(super) fn is_media_muted(&self) -> bool {
        self.audio.lock().map(|a| a.media_muted).unwrap_or(false)
    }

    pub(super) fn reset_audio_session(&self) {
        if let Ok(mut a) = self.audio.lock() {
            a.nav_split.1 = false;
            if let Some(ref m) = a.mixer {
                m.reset_session();
            }
        }
    }

    #[cfg(test)]
    pub(super) fn nav_split_state(&self) -> (bool, bool) {
        self.audio
            .lock()
            .map(|a| a.nav_split)
            .unwrap_or((false, false))
    }
}

/// Owns HID wake notifier, pulse queue, session reset flags, and rate-limited HID diagnostics.
pub(super) struct HidRuntimeState {
    pulses: Arc<HidPulseQueue>,
    session_reset: AtomicBool,
    first_touch: AtomicBool,
    first_knob: AtomicBool,
    log_limits: Mutex<HidLogLimits>,
}

impl HidRuntimeState {
    pub(super) fn new() -> io::Result<Self> {
        let wake = Arc::new(WakeNotifier::new()?);
        let pulses = Arc::new(HidPulseQueue::new(wake));
        Ok(Self {
            pulses,
            session_reset: AtomicBool::new(false),
            first_touch: AtomicBool::new(false),
            first_knob: AtomicBool::new(false),
            log_limits: Mutex::new(HidLogLimits::default()),
        })
    }

    pub(super) fn pulses(&self) -> Arc<HidPulseQueue> {
        Arc::clone(&self.pulses)
    }

    pub(super) fn pulses_ref(&self) -> &HidPulseQueue {
        &self.pulses
    }

    pub(super) fn signal_wake(&self) {
        self.pulses.wake().signal();
    }

    pub(super) fn mark_first_touch(&self) -> bool {
        !self.first_touch.swap(true, Ordering::AcqRel)
    }

    pub(super) fn mark_first_knob(&self) -> bool {
        !self.first_knob.swap(true, Ordering::AcqRel)
    }

    pub(super) fn take_session_reset(&self) -> bool {
        self.session_reset.swap(false, Ordering::AcqRel)
    }

    #[cfg(test)]
    pub(super) fn is_session_reset_pending(&self) -> bool {
        self.session_reset.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(super) fn suppressed_log_counts(&self) -> (u32, u32) {
        self.log_limits
            .lock()
            .map(|g| (g.suppressed_drops, g.suppressed_parse_errs))
            .unwrap_or((0, 0))
    }
}

impl SharedRuntimeState {
    pub fn hid_pulses(&self) -> Arc<HidPulseQueue> {
        self.hid.pulses()
    }

    pub fn reset_hid_session_flags(&self) {
        self.hid.first_touch.store(false, Ordering::Release);
        self.hid.first_knob.store(false, Ordering::Release);
    }

    /// Synchronously cancels queued/in-flight synthetic HID pulses, flags `hid_session_reset` for
    /// worker-local touch/knob state, and immediately wakes the HID bridge thread via `eventfd`/pipe.
    pub fn mark_hid_session_reset(&self) {
        // Reset the pulse queue synchronously at the session boundary BEFORE setting
        // `hid_session_reset` so (a) stale pulses from the prior session cannot fire before the
        // worker wakes and (b) pulses enqueued for a newly connected session are never wiped by a
        // delayed worker-side reset.
        self.hid.pulses.reset();
        self.hid.session_reset.store(true, Ordering::Release);
        self.hid.signal_wake();
    }

    pub fn log_hid_drop_no_session(&self, kind: &str) {
        let suppressed = {
            let Ok(mut g) = self.hid.log_limits.lock() else {
                return;
            };
            if g.last_drop_no_session
                .is_some_and(|t| t.elapsed() < HID_WARN_LOG_INTERVAL)
            {
                g.suppressed_drops = g.suppressed_drops.saturating_add(1);
                return;
            }
            g.last_drop_no_session = Some(Instant::now());
            std::mem::take(&mut g.suppressed_drops)
        };
        cprx_life!("HID_DROP_NO_SESSION", "kind={kind} suppressed={suppressed}");
    }

    pub fn log_hid_parse_error(&self, raw: &[u8]) {
        let suppressed = {
            let Ok(mut g) = self.hid.log_limits.lock() else {
                return;
            };
            if g.last_parse_err
                .is_some_and(|t| t.elapsed() < HID_WARN_LOG_INTERVAL)
            {
                g.suppressed_parse_errs = g.suppressed_parse_errs.saturating_add(1);
                return;
            }
            g.last_parse_err = Some(Instant::now());
            std::mem::take(&mut g.suppressed_parse_errs)
        };
        let preview: String = raw
            .iter()
            .take(48)
            .map(|&b| {
                if b.is_ascii_graphic() || b == b' ' {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        cprx_life!(
            "HID_PARSE_ERR",
            "len={} preview={preview:?} suppressed={suppressed}",
            raw.len()
        );
    }

    pub fn set_audio_mixer(&self, mixer: AudioMixerHandle) {
        if let Ok(mut a) = self.media.audio.lock() {
            if a.nav_gain_db != 0.0 {
                mixer.set_nav_gain_db(a.nav_gain_db);
            }
            mixer.set_nav_split(a.nav_split.0, a.nav_split.1);
            if a.media_muted {
                mixer.set_media_muted(true);
            }
            a.mixer = Some(mixer);
        }
    }

    pub fn audio_mixer(&self) -> Option<AudioMixerHandle> {
        self.media.audio.lock().ok().and_then(|a| a.mixer.clone())
    }

    pub fn mark_screen_expect_teardown(&self) {
        if let Ok(g) = self.media.screen_handle.lock()
            && let Some(ref h) = *g
        {
            h.mark_expect_teardown();
        }
    }

    pub fn request_keyframe(&self) {
        if let Ok(g) = self.media.screen_handle.lock()
            && let Some(ref h) = *g
        {
            h.request_sps_pps_prepend();
        }
        if let Some(tx) = self.session_ctl.event_sender()
            && !tx.send_force_keyframe(DISPLAY_MAIN_UUID)
        {
            cprx_err!("REQUEST_KEYFRAME_DROP: reverse event channel closed");
        }
    }
}
