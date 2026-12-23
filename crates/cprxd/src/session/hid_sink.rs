// SPDX-License-Identifier: GPL-3.0-or-later
//! HID bridge output sink, synthetic HID action pulses, and ALSA mixer edge callbacks.

use super::SharedRuntimeState;
use crate::config::AcHomeMode;
use crate::ipc::{CarPlayHidAction, ContinuityEvent};
use crate::{cprx_err, cprx_life};
use cprx_hid::descriptors::{
    HID_AC_HOME_UUID, HID_KNOB_UUID, HID_MEDIA_UUID, HID_TELEPHONY_UUID, HID_TOUCH_UUID,
};
use cprx_hid::hid_bridge::HidOutputSink;
use cprx_hid::wake::WakeNotifier;
use cprx_media::alsa::AlsaStreamInfo;
use cprx_media::mixer::{AudioRingStats, MixerCallbacks};
use cprx_rtsp::events::ReverseEventSender;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::{Duration, Instant};

pub(super) const HID_WARN_LOG_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Default)]
pub(super) struct HidLogLimits {
    pub(super) last_parse_err: Option<Instant>,
    pub(super) suppressed_parse_errs: u32,
    pub(super) last_drop_no_session: Option<Instant>,
    pub(super) suppressed_drops: u32,
}

/// Bridges `cprx-hid` 50->60 Hz PWL-EMA touch & knob outputs into the active AirPlay session.
pub struct HidBridgeSink {
    pub state: Arc<SharedRuntimeState>,
}

impl HidOutputSink for HidBridgeSink {
    fn send_touch_report(&self, report: &[u8]) -> bool {
        let sent = self.state.session_ctl.event_sender().is_some_and(|tx| {
            tx.send_touch_hid_report(HID_TOUCH_UUID, report, self.state.cfg.touch_coalesce)
        });
        if sent {
            if !self.state.hid_first_touch.swap(true, Ordering::AcqRel) {
                cprx_life!("HID_FIRST_TOUCH", "len={}", report.len());
            }
        } else {
            self.state.log_hid_drop_no_session("touch");
        }
        sent
    }

    fn send_knob_report(&self, report: &[u8; 4]) -> bool {
        let sent = self
            .state
            .session_ctl
            .event_sender()
            .is_some_and(|tx| tx.send_knob_hid_report(HID_KNOB_UUID, report));
        if sent {
            if !self.state.hid_first_knob.swap(true, Ordering::AcqRel) {
                cprx_life!(
                    "HID_FIRST_KNOB",
                    "btn=0x{:02x} dx={} dy={} wheel={}",
                    report[0],
                    report[1] as i8,
                    report[2] as i8,
                    report[3] as i8
                );
            }
        } else {
            self.state.log_hid_drop_no_session("knob");
        }
        sent
    }

    fn hid_ack_counter(&self) -> u32 {
        self.state
            .session_ctl
            .event_sender()
            .map(|tx| tx.knob_ack_count())
            .unwrap_or(0)
    }

    fn knob_stop_and_wait(&self) -> bool {
        self.state.cfg.ev_stop_wait
    }

    fn take_session_reset(&self) -> bool {
        self.state.hid_session_reset.swap(false, Ordering::AcqRel)
    }

    fn on_parse_error(&self, raw: &[u8]) {
        self.state.log_hid_parse_error(raw);
    }

    fn wake_notifier(&self) -> Option<Arc<WakeNotifier>> {
        self.state.hid_wake.clone()
    }
}

/// Bridges `AudioMixerHandle` edge events (`AltAudioState`, Bose L/R split) into Continuity & LIFE logs.
pub struct DaemonMixerCallbacks {
    pub state: Arc<SharedRuntimeState>,
}

impl MixerCallbacks for DaemonMixerCallbacks {
    fn on_alt_audio_state(&self, active: bool) {
        cprx_life!("CARPLAY_ALT_AUDIO_STATE", "active={active}");
        self.state
            .continuity_out
            .push(ContinuityEvent::AltAudioState { active });
    }

    fn on_nav_split_state(&self, active: bool) {
        cprx_life!("CARPLAY_AUDIO_NAV_SPLIT", "active={active}");
    }

    fn on_audio_error(&self, msg: &str) {
        cprx_err!("{msg}");
    }

    fn on_alsa_opened(&self, info: AlsaStreamInfo) {
        let sched = self
            .state
            .audio_mixer()
            .map(|m| m.sched_label())
            .unwrap_or("unknown");
        cprx_life!(
            "ALSA_PLAYBACK_OPEN",
            "dev={} rate={} ch={} period={} buf={} sched={sched}",
            info.device,
            info.rate_hz,
            info.channels,
            info.period_frames,
            info.buffer_frames
        );
    }

    fn on_alsa_xrun(&self, delta: u32, total: u32, suppressed: u32) {
        cprx_err!("ALSA_PLAYBACK_XRUN: recovered={delta} total={total} suppressed={suppressed}");
    }

    fn on_audio_ring_stats(&self, s: AudioRingStats) {
        cprx_life!(
            "AUDIO_RING_STATS",
            "depth_ms={} min_ms={} max_ms={} target_ms={} drift_ppm={} underruns={} alt_underruns={} trims={} alt_max_ms={}",
            s.media_ring_ms,
            s.media_min_ms,
            s.media_max_ms,
            s.media_target_ms,
            s.media_drift_ppm,
            s.media_underruns,
            s.alt_underruns,
            s.media_trims,
            s.alt_max_ms
        );
    }
}

fn build_touch_tap_report(multitouch: bool, down: bool, x: u16, y: u16) -> Vec<u8> {
    if multitouch {
        let mut out = vec![0u8; 24];
        out[0] = 0; // slot 0
        out[1] = u8::from(down);
        out[2..4].copy_from_slice(&x.to_le_bytes());
        out[4..6].copy_from_slice(&y.to_le_bytes());
        for i in 1..4 {
            out[i * 6] = i as u8;
        }
        out
    } else {
        let mut out = vec![0u8; 5];
        out[0] = u8::from(down);
        out[1..3].copy_from_slice(&x.to_le_bytes());
        out[3..5].copy_from_slice(&y.to_le_bytes());
        out
    }
}

pub(crate) fn format_send_hid_detail(action: CarPlayHidAction, sent: bool) -> String {
    match action {
        CarPlayHidAction::AcHomePulse => format!("action=acHomePulse sent={sent}"),
        CarPlayHidAction::AcBack { pressed } => {
            format!("action=acBack sent={sent} pressed={pressed}")
        }
        CarPlayHidAction::SiriVoicePulse => format!("action=siriVoicePulse sent={sent}"),
        CarPlayHidAction::PlayPausePulse => format!("action=playPausePulse sent={sent}"),
        CarPlayHidAction::NextTrackPulse => format!("action=nextTrackPulse sent={sent}"),
        CarPlayHidAction::PrevTrackPulse => format!("action=prevTrackPulse sent={sent}"),
        CarPlayHidAction::CallAnswerPulse => format!("action=callAnswerPulse sent={sent}"),
        CarPlayHidAction::CallHangupPulse => format!("action=callHangupPulse sent={sent}"),
    }
}

pub(super) fn dispatch_continuity_hid(
    tx: Option<ReverseEventSender>,
    action: CarPlayHidAction,
    ac_home_mode: AcHomeMode,
    soft_home_xy: (u16, u16),
    hid_mt: bool,
) -> bool {
    let sent = match tx {
        None => false,
        Some(tx) => match action {
            CarPlayHidAction::AcHomePulse => {
                // Mandatory >= 100 ms pulse so wireless RTT never squashes short-Home on backboardd
                match thread::Builder::new()
                    .name("cprx-hid-pulse".into())
                    .spawn(move || {
                        match ac_home_mode {
                            AcHomeMode::SoftHome => {
                                // Synthetic 105 ms touch tap on the CarPlay dock Home button (works on iOS 15-26 with HIGHFI_TOUCH+KNOBS!)
                                let down = build_touch_tap_report(
                                    hid_mt,
                                    true,
                                    soft_home_xy.0,
                                    soft_home_xy.1,
                                );
                                let up = build_touch_tap_report(
                                    hid_mt,
                                    false,
                                    soft_home_xy.0,
                                    soft_home_xy.1,
                                );
                                if !tx.send_hid_report(HID_TOUCH_UUID, &down) {
                                    cprx_err!(
                                        "SEND_HID_PULSE_DROP: action=acHomePulse mode=soft_home edge=down"
                                    );
                                    return;
                                }
                                thread::sleep(Duration::from_millis(105));
                                if !tx.send_hid_report(HID_TOUCH_UUID, &up) {
                                    cprx_err!(
                                        "SEND_HID_PULSE_DROP: action=acHomePulse mode=soft_home edge=up"
                                    );
                                }
                            }
                            AcHomeMode::Consumer => {
                                if !tx.send_hid_report(HID_AC_HOME_UUID, &[0x01]) {
                                    cprx_err!(
                                        "SEND_HID_PULSE_DROP: action=acHomePulse mode=consumer edge=down"
                                    );
                                    return;
                                }
                                thread::sleep(Duration::from_millis(110));
                                if !tx.send_hid_report(HID_AC_HOME_UUID, &[0x00]) {
                                    cprx_err!(
                                        "SEND_HID_PULSE_DROP: action=acHomePulse mode=consumer edge=up"
                                    );
                                }
                            }
                            AcHomeMode::Menu => {
                                if !tx.send_hid_report(HID_AC_HOME_UUID, &[0x02]) {
                                    cprx_err!(
                                        "SEND_HID_PULSE_DROP: action=acHomePulse mode=menu edge=down"
                                    );
                                    return;
                                }
                                thread::sleep(Duration::from_millis(110));
                                if !tx.send_hid_report(HID_AC_HOME_UUID, &[0x00]) {
                                    cprx_err!(
                                        "SEND_HID_PULSE_DROP: action=acHomePulse mode=menu edge=up"
                                    );
                                }
                            }
                            AcHomeMode::RequestUi => {
                                if !tx.send_request_ui("") {
                                    cprx_err!(
                                        "SEND_HID_PULSE_DROP: action=acHomePulse mode=request_ui"
                                    );
                                }
                            }
                            AcHomeMode::Knob => {
                                if !tx.send_hid_report(HID_KNOB_UUID, &[0x02, 0, 0, 0]) {
                                    cprx_err!(
                                        "SEND_HID_PULSE_DROP: action=acHomePulse mode=knob edge=down"
                                    );
                                    return;
                                }
                                thread::sleep(Duration::from_millis(110));
                                if !tx.send_hid_report(HID_KNOB_UUID, &[0x00, 0, 0, 0]) {
                                    cprx_err!(
                                        "SEND_HID_PULSE_DROP: action=acHomePulse mode=knob edge=up"
                                    );
                                }
                            }
                        }
                    }) {
                    Ok(_) => true,
                    Err(e) => {
                        cprx_err!("spawn cprx-hid-pulse failed: {e}");
                        false
                    }
                }
            }
            CarPlayHidAction::AcBack { pressed } => {
                let b0 = if pressed { 0x04 } else { 0x00 };
                tx.send_hid_report(HID_KNOB_UUID, &[b0, 0, 0, 0])
            }
            CarPlayHidAction::SiriVoicePulse => {
                match thread::Builder::new()
                    .name("cprx-siri-pulse".into())
                    .spawn(move || {
                        if !tx.send_request_siri(2) {
                            cprx_err!("SEND_HID_PULSE_DROP: action=siriVoicePulse edge=down");
                            return;
                        } // ButtonDown
                        thread::sleep(Duration::from_millis(110));
                        if !tx.send_request_siri(3) {
                            cprx_err!("SEND_HID_PULSE_DROP: action=siriVoicePulse edge=up");
                        } // ButtonUp
                    }) {
                    Ok(_) => true,
                    Err(e) => {
                        cprx_err!("spawn cprx-siri-pulse failed: {e}");
                        false
                    }
                }
            }
            CarPlayHidAction::PlayPausePulse => pulse_1b_hid(tx, HID_MEDIA_UUID, 0x03),
            CarPlayHidAction::NextTrackPulse => pulse_1b_hid(tx, HID_MEDIA_UUID, 0x04),
            CarPlayHidAction::PrevTrackPulse => pulse_1b_hid(tx, HID_MEDIA_UUID, 0x05),
            CarPlayHidAction::CallAnswerPulse => pulse_1b_hid(tx, HID_TELEPHONY_UUID, 0x01),
            CarPlayHidAction::CallHangupPulse => pulse_1b_hid(tx, HID_TELEPHONY_UUID, 0x03),
        },
    };
    cprx_life!("SEND_HID", "{}", format_send_hid_detail(action, sent));
    sent
}

fn pulse_1b_hid(tx: ReverseEventSender, uuid: &'static str, code: u8) -> bool {
    match thread::Builder::new()
        .name("cprx-hid-1b".into())
        .spawn(move || {
            if !tx.send_hid_report(uuid, &[code]) {
                cprx_err!("SEND_HID_PULSE_DROP: uuid={uuid} code=0x{code:02x} edge=down");
                return;
            }
            thread::sleep(Duration::from_millis(75));
            if !tx.send_hid_report(uuid, &[0x00]) {
                cprx_err!("SEND_HID_PULSE_DROP: uuid={uuid} code=0x{code:02x} edge=up");
            }
        }) {
        Ok(_) => true,
        Err(e) => {
            cprx_err!("spawn cprx-hid-1b failed: {e}");
            false
        }
    }
}
