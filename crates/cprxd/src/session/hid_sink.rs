// SPDX-License-Identifier: GPL-3.0-or-later
//! HID bridge output sink, queued synthetic HID action pulses, and ALSA mixer edge callbacks.

use super::SharedRuntimeState;
use crate::ipc::{CarPlayHidAction, ContinuityEvent};
use crate::log;
use crate::{cprx_err, cprx_life};
use cprx_hid::descriptors::{HID_KNOB_UUID, HID_MEDIA_UUID, HID_TELEPHONY_UUID, HID_TOUCH_UUID};
use cprx_hid::hid_bridge::HidOutputSink;
use cprx_hid::pulse::{HidPulseQueue, HidPulseSpec, HidPulseStep};
use cprx_hid::touch::{TouchReport, build_touch_tap_report};
use cprx_media::alsa::AlsaStreamInfo;
use cprx_media::mixer::{AudioRingStats, AutoUnduckReason, MixerCallbacks};
use cprx_media::screen::ScreenCallbacks;
use cprx_rtsp::events::ReverseEventSender;
use cprx_rtsp::timesync::TimeSyncBoostHandle;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub(super) const HID_WARN_LOG_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Default)]
pub(super) struct HidLogLimits {
    pub(super) last_parse_err: Option<Instant>,
    pub(super) suppressed_parse_errs: u32,
    pub(super) last_drop_no_session: Option<Instant>,
    pub(super) suppressed_drops: u32,
}

/// Bridges `cprx-hid` direct touch, pipelined rotary knob, and queued synthetic pulse outputs
/// into the active AirPlay reverse event channel.
pub struct HidBridgeSink {
    pub state: Arc<SharedRuntimeState>,
}

pub(super) fn send_touch_with_boost(
    tx: &ReverseEventSender,
    boost: Option<&TimeSyncBoostHandle>,
    report: &[u8],
    coalesce: bool,
    force_edge: bool,
    boost_dur: Duration,
) -> bool {
    let ok = tx.send_touch_hid_report_classified(HID_TOUCH_UUID, report, coalesce, force_edge);
    if ok && let Some(b) = boost {
        b.boost_for(boost_dur);
    }
    ok
}

pub(super) fn send_knob_with_boost(
    tx: &ReverseEventSender,
    boost: Option<&TimeSyncBoostHandle>,
    report: &[u8; 4],
    boost_dur: Duration,
) -> bool {
    let ok = tx.send_knob_hid_report_static(HID_KNOB_UUID, report);
    if ok && let Some(b) = boost {
        b.boost_for(boost_dur);
    }
    ok
}

impl HidBridgeSink {
    fn dispatch_touch(&self, report: &[u8], force_edge: bool) -> bool {
        let boost_dur = self.state.cfg.timesync_cfg.boost_duration();
        let sent = self
            .state
            .session_ctl
            .hid_dispatch_handles()
            .is_some_and(|(tx, boost)| {
                send_touch_with_boost(
                    &tx,
                    boost.as_ref(),
                    report,
                    self.state.cfg.display.touch_coalesce,
                    force_edge,
                    boost_dur,
                )
            });
        if sent {
            if self.state.hid.mark_first_touch() {
                cprx_life!("HID_FIRST_TOUCH", "len={}", report.len());
            }
        } else {
            self.state.log_hid_drop_no_session("touch");
        }
        sent
    }
}

pub(super) fn send_pulse_step_to_tx(tx: &ReverseEventSender, step: &HidPulseStep) -> bool {
    match step {
        // Keep synthetic touchscreen pulses (`AcHomePulse`) strictly FIFO inside `hid_touch`
        // so they never overtake a queued physical touch `Up` or gated mid-drag `Move`.
        HidPulseStep::Report { uuid, payload } if *uuid == HID_TOUCH_UUID => {
            tx.send_touch_hid_report_classified(uuid, payload, false, true)
        }
        // Keep synthetic knob pulses strictly FIFO inside `hid_knob` behind any queued rotation.
        HidPulseStep::Report { uuid, payload } if *uuid == HID_KNOB_UUID => {
            tx.send_knob_hid_report_static(uuid, payload)
        }
        HidPulseStep::Report { uuid, payload } => tx.send_hid_report_static(uuid, payload),
        HidPulseStep::Siri { action } => tx.send_request_siri(*action),
    }
}

impl HidOutputSink for HidBridgeSink {
    fn send_touch_report(&self, report: &TouchReport) -> bool {
        self.dispatch_touch(report.as_bytes(), !report.is_coalesceable_drag())
    }

    fn send_knob_report(&self, report: &[u8; 4]) -> bool {
        let boost_dur = self.state.cfg.timesync_cfg.boost_duration();
        let sent = self
            .state
            .session_ctl
            .hid_dispatch_handles()
            .is_some_and(|(tx, boost)| {
                send_knob_with_boost(&tx, boost.as_ref(), report, boost_dur)
            });
        if sent {
            if self.state.hid.mark_first_knob() {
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

    fn send_pulse_step(
        &self,
        step: &HidPulseStep,
        label: &'static str,
        edge: &'static str,
    ) -> bool {
        let sent = self
            .state
            .session_ctl
            .event_sender()
            .is_some_and(|tx| send_pulse_step_to_tx(&tx, step));
        if !sent {
            cprx_err!("SEND_HID_PULSE_DROP: action={label} edge={edge}");
        }
        sent
    }

    fn take_session_reset(&self) -> bool {
        self.state.hid.take_session_reset()
    }

    fn on_parse_error(&self, raw: &[u8]) {
        self.state.log_hid_parse_error(raw);
    }
}

/// Bridges `AudioMixerHandle` edge events (`AltAudioState`, left/right nav split) into Continuity & LIFE logs.
pub struct DaemonMixerCallbacks {
    pub state: Arc<SharedRuntimeState>,
}

impl MixerCallbacks for DaemonMixerCallbacks {
    fn on_alt_audio_state(&self, active: bool, wait_ms: u64) {
        if active {
            cprx_life!("CARPLAY_ALT_AUDIO_STATE", "active=true wait_ms={wait_ms}");
        } else {
            cprx_life!("CARPLAY_ALT_AUDIO_STATE", "active=false");
        }
        self.state
            .continuity_out
            .push(ContinuityEvent::AltAudioState { active });
    }

    fn on_nav_split_state(&self, active: bool) {
        cprx_life!("CARPLAY_AUDIO_NAV_SPLIT", "active={active}");
    }

    fn on_auto_unduck(&self, reason: AutoUnduckReason) {
        let reason_str = match reason {
            AutoUnduckReason::AltGrace => "alt_grace",
            AutoUnduckReason::Watchdog => "watchdog",
        };
        cprx_life!("CARPLAY_AUDIO_UNDUCK", "reason={reason_str}");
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

/// Bridges `spawn_screen_receiver` lifecycle and cadence telemetry into daemon logs & iAP2 start.
pub(super) struct DaemonScreenCallbacks {
    pub(super) state: Arc<SharedRuntimeState>,
}

impl ScreenCallbacks for DaemonScreenCallbacks {
    fn on_vpu_attached(&self, mode: &str) {
        log::emit_boot_stage("vpu_client_attach", Some(mode));
        cprx_life!("VPU_ATTACHED", "mode={mode}");
    }

    fn on_accepted(&self, accepted: String) {
        cprx_life!("SCREEN_ACCEPTED", "{accepted}");
    }

    fn on_first_idr(&self, idr_bytes: usize) {
        log::emit_boot_stage("screen_first_idr", Some(&format!("{idr_bytes}B")));
        log::emit_boot_stage("first_idr", Some("screen"));
        cprx_life!("SCREEN_FIRST_IDR", "bytes={idr_bytes}");
        self.state.cancel_iap2_defer();
        if self.state.cfg.iap2.wifi_iap2 {
            self.state.session_ctl.start_wifi_iap2();
        }
    }

    fn on_cadence(&self, is_early: bool, cadence: String) {
        let tag = if is_early {
            "SCREEN_CADENCE_EARLY"
        } else {
            "SCREEN_CADENCE"
        };
        let (kplv_rx, ts_rx) = self
            .state
            .session_ctl
            .liveness_snapshot()
            .map(|s| (s.keepalive_rx, s.timesync_rx))
            .unwrap_or((0, 0));
        if let Some((avg_us, max_us)) = self.state.session_ctl.take_timesync_rtt_window() {
            let avg_t = avg_us / 100;
            let max_t = max_us / 100;
            cprx_life!(
                tag,
                "{cadence} kplv_rx={kplv_rx} ts_rx={ts_rx} ts_rtt_ms={}.{} ts_rtt_max_ms={}.{}",
                avg_t / 10,
                avg_t % 10,
                max_t / 10,
                max_t % 10
            );
        } else {
            cprx_life!(tag, "{cadence} kplv_rx={kplv_rx} ts_rx={ts_rx}");
        }
    }

    fn on_need_keyframe(&self) {
        self.state.request_keyframe();
    }

    fn on_activity(&self) {
        self.state.session_ctl.record_screen_activity();
    }

    fn on_closed(&self, reason: &str) {
        cprx_life!("SCREEN_CLOSED", "reason={reason}");
    }

    fn on_error(&self, err: String) {
        cprx_err!("SCREEN_ERROR: {err}");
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

fn enqueue_hid_pulse(pulses: &HidPulseQueue, spec: HidPulseSpec) -> bool {
    let label = spec.label;
    if pulses.enqueue(spec) {
        true
    } else {
        cprx_err!("SEND_HID_PULSE_DROP: action={label} reason=queue_full");
        false
    }
}

fn enqueue_1b_hid_pulse(
    pulses: &HidPulseQueue,
    label: &'static str,
    uuid: &'static str,
    code: u8,
) -> bool {
    enqueue_hid_pulse(
        pulses,
        HidPulseSpec::hid_report(
            label,
            uuid,
            vec![code],
            vec![0x00],
            Duration::from_millis(75),
        ),
    )
}

pub(super) fn dispatch_continuity_hid(
    tx: Option<ReverseEventSender>,
    pulses: &HidPulseQueue,
    action: CarPlayHidAction,
    soft_home_xy: (u16, u16),
    hid_mt: bool,
) -> bool {
    let sent = match tx {
        None => false,
        Some(tx) => match action {
            CarPlayHidAction::AcHomePulse => {
                // Synthetic 105 ms touch tap on the CarPlay dock Home button (works with HIGHFI_TOUCH+KNOBS).
                let down = build_touch_tap_report(hid_mt, true, soft_home_xy.0, soft_home_xy.1);
                let up = build_touch_tap_report(hid_mt, false, soft_home_xy.0, soft_home_xy.1);
                enqueue_hid_pulse(
                    pulses,
                    HidPulseSpec::hid_report(
                        "acHomePulse",
                        HID_TOUCH_UUID,
                        down,
                        up,
                        Duration::from_millis(105),
                    ),
                )
            }
            CarPlayHidAction::AcBack { pressed } => {
                let b0 = if pressed { 0x04 } else { 0x00 };
                tx.send_knob_hid_report_static(HID_KNOB_UUID, &[b0, 0, 0, 0])
            }
            CarPlayHidAction::SiriVoicePulse => enqueue_hid_pulse(
                pulses,
                HidPulseSpec::siri("siriVoicePulse", Duration::from_millis(110)),
            ),
            CarPlayHidAction::PlayPausePulse => {
                enqueue_1b_hid_pulse(pulses, "playPausePulse", HID_MEDIA_UUID, 0x03)
            }
            CarPlayHidAction::NextTrackPulse => {
                enqueue_1b_hid_pulse(pulses, "nextTrackPulse", HID_MEDIA_UUID, 0x04)
            }
            CarPlayHidAction::PrevTrackPulse => {
                enqueue_1b_hid_pulse(pulses, "prevTrackPulse", HID_MEDIA_UUID, 0x05)
            }
            CarPlayHidAction::CallAnswerPulse => {
                enqueue_1b_hid_pulse(pulses, "callAnswerPulse", HID_TELEPHONY_UUID, 0x01)
            }
            CarPlayHidAction::CallHangupPulse => {
                enqueue_1b_hid_pulse(pulses, "callHangupPulse", HID_TELEPHONY_UUID, 0x03)
            }
        },
    };
    cprx_life!("SEND_HID", "{}", format_send_hid_detail(action, sent));
    sent
}
