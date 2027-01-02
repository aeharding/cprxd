// SPDX-License-Identifier: GPL-3.0-or-later
//! Inbound `POST /command` dispatcher (`modesChanged`, `changeModes`, `requestUI`, audio ducking,
//! `disableBluetooth`, and in-session Wi-Fi iAP2 `iAPSendMessage`).

use super::callbacks::{DisableBluetoothAction, RtspCallbacks};
use super::control::{ActiveSessionControl, InboundMainAudioAction};
use super::modes::{WireModesState, build_change_modes_plist};
use crate::bplist::{self, Plist};
use crate::events::{EventPriority, ReverseEventSender};
use crate::rtsp_wire::{RtspRequest, SessionStopSignal};
use crate::timesync::TimeSyncBoostHandle;
use cprx_iap2::control::Iap2ControlSession;
use cprx_iap2::link::{Iap2Link, LinkStreamParser};
use cprx_mfi::MfiProvider;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Encapsulated in-session Wi-Fi iAP2 link/parser/control channel state.
pub(super) struct WifiIap2Channel {
    link: Arc<Mutex<Option<Iap2Link>>>,
    parser: LinkStreamParser,
    ctrl: Option<Iap2ControlSession>,
}

impl WifiIap2Channel {
    pub(super) fn new(ctrl: Option<Iap2ControlSession>) -> Self {
        Self {
            link: Arc::new(Mutex::new(None)),
            parser: LinkStreamParser::default(),
            ctrl,
        }
    }

    pub(super) fn shared_link(&self) -> &Arc<Mutex<Option<Iap2Link>>> {
        &self.link
    }

    fn handle_message(
        &mut self,
        data: &[u8],
        tx: &ReverseEventSender,
        mfi: &dyn MfiProvider,
        cb: &dyn RtspCallbacks,
    ) {
        let Some(ctrl) = self.ctrl.as_mut() else {
            cb.on_log_warn("WIFI_IAP2_DROP: Wi-Fi iAP2 control session disabled");
            return;
        };
        let mut link_guard = self.link.lock().unwrap_or_else(|p| p.into_inner());
        let link = link_guard.get_or_insert_with(|| Iap2Link::new(0x01));

        // Never echo IAP2_DETECT back in a loop; LinkStreamParser + link.on_item(Detect)
        // transitions cleanly from Detecting -> SynSent (sending Link SYN once).
        self.parser.push(data);
        while let Some(item) = self.parser.next_item() {
            let (link_tx, csm_opt) = link.on_item(item);
            for raw in link_tx {
                if !tx.send_iap2_message(&raw) {
                    cb.on_log_warn("WIFI_IAP2_TX_DROP: reverse event channel closed (link)");
                }
            }
            if let Some(csm_bytes) = csm_opt {
                match ctrl.handle_message(&csm_bytes, mfi) {
                    Ok((replies, events)) => {
                        for r in replies {
                            let framed = link.send_control_payload(&r);
                            if !tx.send_iap2_message(&framed) {
                                cb.on_log_warn(
                                    "WIFI_IAP2_TX_DROP: reverse event channel closed (csm)",
                                );
                            }
                        }
                        for ev in events {
                            cb.on_wifi_iap2_event(ev);
                        }
                    }
                    Err(e) => {
                        cb.on_log_warn(&format!("WIFI_IAP2_CSM_ERR: {e}"));
                    }
                }
            }
        }
    }
}

pub(super) struct CommandContext<'a> {
    pub(super) session_id: u64,
    pub(super) verified_controller_id: Option<&'a str>,
    pub(super) peer_ip: IpAddr,
    pub(super) modes: &'a Arc<Mutex<WireModesState>>,
    pub(super) session_ctl: &'a ActiveSessionControl,
    pub(super) sess_stop: &'a Arc<SessionStopSignal>,
    pub(super) event_tx: &'a Option<ReverseEventSender>,
    pub(super) timesync_boost: Option<&'a TimeSyncBoostHandle>,
    pub(super) wifi_iap2: &'a mut WifiIap2Channel,
    pub(super) mfi: Option<&'a dyn MfiProvider>,
    pub(super) cb: &'a dyn RtspCallbacks,
    pub(super) reject_reason: &'a mut Option<&'static str>,
}

fn status_ok() -> Plist {
    Plist::dict(vec![("status", Plist::Int(0))])
}

fn params_updates_screen_resource(params: &Plist) -> bool {
    params
        .get("resources")
        .and_then(Plist::as_array)
        .is_some_and(|resources| {
            resources
                .iter()
                .any(|r| r.get("resourceID").and_then(Plist::as_u64) == Some(1))
        })
}

fn report_inbound_main_audio_action(action: InboundMainAudioAction, cb: &dyn RtspCallbacks) {
    match action {
        InboundMainAudioAction::None => {}
        InboundMainAudioAction::HeldChangeModes => {
            cb.on_main_audio_hold("trigger=inbound_change_modes action=hold_accessory");
        }
        InboundMainAudioAction::ReborrowSent { attempt } => {
            cb.on_main_audio_hold(&format!(
                "trigger=inbound_modes_changed action=reborrow_borrow_never attempt={attempt}"
            ));
        }
        InboundMainAudioAction::ReborrowDropped { attempt } => {
            cb.on_main_audio_hold(&format!(
                "trigger=inbound_modes_changed action=reborrow_borrow_never_dropped attempt={attempt}"
            ));
        }
        InboundMainAudioAction::ReborrowCooldown => {
            cb.on_main_audio_hold("trigger=inbound_modes_changed action=reborrow_cooldown");
        }
        InboundMainAudioAction::ReborrowBudgetExhausted => {
            cb.on_main_audio_hold("trigger=inbound_modes_changed action=reborrow_budget_exhausted");
        }
    }
}

fn apply_modes_update(
    ctx: &CommandContext<'_>,
    params: Option<&Plist>,
    is_change_modes: bool,
    now: Instant,
) -> WireModesState {
    let Some(p) = params else {
        return ctx.modes.lock().unwrap_or_else(|e| e.into_inner()).clone();
    };
    let updates_screen = params_updates_screen_resource(p);
    let out = ctx.session_ctl.apply_inbound_modes_command(
        ctx.sess_stop,
        ctx.modes,
        p,
        is_change_modes,
        now,
    );
    let cur_speech = out.snap.speech_entity != 0;
    let cur_screen = out.snap.screen_entity == 1;
    if let Some(boost) = ctx.timesync_boost {
        let was_screen = boost.is_screen_active();
        boost.set_speech_active(cur_speech);
        if updates_screen {
            boost.set_screen_active(cur_screen);
        }
        if (!out.prev_speech && cur_speech) || (updates_screen && !was_screen && cur_screen) {
            boost.boost_for(ctx.cb.timesync_config().sanitized().boost_duration());
        }
    }
    report_inbound_main_audio_action(out.action, ctx.cb);
    ctx.cb.on_modes_changed(&out.snap);
    out.snap
}

fn parse_duck_duration_ms(params: Option<&Plist>) -> f64 {
    params
        .and_then(|p| {
            p.get("durationMs").and_then(Plist::as_f64).or_else(|| {
                p.get("durationSecs")
                    .and_then(Plist::as_f64)
                    .map(|s| s * 1000.0)
            })
        })
        .unwrap_or(500.0)
}

fn handle_request_ui(ctx: &CommandContext<'_>) {
    // Peer -> Accessory: user tapped the OEM Return Icon inside CarPlay.
    if ctx.cb.oem_return_take_screen()
        && let Some(tx) = ctx.event_tx
    {
        let take_screen = build_change_modes_plist(Some((1, 100, 100)), None, None, None, None);
        if !tx.send_command("changeModes", take_screen, EventPriority::Control) {
            ctx.cb
                .on_log_warn("OEM_RETURN_TAKE_SCREEN_DROP: reverse event channel closed");
        }
    }
    let snap = ctx.modes.lock().unwrap_or_else(|e| e.into_inner()).clone();
    ctx.cb.on_oem_return_icon(&snap);
}

fn handle_wifi_iap2_message(params: Option<&Plist>, ctx: &mut CommandContext<'_>) {
    let Some(data) = params.and_then(|p| p.get("data")).and_then(Plist::as_data) else {
        ctx.cb
            .on_log_warn("WIFI_IAP2_DROP: iAPSendMessage missing data payload");
        return;
    };
    let Some(tx) = ctx.event_tx.as_ref() else {
        ctx.cb
            .on_log_warn("WIFI_IAP2_DROP: reverse event channel not ready");
        return;
    };
    let Some(mfi_prov) = ctx.mfi else {
        ctx.cb
            .on_log_warn("WIFI_IAP2_DROP: MFi provider unavailable");
        return;
    };
    ctx.wifi_iap2.handle_message(data, tx, mfi_prov, ctx.cb);
}

pub(super) fn handle_command(req: &RtspRequest, ctx: &mut CommandContext<'_>) -> Plist {
    handle_command_at(req, ctx, Instant::now())
}

pub(super) fn handle_command_at(
    req: &RtspRequest,
    ctx: &mut CommandContext<'_>,
    now: Instant,
) -> Plist {
    let pl = match bplist::decode(&req.body) {
        Ok(pl) => pl,
        Err(e) => {
            ctx.cb.on_log_warn(&format!(
                "COMMAND_BPLIST_DECODE_ERR: len={} err={e}",
                req.body.len()
            ));
            return status_ok();
        }
    };
    let cmd_type = pl.get("type").and_then(Plist::as_str).unwrap_or("");
    let params = pl.get("params");

    match cmd_type {
        "modesChanged" => {
            let _ = apply_modes_update(ctx, params, false, now);
            status_ok()
        }
        "changeModes" => {
            let snap = apply_modes_update(ctx, params, true, now);
            Plist::dict(vec![("status", Plist::Int(0)), ("params", snap.to_plist())])
        }
        "requestUI" => {
            handle_request_ui(ctx);
            status_ok()
        }
        "hidSetInputMode" => {
            if let Some(p) = params {
                let uuid = p.get("uuid").and_then(Plist::as_str).unwrap_or("");
                let mode = p.get("hidInputMode").and_then(Plist::as_u64).unwrap_or(0) as u8;
                ctx.cb.on_hid_set_input_mode(uuid, mode);
            }
            status_ok()
        }
        "duckAudio" => {
            // AirPlay `duckAudio` sends `volume` in dB attenuation (-144..0 dB, default -14 dB).
            let vol_db = params
                .and_then(|p| p.get("volume"))
                .and_then(Plist::as_f64)
                .unwrap_or(-14.0);
            ctx.cb.on_duck_audio(vol_db, parse_duck_duration_ms(params));
            status_ok()
        }
        "unduckAudio" => {
            let vol_db = params
                .and_then(|p| p.get("volume"))
                .and_then(Plist::as_f64)
                .unwrap_or(0.0);
            ctx.cb
                .on_unduck_audio(vol_db, parse_duck_duration_ms(params));
            status_ok()
        }
        "flushAudio" => {
            ctx.cb.on_flush_audio();
            status_ok()
        }
        "disableBluetooth" => {
            let dev_id = params
                .and_then(|p| p.get("deviceID"))
                .and_then(Plist::as_str)
                .unwrap_or("");
            match ctx.cb.on_disable_bluetooth(
                ctx.session_id,
                ctx.verified_controller_id,
                ctx.peer_ip,
                dev_id,
            ) {
                DisableBluetoothAction::Continue => status_ok(),
                DisableBluetoothAction::RejectImposter => {
                    *ctx.reject_reason = Some("imposter_bt_mismatch");
                    Plist::dict(vec![("status", Plist::Int(-6700))])
                }
            }
        }
        "iAPSendMessage" => {
            handle_wifi_iap2_message(params, ctx);
            status_ok()
        }
        _ => status_ok(),
    }
}
