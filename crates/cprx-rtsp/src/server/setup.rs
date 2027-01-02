// SPDX-License-Identifier: GPL-3.0-or-later
//! RTSP `SETUP` dispatch for initial session channel bring-up and Screen/Audio media streams.

use super::callbacks::{AudioStreamSetup, RtspCallbacks, ScreenStreamSetup};
use super::control::ActiveSessionControl;
use crate::bplist::Plist;
use crate::events::{
    EventTelemetryCallback, EventTelemetryKind, ReverseEventSender,
    spawn_reverse_event_channel_with_drag_cap,
};
use crate::rtsp_wire::{SessionLiveness, SessionStopSignal};
use crate::timesync::{
    TimeSyncBoostHandle, TimeSyncConfig, TimeSyncPeer, spawn_keepalive_sink,
    spawn_timesync_with_config,
};
use std::net::IpAddr;
use std::sync::Arc;

pub(super) struct SetupContext<'a> {
    pub(super) peer_ip: IpAddr,
    pub(super) peer_scope: u32,
    pub(super) secret: [u8; 32],
    pub(super) device_name: &'a mut Option<String>,
    pub(super) event_tx: &'a mut Option<ReverseEventSender>,
    pub(super) timesync_boost: &'a mut Option<TimeSyncBoostHandle>,
    pub(super) session_ctl: &'a ActiveSessionControl,
    pub(super) sess_stop: &'a Arc<SessionStopSignal>,
    pub(super) liveness: &'a Arc<SessionLiveness>,
    pub(super) cb: &'a Arc<dyn RtspCallbacks>,
}

fn extract_sanitized_plist_keys(pl: &Plist) -> Vec<String> {
    let mut keys: Vec<String> = match pl {
        Plist::Dict(entries) => entries
            .iter()
            .take(32)
            .map(|(k, _)| {
                k.chars()
                    .take(48)
                    .map(|c| {
                        if c.is_ascii_graphic() && c != ',' {
                            c
                        } else {
                            '_'
                        }
                    })
                    .collect()
            })
            .collect(),
        _ => Vec::new(),
    };
    keys.sort();
    keys
}

fn setup_screen_stream(
    s: &Plist,
    conn_id_val: Plist,
    conn_id_u64: u64,
    ts_cfg: TimeSyncConfig,
    ctx: &SetupContext<'_>,
) -> Option<Plist> {
    if let Some(ref boost) = *ctx.timesync_boost {
        boost.boost_for(ts_cfg.boost_duration());
    }
    let raw_keys = extract_sanitized_plist_keys(s);
    let all_keys = raw_keys.join(",");
    let screen_setup = ScreenStreamSetup {
        stream_connection_id: conn_id_u64,
        latency_ms: s.get("latencyMs").and_then(Plist::as_u64),
        raw_keys,
        shared_secret: ctx.secret,
    };
    match ctx.cb.on_setup_screen(screen_setup) {
        Ok(data_port) => {
            if let Some(ref boost) = *ctx.timesync_boost {
                boost.set_screen_active(true);
            }
            Some(Plist::dict(vec![
                ("type", Plist::UInt(110)),
                ("dataPort", Plist::UInt(u64::from(data_port))),
                ("streamConnectionID", conn_id_val),
            ]))
        }
        Err(e) => {
            ctx.cb.on_log_warn(&format!(
                "SETUP_SCREEN_FAILED: stream_type=110 all_keys={all_keys} err={e}"
            ));
            None
        }
    }
}

fn setup_audio_stream(
    s: &Plist,
    stype: u8,
    conn_id_val: Plist,
    conn_id_u64: u64,
    ts_cfg: TimeSyncConfig,
    ctx: &SetupContext<'_>,
) -> Option<Plist> {
    let raw_keys = extract_sanitized_plist_keys(s);
    let all_keys = raw_keys.join(",");
    let audio_format = s.get("audioFormat").and_then(Plist::as_u64).unwrap_or(0);
    let audio_type = s
        .get("audioType")
        .and_then(Plist::as_str)
        .unwrap_or("default")
        .to_string();
    let ct = s.get("ct").and_then(Plist::as_u64);
    let input = s.get("input").and_then(Plist::as_bool).unwrap_or(false);
    if stype == 100
        && (input || audio_type == "speechRecognition" || audio_type == "telephony")
        && let Some(ref boost) = *ctx.timesync_boost
    {
        boost.boost_for(ts_cfg.boost_duration());
    }
    let setup = AudioStreamSetup {
        stream_type: stype,
        stream_connection_id: conn_id_u64,
        audio_format,
        audio_type: audio_type.clone(),
        audio_latency_ms: s
            .get("audioLatencyMs")
            .or_else(|| s.get("latencyMs"))
            .and_then(Plist::as_u64)
            .unwrap_or(50),
        input,
        spf: s.get("spf").and_then(Plist::as_u64).unwrap_or(0) as u32,
        ct,
        audio_buffer_size: s.get("audioBufferSize").and_then(Plist::as_u64),
        raw_keys,
        peer_ip: ctx.peer_ip,
        peer_scope_id: ctx.peer_scope,
        peer_data_port: s.get("dataPort").and_then(Plist::as_u64).map(|p| p as u16),
        peer_control_port: s
            .get("controlPort")
            .and_then(Plist::as_u64)
            .map(|p| p as u16),
        shared_secret: ctx.secret,
    };
    match ctx.cb.on_setup_audio(setup) {
        Ok(ports) => {
            let mut entry = vec![
                ("type", Plist::UInt(u64::from(stype))),
                ("dataPort", Plist::UInt(u64::from(ports.data_port))),
            ];
            if let Some(ctrl_port) = ports.control_port {
                entry.push(("controlPort", Plist::UInt(u64::from(ctrl_port))));
            }
            entry.push(("streamConnectionID", conn_id_val));
            Some(Plist::dict(entry))
        }
        Err(e) => {
            ctx.cb.on_log_warn(&format!(
                "SETUP_AUDIO_FAILED: stream_type={stype} audio_type={audio_type:?} format=0x{audio_format:x} ct={ct:?} all_keys={all_keys} err={e}"
            ));
            None
        }
    }
}

fn handle_stream_setup(streams: &[Plist], ts_cfg: TimeSyncConfig, ctx: &SetupContext<'_>) -> Plist {
    let mut resp_streams = Vec::with_capacity(streams.len());

    for s in streams {
        let stype = s.get("type").and_then(Plist::as_u64).unwrap_or(0) as u8;
        let conn_id_val = s
            .get("streamConnectionID")
            .cloned()
            .unwrap_or(Plist::UInt(0));
        let conn_id_u64 = conn_id_val
            .as_u64()
            .or_else(|| conn_id_val.as_i64().map(|v| v as u64))
            .unwrap_or(0);

        match stype {
            110 => {
                if let Some(entry) = setup_screen_stream(s, conn_id_val, conn_id_u64, ts_cfg, ctx) {
                    resp_streams.push(entry);
                }
            }
            100..=102 => {
                if let Some(entry) =
                    setup_audio_stream(s, stype, conn_id_val, conn_id_u64, ts_cfg, ctx)
                {
                    resp_streams.push(entry);
                }
            }
            other => {
                let all_keys = extract_sanitized_plist_keys(s).join(",");
                let audio_format = s.get("audioFormat").and_then(Plist::as_u64).unwrap_or(0);
                let ct = s.get("ct").and_then(Plist::as_u64);
                ctx.cb.on_log_warn(&format!(
                    "SETUP_STREAM_UNKNOWN: stream_type={other} format=0x{audio_format:x} ct={ct:?} all_keys={all_keys}"
                ));
            }
        }
    }
    Plist::dict(vec![("streams", Plist::Array(resp_streams))])
}

fn handle_initial_session_setup(
    req_pl: &Plist,
    ts_cfg: TimeSyncConfig,
    ctx: &mut SetupContext<'_>,
) -> Result<Plist, String> {
    if let Some(name) = req_pl.get("name").and_then(Plist::as_str) {
        *ctx.device_name = Some(name.to_string());
    }
    ctx.cb.on_rtsp_setup_start(ctx.device_name.as_deref());

    let peer_timing_port = req_pl
        .get("timingPort")
        .and_then(Plist::as_u64)
        .unwrap_or(0) as u16;

    let cb_ev = Arc::clone(ctx.cb);
    let on_event_log: EventTelemetryCallback =
        Arc::new(move |kind, detail| cb_ev.on_event_telemetry(kind, detail));
    let (event_port, tx) = spawn_reverse_event_channel_with_drag_cap(
        ctx.secret,
        ctx.cb.ev_ac_vo(),
        ctx.cb.touch_drag_max_inflight(),
        Arc::clone(ctx.sess_stop),
        Arc::clone(ctx.liveness),
        Some(on_event_log),
    )
    .map_err(|e| format!("spawn reverse event channel: {e}"))?;
    if !ctx.session_ctl.set_event_tx(ctx.sess_stop, tx.clone()) {
        return Err("session superseded before reverse event channel install".into());
    }
    *ctx.event_tx = Some(tx);

    let cb_ts = Arc::clone(ctx.cb);
    let boost = TimeSyncBoostHandle::new();
    let timing_port = spawn_timesync_with_config(
        TimeSyncPeer {
            ip: ctx.peer_ip,
            scope_id: ctx.peer_scope,
            timing_port: peer_timing_port,
        },
        Arc::clone(ctx.sess_stop),
        Arc::clone(ctx.liveness),
        ts_cfg,
        boost.clone(),
        move |msg| cb_ts.on_log_info(msg),
    )
    .map_err(|e| format!("spawn timesync worker: {e}"))?;
    if !ctx
        .session_ctl
        .set_timesync_boost(ctx.sess_stop, boost.clone())
    {
        return Err("session superseded before timesync boost install".into());
    }
    ctx.cb.on_event_telemetry(
        EventTelemetryKind::TimeSyncCadence,
        &ts_cfg.format_summary(),
    );
    *ctx.timesync_boost = Some(boost);

    let keep_alive_port = spawn_keepalive_sink(
        ctx.peer_ip,
        Arc::clone(ctx.sess_stop),
        Arc::clone(ctx.liveness),
    )
    .map_err(|e| format!("spawn keepalive sink: {e}"))?;

    let mut resp = vec![
        ("eventPort", Plist::UInt(u64::from(event_port))),
        ("timingPort", Plist::UInt(u64::from(timing_port))),
        ("keepAlivePort", Plist::UInt(u64::from(keep_alive_port))),
    ];
    if let Some(req_feats) = req_pl.get("features").and_then(Plist::as_array) {
        let supported: Vec<Plist> = req_feats
            .iter()
            .filter_map(|f| f.as_str())
            .filter(|s| matches!(*s, "vocoderInfo" | "enhancedRequestCarUI"))
            .map(|s| Plist::String(s.to_string()))
            .collect();
        if !supported.is_empty() {
            resp.push(("enabledFeatures", Plist::Array(supported)));
        }
    }
    Ok(Plist::dict(resp))
}

pub(super) fn handle_setup(req_pl: &Plist, ctx: &mut SetupContext<'_>) -> Result<Plist, String> {
    let ts_cfg = ctx.cb.timesync_config().sanitized();
    if let Some(streams) = req_pl.get("streams").and_then(Plist::as_array) {
        return Ok(handle_stream_setup(streams, ts_cfg, ctx));
    }
    handle_initial_session_setup(req_pl, ts_cfg, ctx)
}
