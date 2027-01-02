// SPDX-License-Identifier: GPL-3.0-or-later
//! Screen and RTP Audio stream setup/teardown helpers for `DaemonRtspCallbacks`.

use crate::session::SharedRuntimeState;
use crate::session::hid_sink::DaemonScreenCallbacks;
use crate::{cprx_err, cprx_life, log};
use cprx_media::mixer::MixerLane;
use cprx_media::rtp_audio::{
    RtpAudioEvent, RtpAudioStatsSnapshot, RtpAudioStreamConfig, RtpAudioStreamHandle,
    spawn_rtp_audio_stream,
};
use cprx_media::screen::{ScreenStreamConfig, spawn_screen_receiver};
use cprx_rtsp::server::{AudioStreamPorts, AudioStreamSetup, ScreenStreamSetup};
use std::io;
use std::sync::Arc;

pub(super) fn log_close_audio(
    stream_type: u8,
    lane: MixerLane,
    s: RtpAudioStatsSnapshot,
    alt_underruns_delta: u32,
) {
    let alt_suffix = if stream_type == 101 || lane == MixerLane::AltPrompt {
        format!(" alt_underruns={alt_underruns_delta}")
    } else {
        String::new()
    };
    cprx_life!(
        "CARPLAY_CLOSE_AUDIO",
        "stream_type={stream_type} rx_pkts={} rx_frames={} ctrl_rx_pkts={} max_peak_i16={} decrypt_errs={} decode_errs={} rtp_ooo={} rtp_lost={} rtp_rtx_tx={} rtp_rtx_ok={}{alt_suffix}",
        s.rx_packets,
        s.rx_frames,
        s.ctrl_rx_packets,
        s.max_peak_i16,
        s.decrypt_errs,
        s.decode_errs,
        s.rtp_ooo,
        s.rtp_lost,
        s.rtp_rtx_tx,
        s.rtp_rtx_ok
    );
}

pub(super) fn setup_screen(
    state: &Arc<SharedRuntimeState>,
    setup: ScreenStreamSetup,
) -> io::Result<u16> {
    teardown_screen(state);
    let scfg = ScreenStreamConfig {
        shared_secret: setup.shared_secret,
        stream_connection_id: setup.stream_connection_id,
        vpu_stream_sock: state.cfg.vpu_stream_sock.clone(),
        screen_rcvbuf: state.cfg.display.screen_rcvbuf,
    };
    let (port, handle) = spawn_screen_receiver(
        scfg,
        DaemonScreenCallbacks {
            state: Arc::clone(state),
        },
    )?;
    state.media.replace_screen(handle);
    let all_keys = setup.raw_keys.join(",");
    log::emit_boot_stage("setup_screen", Some(&format!("port={port}")));
    cprx_life!(
        "SCREEN_SETUP",
        "data_port={port} conn_id={} latency_ms={:?} all_keys={all_keys}",
        setup.stream_connection_id,
        setup.latency_ms
    );
    Ok(port)
}

pub(super) fn teardown_screen(state: &SharedRuntimeState) {
    if let Some(h) = state.media.take_screen() {
        h.mark_expect_teardown();
        h.stop();
    }
}

pub(super) fn setup_audio(
    state: &SharedRuntimeState,
    setup: AudioStreamSetup,
) -> io::Result<AudioStreamPorts> {
    let mixer = state
        .audio_mixer()
        .ok_or_else(|| io::Error::other("audio mixer not initialized"))?;

    // Tear down any existing stream of the same type cleanly before re-opening.
    teardown_audio(state, setup.stream_type);

    let rtp_cfg = RtpAudioStreamConfig {
        stream_type: setup.stream_type,
        stream_connection_id: setup.stream_connection_id,
        audio_format: setup.audio_format,
        audio_type: setup.audio_type.clone(),
        input: setup.input,
        spf: setup.spf,
        peer_ip: setup.peer_ip,
        peer_scope_id: setup.peer_scope_id,
        peer_data_port: setup.peer_data_port,
        peer_control_port: setup.peer_control_port,
        shared_secret: setup.shared_secret,
        alsa_dev: state.cfg.audio.alsa_dev.clone(),
        mic_tx_sndbuf: state.cfg.audio.mic_tx_sndbuf,
        telephony_aec: state.cfg.audio.telephony_aec,
    };
    let (ports, handle) = spawn_rtp_audio_stream(rtp_cfg, mixer, |ev| match ev {
        RtpAudioEvent::Life { tag, detail } => cprx_life!(tag, "{detail}"),
        RtpAudioEvent::Error(msg) => cprx_err!("{msg}"),
    })?;
    let all_keys = setup.raw_keys.join(",");
    cprx_life!(
        "CARPLAY_OPEN_AUDIO",
        "stream_type={} audio_type={} duplex={} format=0x{:x} spf={} latency_ms={} ct={:?} peer_data_port={:?} peer_ctrl_port={:?} audio_buf_sz={:?} lane={:?} data_port={} ctrl_port={:?} all_keys={all_keys}",
        setup.stream_type,
        setup.audio_type,
        setup.input,
        setup.audio_format,
        setup.spf,
        setup.audio_latency_ms,
        setup.ct,
        setup.peer_data_port,
        setup.peer_control_port,
        setup.audio_buffer_size,
        handle.lane,
        ports.data_port,
        ports.control_port
    );
    state.media.push_audio_stream(handle);
    Ok(AudioStreamPorts {
        data_port: ports.data_port,
        control_port: ports.control_port,
    })
}

fn close_audio_streams(state: &SharedRuntimeState, streams: Vec<RtpAudioStreamHandle>) {
    for h in &streams {
        h.stop();
    }
    let alt_underruns_now = state
        .audio_mixer()
        .map(|m| m.alt_underrun_count())
        .unwrap_or(0);
    for h in streams {
        let s = h.stats_snapshot();
        let alt_delta = alt_underruns_now.saturating_sub(h.alt_underruns_start);
        log_close_audio(h.stream_type, h.lane, s, alt_delta);
    }
}

pub(super) fn teardown_audio(state: &SharedRuntimeState, stream_type: u8) {
    close_audio_streams(state, state.media.remove_audio_streams_by_type(stream_type));
}

pub(super) fn close_all_audio_streams(state: &SharedRuntimeState) {
    close_audio_streams(state, state.media.drain_audio_streams());
}
