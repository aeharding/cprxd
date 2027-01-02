// SPDX-License-Identifier: GPL-3.0-or-later
//! Single-thread multiplexed `poll(2)` downlink RTP audio & RTCP `controlPort` RX worker.

use super::wire::{
    decrypt_rtcp_retransmit_in_place, decrypt_rtp_in_place, ip_matches_peer, mono_ms,
    resolve_peer_udp_addr,
};
use super::{
    AUDIO_RX_ERR_LOG_INTERVAL, AudioRxErrLimiter, BoundCtrlSocket, RTCP_PT_AUDIO_SYNC,
    RTCP_PT_RETRANSMIT_RESP, RTP_AAC_MAX_CONCEAL, RTP_MIN_ENC_PACKET_LEN, ReorderAction,
    ReorderDeltas, RtpAudioEvent, RtpAudioStreamConfig, RtpReorderBuffer, RtpStreamShared,
    encode_rtcp_retransmit_request, format_hex_prefix, peak_abs_i16, rtp_seq_advance,
    synthesize_aac_concealment_pcm, wire_packet_type_for_log,
};
use crate::codecs::{AudioCodecKind, AudioFormatSpec, DownlinkDecoder, Stereo48kResampler};
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::os::unix::io::AsRawFd;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::Instant;

#[derive(Default)]
struct RxLogMilestones {
    rx_logged: bool,
    signal_logged: bool,
    ctrl_rx_logged: bool,
}

pub(super) struct RtpRxWorker<FEvent: Fn(RtpAudioEvent)> {
    stype: u8,
    spec: AudioFormatSpec,
    dec_rate: u32,
    use_reorder: bool,
    rx_key: [u8; 32],
    peer_ip: IpAddr,
    peer_scope_id: u32,
    sock: UdpSocket,
    ctrl_sock: Option<UdpSocket>,
    ctrl_sock_is_v6: bool,
    peer_ctrl_addr: Option<SocketAddr>,
    shared: Arc<RtpStreamShared>,
    on_event: Arc<FEvent>,
    decoder: DownlinkDecoder,
    resampler: Stereo48kResampler,
    pcm_raw: Vec<i16>,
    pcm_48k: Vec<i16>,
    last_seq: Option<u16>,
    reorder: RtpReorderBuffer,
    reorder_actions: Vec<ReorderAction>,
    last_decoded_lr: (i16, i16),
    ch_div: usize,
    aac_conceal_frames: usize,
    logged: RxLogMilestones,
    decrypt_err_lim: AudioRxErrLimiter,
    decode_err_lim: AudioRxErrLimiter,
}

impl<FEvent: Fn(RtpAudioEvent)> RtpRxWorker<FEvent> {
    fn maybe_latch_peer_ctrl_addr(&mut self, src: SocketAddr, ctrl_is_v6: bool) {
        if self.peer_ctrl_addr.is_some()
            || src.port() == 0
            || !ip_matches_peer(src.ip(), self.peer_ip)
        {
            return;
        }
        let canon = cprx_os::socket::normalize_ip(src.ip());
        if !ctrl_is_v6 && canon.is_ipv6() {
            return;
        }
        let scope = match src {
            SocketAddr::V6(v6) if v6.scope_id() != 0 => v6.scope_id(),
            _ => self.peer_scope_id,
        };
        self.peer_ctrl_addr = Some(resolve_peer_udp_addr(canon, scope, src.port(), ctrl_is_v6));
    }

    fn send_rtx_req(&self, first_seq: u16, count: u16) -> bool {
        if let (Some(cs), Some(peer_addr)) = (self.ctrl_sock.as_ref(), self.peer_ctrl_addr) {
            let wire = encode_rtcp_retransmit_request(first_seq, count);
            cs.send_to(&wire, peer_addr).is_ok()
        } else {
            false
        }
    }

    fn decode_and_push(&mut self, payload: &[u8]) {
        match self.decoder.decode(payload, &mut self.pcm_raw) {
            Ok(()) if !self.pcm_raw.is_empty() => {
                if self.spec.channels >= 2 && self.pcm_raw.len() >= 2 {
                    self.last_decoded_lr = (
                        self.pcm_raw[self.pcm_raw.len() - 2],
                        self.pcm_raw[self.pcm_raw.len() - 1],
                    );
                } else if let Some(&s) = self.pcm_raw.last() {
                    self.last_decoded_lr = (s, s);
                }
                let pkt_peak = peak_abs_i16(&self.pcm_raw);
                let rx_pkts = self
                    .shared
                    .stats
                    .record_decoded(self.pcm_raw.len() / self.ch_div, pkt_peak);
                if !self.logged.rx_logged {
                    self.logged.rx_logged = true;
                    if pkt_peak > 0 {
                        self.logged.signal_logged = true;
                    }
                    (self.on_event)(RtpAudioEvent::Life {
                        tag: "CARPLAY_AUDIO_RX_ACTIVE",
                        detail: format!(
                            "stream_type={} codec={:?} rate={} dec_rate={} ch={} samples={} peak_i16={} lane={:?}",
                            self.stype,
                            self.spec.codec,
                            self.spec.sample_rate,
                            self.dec_rate,
                            self.spec.channels,
                            self.pcm_raw.len(),
                            pkt_peak,
                            self.shared.lane
                        ),
                    });
                } else if !self.logged.signal_logged && pkt_peak > 0 {
                    self.logged.signal_logged = true;
                    (self.on_event)(RtpAudioEvent::Life {
                        tag: "CARPLAY_AUDIO_RX_SIGNAL",
                        detail: format!(
                            "stream_type={} peak_i16={pkt_peak} after_pkts={rx_pkts} lane={:?}",
                            self.stype, self.shared.lane
                        ),
                    });
                }
                self.resampler.process(&self.pcm_raw, &mut self.pcm_48k);
                self.shared.mixer.push_pcm(self.shared.lane, &self.pcm_48k);
            }
            Ok(()) => {}
            Err(e) => {
                self.shared.stats.inc_decode_err();
                if let Some(suppressed) = self.decode_err_lim.record(Instant::now()) {
                    let hex_prefix = format_hex_prefix(payload, 16);
                    (self.on_event)(RtpAudioEvent::Error(format!(
                        "AUDIO_RX_ERR: stream_type={} kind=decode codec={:?} payload_len={} hex_prefix={hex_prefix} err={e} suppressed={suppressed}",
                        self.stype,
                        self.spec.codec,
                        payload.len()
                    )));
                }
            }
        }
    }

    fn conceal_missing(&mut self, missing: u16) {
        if self.spec.codec == AudioCodecKind::Opus && (1..=3).contains(&missing) {
            for _ in 0..missing {
                if self.decoder.decode_plc(&mut self.pcm_raw) && !self.pcm_raw.is_empty() {
                    self.resampler.process(&self.pcm_raw, &mut self.pcm_48k);
                    self.shared.mixer.push_pcm(self.shared.lane, &self.pcm_48k);
                }
            }
        } else if self.spec.codec == AudioCodecKind::AacLc && missing > 0 {
            // Conceal up to `RTP_AAC_MAX_CONCEAL` (3) unrecovered AAC-LC packets with a
            // smooth 64-sample fade-out -> silence so small RF losses preserve exact
            // sample-clock timing and never slowly drain the Media ring!
            let n_fill = missing.min(RTP_AAC_MAX_CONCEAL);
            for _ in 0..n_fill {
                synthesize_aac_concealment_pcm(
                    self.last_decoded_lr.0,
                    self.last_decoded_lr.1,
                    self.spec.channels,
                    self.aac_conceal_frames,
                    &mut self.pcm_raw,
                );
                self.last_decoded_lr = (0, 0);
                self.resampler.process(&self.pcm_raw, &mut self.pcm_48k);
                self.shared.mixer.push_pcm(self.shared.lane, &self.pcm_48k);
            }
        }
    }

    fn apply_reorder_actions(&mut self, deltas: ReorderDeltas) {
        self.shared.stats.add_rtp_ooo(deltas.ooo);
        self.shared.stats.add_rtp_lost(deltas.lost);
        for _ in 0..deltas.rtx_ok {
            self.shared.stats.inc_rtp_rtx_ok();
        }
        let mut actions = std::mem::take(&mut self.reorder_actions);
        for action in actions.drain(..) {
            match action {
                ReorderAction::Deliver { payload, .. } => self.decode_and_push(&payload),
                ReorderAction::SendRtx { first_seq, count } => {
                    if self.send_rtx_req(first_seq, count) {
                        self.shared.stats.inc_rtp_rtx_tx();
                    }
                }
                ReorderAction::LostGap { count, .. } => self.conceal_missing(count),
            }
        }
        self.reorder_actions = actions;
    }

    fn record_decrypt_err(&mut self, raw_pkt: &[u8], from_rtx: bool) {
        self.shared.stats.inc_decrypt_err();
        if let Some(suppressed) = self.decrypt_err_lim.record(Instant::now()) {
            let hdr0 = raw_pkt.first().copied().unwrap_or(0);
            let hdr1 = raw_pkt.get(1).copied().unwrap_or(0);
            let pt = wire_packet_type_for_log(hdr1, from_rtx);
            let hex_prefix = format_hex_prefix(raw_pkt, 16);
            (self.on_event)(RtpAudioEvent::Error(format!(
                "AUDIO_RX_ERR: stream_type={} kind=decrypt from_rtx={from_rtx} pkt_len={} hdr0=0x{hdr0:02x} pt=0x{pt:02x} hex_prefix={hex_prefix} suppressed={suppressed}",
                self.stype,
                raw_pkt.len(),
            )));
        }
    }

    fn process_decrypted_rtp(&mut self, seq: u16, payload: &[u8], from_rtx: bool) {
        if self.use_reorder {
            // Zero-allocation fast path for the 99.75% in-order packets.
            if self.reorder.try_accept_in_order(seq, from_rtx) {
                if from_rtx {
                    self.shared.stats.inc_rtp_rtx_ok();
                }
                self.decode_and_push(payload);
            } else {
                self.reorder_actions.clear();
                let deltas = self.reorder.push_packet(
                    seq,
                    payload,
                    from_rtx,
                    mono_ms(),
                    &mut self.reorder_actions,
                );
                self.apply_reorder_actions(deltas);
            }
            return;
        }

        // Low-latency zero-holdback path (`MainAudio 100`, `AltPrompt 101`, `Voice 100`):
        // drop stale/duplicate/out-of-order packets without corrupting `last_seq`.
        let Some(missing) = rtp_seq_advance(self.last_seq, seq) else {
            if !from_rtx
                && let Some(prev) = self.last_seq
                && (seq.wrapping_sub(prev) as i16) < 0
            {
                self.shared.stats.add_rtp_ooo(1);
            }
            return;
        };
        self.last_seq = Some(seq);
        if from_rtx {
            self.shared.stats.inc_rtp_rtx_ok();
        }
        if missing > 0 {
            self.shared.stats.add_rtp_lost(u32::from(missing));
            self.conceal_missing(missing);
        }
        self.decode_and_push(payload);
    }

    fn handle_data_rtp(&mut self, raw_pkt: &mut [u8]) {
        let Some((_pt, seq, _ts, payload)) = decrypt_rtp_in_place(&self.rx_key, raw_pkt) else {
            self.record_decrypt_err(raw_pkt, false);
            return;
        };
        self.process_decrypted_rtp(seq, payload, false);
    }

    fn handle_ctrl_rtx(&mut self, raw_rtcp: &mut [u8], src_addr: SocketAddr, ctrl_is_v6: bool) {
        let Some((_pt, seq, _ts, payload)) =
            decrypt_rtcp_retransmit_in_place(&self.rx_key, raw_rtcp)
        else {
            self.record_decrypt_err(raw_rtcp, true);
            return;
        };
        self.maybe_latch_peer_ctrl_addr(src_addr, ctrl_is_v6);
        self.process_decrypted_rtp(seq, payload, true);
    }

    fn drain_ctrl_socket(&mut self, ctrl_buf: &mut [u8; 8192]) {
        let ctrl_is_v6 = self.ctrl_sock_is_v6;
        for _ in 0..16 {
            let recv_res = match self.ctrl_sock.as_ref() {
                Some(cs) => cs.recv_from(ctrl_buf),
                None => return,
            };
            match recv_res {
                Ok((n, src_addr)) if n > 0 => {
                    self.shared.stats.inc_ctrl_rx();
                    let hdr0 = ctrl_buf[0];
                    let pt = ctrl_buf.get(1).copied().unwrap_or(0);
                    if !self.logged.ctrl_rx_logged {
                        self.logged.ctrl_rx_logged = true;
                        let hex_prefix = format_hex_prefix(&ctrl_buf[..n], 16);
                        (self.on_event)(RtpAudioEvent::Life {
                            tag: "CARPLAY_AUDIO_CTRL_RX",
                            detail: format!(
                                "stream_type={} len={n} hdr0=0x{hdr0:02x} pt=0x{pt:02x} hex_prefix={hex_prefix}",
                                self.stype
                            ),
                        });
                    }
                    if n >= 20 && (hdr0 >> 6) == 2 && pt == RTCP_PT_AUDIO_SYNC {
                        self.maybe_latch_peer_ctrl_addr(src_addr, ctrl_is_v6);
                    } else if n >= 4 + RTP_MIN_ENC_PACKET_LEN
                        && (hdr0 >> 6) == 2
                        && pt == RTCP_PT_RETRANSMIT_RESP
                    {
                        self.handle_ctrl_rtx(&mut ctrl_buf[..n], src_addr, ctrl_is_v6);
                    }
                }
                Ok(_) => break,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock
                            | io::ErrorKind::TimedOut
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    break;
                }
                Err(_) => break,
            }
        }
    }

    fn poll_reorder_timeouts(&mut self) {
        if self.use_reorder && self.reorder.has_pending_gap() {
            self.reorder_actions.clear();
            let deltas = self
                .reorder
                .poll_timeouts(mono_ms(), &mut self.reorder_actions);
            self.apply_reorder_actions(deltas);
        }
    }

    fn run(mut self) {
        elevate_audio_rx_priority();
        let mut pkt_buf = [0u8; 8192];
        let mut ctrl_buf = [0u8; 8192];

        while !self.shared.stop.load(Ordering::Relaxed) {
            let mut pfds = [
                libc::pollfd {
                    fd: self.sock.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: self.ctrl_sock.as_ref().map(|s| s.as_raw_fd()).unwrap_or(-1),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            let nfds: libc::nfds_t = if self.ctrl_sock.is_some() { 2 } else { 1 };
            let poll_ms = if self.use_reorder {
                self.reorder.poll_timeout_ms(mono_ms())
            } else {
                50
            };
            // SAFETY: `pfds` contains `nfds` (1 or 2) valid `pollfd` entries referencing live sockets.
            let prc = unsafe { libc::poll(pfds.as_mut_ptr(), nfds, poll_ms) };
            if prc < 0 {
                continue;
            }

            if prc > 0 {
                if self.ctrl_sock.is_some()
                    && (pfds[1].revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP)) != 0
                {
                    self.drain_ctrl_socket(&mut ctrl_buf);
                }

                if (pfds[0].revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP)) != 0 {
                    match self.sock.recv(&mut pkt_buf) {
                        Ok(n) => self.handle_data_rtp(&mut pkt_buf[..n]),
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::WouldBlock
                                    | io::ErrorKind::TimedOut
                                    | io::ErrorKind::Interrupted
                            ) => {}
                        Err(e) => {
                            if !self.shared.stop.load(Ordering::Relaxed) {
                                (self.on_event)(RtpAudioEvent::Error(format!(
                                    "AUDIO_RX_ERR: stream_type={} kind=recv err={e}",
                                    self.stype
                                )));
                            }
                            break;
                        }
                    }
                }
            }

            // Always service MainHighAudio reorder holdback & 30 ms RTX retry timers, even
            // when `poll(2)` returned 0 (idle/quiet gap)!
            self.poll_reorder_timeouts();
        }

        self.shared.notify_closed_once();
    }
}

impl<FEvent: Fn(RtpAudioEvent) + Send + Sync + 'static> RtpRxWorker<FEvent> {
    pub(super) fn spawn(
        cfg: &RtpAudioStreamConfig,
        spec: AudioFormatSpec,
        use_reorder: bool,
        rx_key: [u8; 32],
        sockets: (UdpSocket, BoundCtrlSocket),
        shared: Arc<RtpStreamShared>,
        on_event: Arc<FEvent>,
    ) -> io::Result<()> {
        let (sock, ctrl) = sockets;
        let stype = cfg.stream_type;
        let spf = cfg.spf;
        let peer_ip = cfg.peer_ip;
        let peer_scope_id = cfg.peer_scope_id;
        thread::Builder::new()
            .name(format!("cprx-aud-rx-{stype}"))
            .spawn(move || {
                let decoder = match DownlinkDecoder::new(spec, spf) {
                    Ok(d) => d,
                    Err(e) => {
                        (on_event)(RtpAudioEvent::Error(format!(
                            "audio rx stream {stype} decoder init failed: {e}"
                        )));
                        shared.notify_closed_once();
                        return;
                    }
                };
                let dec_rate = decoder.output_sample_rate(spec);
                let worker = RtpRxWorker {
                    stype,
                    spec,
                    dec_rate,
                    use_reorder,
                    rx_key,
                    peer_ip,
                    peer_scope_id,
                    sock,
                    ctrl_sock: ctrl.sock,
                    ctrl_sock_is_v6: ctrl.is_v6,
                    peer_ctrl_addr: ctrl.peer_addr,
                    shared,
                    on_event,
                    decoder,
                    resampler: Stereo48kResampler::new(dec_rate, spec.channels),
                    pcm_raw: Vec::with_capacity(4096),
                    pcm_48k: Vec::with_capacity(8192),
                    last_seq: None,
                    reorder: RtpReorderBuffer::new(),
                    reorder_actions: Vec::with_capacity(16),
                    last_decoded_lr: (0, 0),
                    ch_div: usize::from(spec.channels.max(1)),
                    aac_conceal_frames: if spf > 0 {
                        (spf as usize).clamp(120, 2_048)
                    } else {
                        1_024
                    },
                    logged: RxLogMilestones::default(),
                    decrypt_err_lim: AudioRxErrLimiter::new(AUDIO_RX_ERR_LOG_INTERVAL),
                    decode_err_lim: AudioRxErrLimiter::new(AUDIO_RX_ERR_LOG_INTERVAL),
                };
                worker.run();
            })?;
        Ok(())
    }
}

fn elevate_audio_rx_priority() {
    // Gently elevate audio RTP RX/decode thread priority on Linux if permitted
    // (below ALSA mixer RT/nice -15, above normal background tasks).
    #[cfg(target_os = "linux")]
    // SAFETY: `setpriority(PRIO_PROCESS, 0, -12)` adjusts only the calling thread's nice value.
    unsafe {
        libc::setpriority(libc::PRIO_PROCESS, 0, -12);
    }
}
