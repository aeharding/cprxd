// SPDX-License-Identifier: GPL-3.0-or-later
//! Encrypted CarPlay RTP Audio UDP Receiver (streams `100`, `101`, `102`) & Duplex Uplink
//! Microphone Transmitter (`type=100`, `input=true`, `PT=100`, `SO_SNDBUF=32768`, `AC_BE=0x00`,
//! drop `>160 ms` stale frames) (`docs/WIRE_SPEC.md` §11.1).

use crate::codecs::{
    AudioCodecKind, AudioFormatSpec, DownlinkDecoder, Stereo48kResampler, UplinkEncoder,
    downsample_48k_to_mono,
};
use crate::mixer::{
    AudioMixerHandle, MAIN_HIGH_PREFILL_FRAMES, MixerLane, PREFILL_FRAMES, classify_stream_lane,
};
use cprx_hap::aead;
use cprx_hap::hkdf::derive_data_stream_keys;
use std::io;
use std::net::{IpAddr, SocketAddr, SocketAddrV6, UdpSocket};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

pub const RTP_HEADER_LEN: usize = 12;
pub const RTP_TAG_LEN: usize = 16;
pub const RTP_NONCE_TAIL_LEN: usize = 8;
pub const RTP_MIN_ENC_PACKET_LEN: usize = RTP_HEADER_LEN + RTP_TAG_LEN + RTP_NONCE_TAIL_LEN; // 36 B
pub const RTCP_PT_AUDIO_SYNC: u8 = 0xD4;
pub const RTCP_PT_RETRANSMIT_REQ: u8 = 0xD5;
pub const RTCP_PT_RETRANSMIT_RESP: u8 = 0xD6;
pub const MIC_MAX_FRAME_AGE_MS: u64 = 160;
pub const L16_MAX_UPLINK_FRAMES: usize = 352;
pub const AUDIO_RX_ERR_LOG_INTERVAL: Duration = Duration::from_secs(5);

/// Per-category rate limiter for RTP audio RX decrypt/decode errors so malformed or
/// wrong-key packets fail loudly without spamming stderr at 50 Hz.
#[derive(Debug, Clone)]
pub struct AudioRxErrLimiter {
    interval: Duration,
    last_logged: Option<Instant>,
    suppressed: u32,
}

impl AudioRxErrLimiter {
    pub fn new(interval: Duration) -> Self {
        Self {
            interval,
            last_logged: None,
            suppressed: 0,
        }
    }

    /// Returns `Some(suppressed_since_last_log)` when an error should be logged now, or `None`
    /// while within the rate-limit window (incrementing the suppressed count).
    pub fn record(&mut self, now: Instant) -> Option<u32> {
        if let Some(last) = self.last_logged
            && now.saturating_duration_since(last) < self.interval
        {
            self.suppressed = self.suppressed.saturating_add(1);
            return None;
        }
        self.last_logged = Some(now);
        Some(std::mem::take(&mut self.suppressed))
    }
}

#[derive(Debug, Clone)]
pub struct RtpAudioStreamConfig {
    pub stream_type: u8,
    pub stream_connection_id: u64,
    pub audio_format: u64,
    pub audio_type: String,
    pub input: bool,
    pub spf: u32,
    pub peer_ip: IpAddr,
    pub peer_scope_id: u32,
    pub peer_data_port: Option<u16>,
    pub peer_control_port: Option<u16>,
    pub shared_secret: [u8; 32],
    pub alsa_dev: String,
    pub mic_tx_sndbuf: u32,
}

/// Bound local UDP ports allocated for an AirPlay RTP audio stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtpAudioPorts {
    pub data_port: u16,
    pub control_port: Option<u16>,
}

/// Formats up to `max_bytes` of `bytes` as lowercase hex for bounded wire-forensics logging.
pub fn format_hex_prefix(bytes: &[u8], max_bytes: usize) -> String {
    use std::fmt::Write as _;
    let take = bytes.len().min(max_bytes);
    let mut out = String::with_capacity(take * 2);
    for &b in &bytes[..take] {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Computes peak absolute PCM amplitude (`0..=32768`, handling `i16::MIN` without overflow).
#[inline]
pub fn peak_abs_i16(samples: &[i16]) -> u16 {
    let mut peak = 0u16;
    for &s in samples {
        let a = s.unsigned_abs();
        if a > peak {
            peak = a;
        }
    }
    peak
}

/// Snapshot of per-stream RTP audio RX packet/frame/error counters emitted on `CARPLAY_CLOSE_AUDIO`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RtpAudioStatsSnapshot {
    pub rx_packets: u32,
    pub rx_frames: u32,
    pub ctrl_rx_packets: u32,
    pub decrypt_errs: u32,
    pub decode_errs: u32,
    pub max_peak_i16: u16,
}

/// Single-writer 32-bit atomic counters updated by the RTP RX thread (zero 64-bit atomics).
#[derive(Default)]
struct RtpAudioStats {
    rx_packets: AtomicU32,
    rx_frames: AtomicU32,
    ctrl_rx_packets: AtomicU32,
    decrypt_errs: AtomicU32,
    decode_errs: AtomicU32,
    max_peak_i16: AtomicU32,
}

impl RtpAudioStats {
    #[inline]
    fn record_decoded(&self, frames: usize, peak: u16) -> u32 {
        let add_frames = u32::try_from(frames).unwrap_or(u32::MAX);
        let total_frames = self
            .rx_frames
            .load(Ordering::Relaxed)
            .saturating_add(add_frames);
        self.rx_frames.store(total_frames, Ordering::Relaxed);
        let peak_u32 = u32::from(peak);
        if peak_u32 > self.max_peak_i16.load(Ordering::Relaxed) {
            self.max_peak_i16.store(peak_u32, Ordering::Relaxed);
        }
        // Release store on `rx_packets` publishes updated `rx_frames` & `max_peak_i16` on ARMv7.
        let pkts = self.rx_packets.load(Ordering::Relaxed).saturating_add(1);
        self.rx_packets.store(pkts, Ordering::Release);
        pkts
    }

    #[inline]
    fn inc_ctrl_rx(&self) {
        let next = self
            .ctrl_rx_packets
            .load(Ordering::Relaxed)
            .saturating_add(1);
        self.ctrl_rx_packets.store(next, Ordering::Release);
    }

    #[inline]
    fn inc_decrypt_err(&self) {
        let next = self.decrypt_errs.load(Ordering::Relaxed).saturating_add(1);
        self.decrypt_errs.store(next, Ordering::Release);
    }

    #[inline]
    fn inc_decode_err(&self) {
        let next = self.decode_errs.load(Ordering::Relaxed).saturating_add(1);
        self.decode_errs.store(next, Ordering::Release);
    }

    fn snapshot(&self) -> RtpAudioStatsSnapshot {
        // Acquire load of `rx_packets` pairs with `record_decoded`'s Release store.
        let rx_packets = self.rx_packets.load(Ordering::Acquire);
        RtpAudioStatsSnapshot {
            rx_packets,
            rx_frames: self.rx_frames.load(Ordering::Relaxed),
            ctrl_rx_packets: self.ctrl_rx_packets.load(Ordering::Acquire),
            decrypt_errs: self.decrypt_errs.load(Ordering::Acquire),
            decode_errs: self.decode_errs.load(Ordering::Acquire),
            max_peak_i16: self.max_peak_i16.load(Ordering::Relaxed).min(32_768) as u16,
        }
    }
}

/// Active handle for an open RTP audio stream (downlink RX + optional uplink mic TX).
pub struct RtpAudioStreamHandle {
    pub stream_type: u8,
    pub lane: MixerLane,
    pub alt_underruns_start: u32,
    stop: Arc<AtomicBool>,
    closed_notified: Arc<AtomicBool>,
    mixer: AudioMixerHandle,
    stats: Arc<RtpAudioStats>,
}

impl RtpAudioStreamHandle {
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        if !self.closed_notified.swap(true, Ordering::AcqRel) {
            self.mixer.on_stream_closed(self.lane);
        }
    }

    /// Returns cumulative downlink RX packet, decoded-frame, peak amplitude, and error counters.
    pub fn stats_snapshot(&self) -> RtpAudioStatsSnapshot {
        self.stats.snapshot()
    }
}

impl Drop for RtpAudioStreamHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Returns `Some(missing_count)` for an in-order RTP sequence jump (`0` = normal next packet,
/// `1..=3` = small loss gap eligible for Opus PLC), or `None` for stale/duplicate/out-of-order
/// packets where `(seq - prev) as i16 <= 0`.
#[inline]
pub fn rtp_seq_advance(last_seq: Option<u16>, seq: u16) -> Option<u16> {
    let Some(prev) = last_seq else {
        return Some(0);
    };
    let delta = seq.wrapping_sub(prev) as i16;
    if delta <= 0 {
        return None;
    }
    Some((delta - 1) as u16)
}

/// Decrypts an AirPlay HAP-encrypted RTP packet in place (`WIRE_SPEC.md` §11.1, Vector 7).
/// Returns `(payload_type, seq, timestamp, plaintext_payload_slice)`.
pub fn decrypt_rtp_in_place<'a>(
    key: &[u8; 32],
    pkt: &'a mut [u8],
) -> Option<(u8, u16, u32, &'a [u8])> {
    if pkt.len() < RTP_MIN_ENC_PACKET_LEN {
        return None;
    }
    // RFC 3550 Version == 2
    if (pkt[0] >> 6) != 2 {
        return None;
    }
    let pt = pkt[1] & 0x7F;
    let seq = u16::from_be_bytes([pkt[2], pkt[3]]);
    let ts = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);

    // AAD = hdr[4..12] (timestamp || ssrc)
    let mut aad = [0u8; 8];
    aad.copy_from_slice(&pkt[4..12]);

    let len = pkt.len();
    let tag_start = len - (RTP_TAG_LEN + RTP_NONCE_TAIL_LEN);
    let nonce_start = len - RTP_NONCE_TAIL_LEN;

    let mut tag = [0u8; 16];
    tag.copy_from_slice(&pkt[tag_start..nonce_start]);
    let mut nonce = [0u8; 12];
    nonce[4..12].copy_from_slice(&pkt[nonce_start..len]);

    let payload = &mut pkt[RTP_HEADER_LEN..tag_start];
    aead::open_in_place(key, &nonce, &aad, payload, &tag).ok()?;
    Some((pt, seq, ts, &pkt[RTP_HEADER_LEN..tag_start]))
}

/// Encrypts an uplink microphone RTP packet (`WIRE_SPEC.md` §11.1, Vector 7).
/// Writes `hdr(12) || ciphertext(N) || tag(16) || nonce_le(8)` into `out`.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_rtp_packet(
    key: &[u8; 32],
    pt: u8,
    marker: bool,
    seq: u16,
    timestamp: u32,
    ssrc: u32,
    nonce_counter: u64,
    payload: &[u8],
    out: &mut Vec<u8>,
) {
    out.clear();
    out.reserve(RTP_MIN_ENC_PACKET_LEN + payload.len());
    out.push(0x80); // V=2, P=0, X=0, CC=0
    out.push((if marker { 0x80 } else { 0x00 }) | (pt & 0x7F));
    out.extend_from_slice(&seq.to_be_bytes());
    out.extend_from_slice(&timestamp.to_be_bytes());
    out.extend_from_slice(&ssrc.to_be_bytes());

    let mut aad = [0u8; 8];
    aad.copy_from_slice(&out[4..12]);

    out.extend_from_slice(payload);
    let nonce = aead::hap_counter_nonce(nonce_counter);
    let tag = aead::seal_in_place(key, &nonce, &aad, &mut out[RTP_HEADER_LEN..]);
    out.extend_from_slice(&tag);
    out.extend_from_slice(&nonce_counter.to_le_bytes());
}

fn bind_dual_stack_udp() -> io::Result<UdpSocket> {
    #[cfg(target_os = "linux")]
    let fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    #[cfg(not(target_os = "linux"))]
    let fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM, 0) };

    if fd >= 0 {
        #[cfg(not(target_os = "linux"))]
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags >= 0 {
                libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
            }
        }
        // IPV6_V6ONLY=0 MUST be set BEFORE bind() (post-bind returns EINVAL on Linux/macOS).
        let zero: libc::c_int = 0;
        let rcvbuf: libc::c_int = 262_144;
        unsafe {
            libc::setsockopt(
                fd,
                libc::IPPROTO_IPV6,
                libc::IPV6_V6ONLY,
                &zero as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                &rcvbuf as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
        addr.sin6_port = 0;
        if unsafe {
            libc::bind(
                fd,
                &addr as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            )
        } == 0
        {
            return Ok(unsafe { UdpSocket::from_raw_fd(fd) });
        }
        unsafe { libc::close(fd) };
    }
    UdpSocket::bind("0.0.0.0:0")
}

/// Spawns an AirPlay RTP Audio UDP receiver (+ optional RTCP `controlPort` multiplexed in the
/// same RX thread + duplex uplink mic transmitter when `cfg.input`).
/// Returns `(RtpAudioPorts, RtpAudioStreamHandle)`.
pub fn spawn_rtp_audio_stream<FLog>(
    cfg: RtpAudioStreamConfig,
    mixer: AudioMixerHandle,
    on_log: FLog,
) -> io::Result<(RtpAudioPorts, RtpAudioStreamHandle)>
where
    FLog: Fn(&str) + Send + Sync + 'static,
{
    let spec = AudioFormatSpec::from_airplay_mask(cfg.audio_format).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("unsupported audioFormat bitmask 0x{:x}", cfg.audio_format),
        )
    })?;

    let sock = bind_dual_stack_udp()?;
    let local_port = sock.local_addr()?.port();
    let sock_is_v6 = sock.local_addr().map(|a| a.is_ipv6()).unwrap_or(false);
    sock.set_read_timeout(Some(Duration::from_millis(50)))?;

    // Bind a dedicated dual-stack UDP RTCP `controlPort` whenever iOS negotiates `MainHighAudio`
    // (`stream_type == 102`) or advertises `peer_control_port` so RTCP AudioSync (`0xD4`) and
    // Retransmit Response (`0xD6`) packets are handled cleanly inside the same RX thread with
    // zero extra threads and zero ICMP `ECONNREFUSED`.
    let (ctrl_sock, ctrl_port) = if cfg.stream_type == 102 || cfg.peer_control_port.is_some() {
        let cs = bind_dual_stack_udp()?;
        let cp = cs.local_addr()?.port();
        cs.set_nonblocking(true)?;
        (Some(cs), Some(cp))
    } else {
        (None, None)
    };

    // Clone the exact SETUP `dataPort` UDP socket for duplex uplink Mic TX so source port matches
    // the advertised AirPlay `dataPort` (strict iOS 18/26 source-port check + 1 fewer FD).
    let mic_tx_sock = if cfg.input
        && cfg.peer_data_port.is_some_and(|p| p > 0)
        && (sock_is_v6 || cfg.peer_ip.is_ipv4())
    {
        sock.try_clone().ok()
    } else {
        None
    };

    let (lane, _is_voice) = classify_stream_lane(cfg.stream_type, cfg.input, &cfg.audio_type);
    let keys = derive_data_stream_keys(&cfg.shared_secret, cfg.stream_connection_id);
    let stop = Arc::new(AtomicBool::new(false));
    let closed_notified = Arc::new(AtomicBool::new(false));
    let stats = Arc::new(RtpAudioStats::default());
    let log_cb = Arc::new(on_log);
    let alt_underruns_start = mixer.alt_underrun_count();

    let media_prefill = (lane == MixerLane::Media).then_some(if cfg.stream_type == 102 {
        MAIN_HIGH_PREFILL_FRAMES
    } else {
        PREFILL_FRAMES
    });
    mixer.on_stream_opened_with_prefill(lane, media_prefill);

    // 1. Spawn Downlink RTP RX (+ optional RTCP controlPort) single-thread `poll(2)` worker
    let stop_rx = Arc::clone(&stop);
    let closed_rx = Arc::clone(&closed_notified);
    let stats_rx = Arc::clone(&stats);
    let mixer_rx = mixer.clone();
    let log_rx = Arc::clone(&log_cb);
    let spf = cfg.spf;
    let stype = cfg.stream_type;
    let rx_key = keys.server_read_key;

    if let Err(e) = thread::Builder::new()
        .name(format!("cprx-aud-rx-{stype}"))
        .spawn(move || {
            // Gently elevate audio RTP RX/decode thread priority on Linux if permitted
            // (below ALSA mixer RT/nice -15, above normal background tasks).
            #[cfg(target_os = "linux")]
            unsafe {
                libc::setpriority(libc::PRIO_PROCESS, 0, -12);
            }

            let mut decoder = match DownlinkDecoder::new(spec, spf) {
                Ok(d) => d,
                Err(e) => {
                    log_rx(&format!("audio rx stream {stype} decoder init failed: {e}"));
                    if !closed_rx.swap(true, Ordering::AcqRel) {
                        mixer_rx.on_stream_closed(lane);
                    }
                    return;
                }
            };
            let dec_rate = decoder.output_sample_rate(spec);
            let mut resampler = Stereo48kResampler::new(dec_rate, spec.channels);
            let mut pkt_buf = [0u8; 8192];
            let mut ctrl_buf = [0u8; 8192];
            let mut pcm_raw: Vec<i16> = Vec::with_capacity(4096);
            let mut pcm_48k: Vec<i16> = Vec::with_capacity(8192);
            let mut last_seq: Option<u16> = None;
            let mut rx_logged = false;
            let mut signal_logged = false;
            let mut ctrl_rx_logged = false;
            let mut decrypt_err_lim = AudioRxErrLimiter::new(AUDIO_RX_ERR_LOG_INTERVAL);
            let mut decode_err_lim = AudioRxErrLimiter::new(AUDIO_RX_ERR_LOG_INTERVAL);
            let ch_div = usize::from(spec.channels.max(1));

            let mut process_rtp = |raw_pkt: &mut [u8]| {
                let n = raw_pkt.len();
                let Some((_pt, seq, _ts, payload)) = decrypt_rtp_in_place(&rx_key, raw_pkt) else {
                    stats_rx.inc_decrypt_err();
                    if let Some(suppressed) = decrypt_err_lim.record(Instant::now()) {
                        let hdr0 = raw_pkt.first().copied().unwrap_or(0);
                        let hdr1 = raw_pkt.get(1).copied().unwrap_or(0);
                        log_rx(&format!(
                            "AUDIO_RX_ERR: stream_type={stype} kind=decrypt pkt_len={n} hdr0=0x{hdr0:02x} pt=0x{:02x} suppressed={suppressed}",
                            hdr1 & 0x7F
                        ));
                    }
                    return;
                };

                // Drop stale/duplicate/out-of-order RTP packets without corrupting `last_seq`
                // so a late `prev - 1` never triggers spurious Opus PLC on the next packet!
                let Some(missing) = rtp_seq_advance(last_seq, seq) else {
                    return;
                };
                last_seq = Some(seq);

                // Opus PLC on small packet loss gaps (1..=3 missing packets)
                if spec.codec == AudioCodecKind::Opus && (1..=3).contains(&missing) {
                    for _ in 0..missing {
                        if decoder.decode_plc(&mut pcm_raw) && !pcm_raw.is_empty() {
                            resampler.process(&pcm_raw, &mut pcm_48k);
                            mixer_rx.push_pcm(lane, &pcm_48k);
                        }
                    }
                }

                match decoder.decode(payload, &mut pcm_raw) {
                    Ok(()) if !pcm_raw.is_empty() => {
                        let pkt_peak = peak_abs_i16(&pcm_raw);
                        let rx_pkts = stats_rx.record_decoded(pcm_raw.len() / ch_div, pkt_peak);
                        if !rx_logged {
                            rx_logged = true;
                            if pkt_peak > 0 {
                                signal_logged = true;
                            }
                            log_rx(&format!(
                                "CARPLAY_AUDIO_RX_ACTIVE: stream_type={stype} codec={:?} rate={} dec_rate={dec_rate} ch={} samples={} peak_i16={} lane={:?}",
                                spec.codec,
                                spec.sample_rate,
                                spec.channels,
                                pcm_raw.len(),
                                pkt_peak,
                                lane
                            ));
                        } else if !signal_logged && pkt_peak > 0 {
                            signal_logged = true;
                            log_rx(&format!(
                                "CARPLAY_AUDIO_RX_SIGNAL: stream_type={stype} peak_i16={pkt_peak} after_pkts={rx_pkts} lane={:?}",
                                lane
                            ));
                        }
                        resampler.process(&pcm_raw, &mut pcm_48k);
                        mixer_rx.push_pcm(lane, &pcm_48k);
                    }
                    Ok(()) => {}
                    Err(e) => {
                        stats_rx.inc_decode_err();
                        if let Some(suppressed) = decode_err_lim.record(Instant::now()) {
                            let hex_prefix = format_hex_prefix(payload, 16);
                            log_rx(&format!(
                                "AUDIO_RX_ERR: stream_type={stype} kind=decode codec={:?} payload_len={} hex_prefix={hex_prefix} err={e} suppressed={suppressed}",
                                spec.codec,
                                payload.len()
                            ));
                        }
                    }
                }
            };

            while !stop_rx.load(Ordering::Relaxed) {
                let mut pfds = [
                    libc::pollfd {
                        fd: sock.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: ctrl_sock.as_ref().map(|s| s.as_raw_fd()).unwrap_or(-1),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                ];
                let nfds: libc::nfds_t = if ctrl_sock.is_some() { 2 } else { 1 };
                let prc = unsafe { libc::poll(pfds.as_mut_ptr(), nfds, 50) };
                if prc <= 0 {
                    continue;
                }

                // Drain RTCP controlPort packets (AudioSync 0xD4 / RetransmitResp 0xD6) non-blocking
                if let Some(ref cs) = ctrl_sock
                    && (pfds[1].revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP)) != 0
                {
                    for _ in 0..16 {
                        match cs.recv(&mut ctrl_buf) {
                            Ok(n) if n > 0 => {
                                stats_rx.inc_ctrl_rx();
                                let hdr0 = ctrl_buf[0];
                                let pt = ctrl_buf.get(1).copied().unwrap_or(0);
                                if !ctrl_rx_logged {
                                    ctrl_rx_logged = true;
                                    log_rx(&format!(
                                        "CARPLAY_AUDIO_CTRL_RX: stream_type={stype} len={n} hdr0=0x{hdr0:02x} pt=0x{pt:02x}"
                                    ));
                                }
                                // AirPlay RTCP Retransmit Response (PT=0xD6) encapsulates the
                                // original encrypted RTP packet immediately after the 4 B header.
                                if n >= 4 + RTP_MIN_ENC_PACKET_LEN
                                    && (hdr0 >> 6) == 2
                                    && pt == RTCP_PT_RETRANSMIT_RESP
                                {
                                    process_rtp(&mut ctrl_buf[4..n]);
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

                if (pfds[0].revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP)) != 0 {
                    match sock.recv(&mut pkt_buf) {
                        Ok(n) => process_rtp(&mut pkt_buf[..n]),
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::WouldBlock
                                    | io::ErrorKind::TimedOut
                                    | io::ErrorKind::Interrupted
                            ) => {}
                        Err(e) => {
                            if !stop_rx.load(Ordering::Relaxed) {
                                log_rx(&format!(
                                    "AUDIO_RX_ERR: stream_type={stype} kind=recv err={e}"
                                ));
                            }
                            break;
                        }
                    }
                }
            }

            if !closed_rx.swap(true, Ordering::AcqRel) {
                mixer_rx.on_stream_closed(lane);
            }
        })
    {
        if !closed_notified.swap(true, Ordering::AcqRel) {
            mixer.on_stream_closed(lane);
        }
        return Err(e);
    }

    // 2. Spawn Duplex Uplink Microphone TX thread (when `cfg.input == true`)
    if cfg.input
        && let Some(peer_port) = cfg.peer_data_port
        && peer_port > 0
    {
        let stop_tx = Arc::clone(&stop);
        let log_tx = Arc::clone(&log_cb);
        let tx_key = keys.server_write_key;
        let peer_addr = match (cfg.peer_ip, mic_tx_sock.is_some() && sock_is_v6) {
            (IpAddr::V4(v4), true) => {
                SocketAddr::V6(SocketAddrV6::new(v4.to_ipv6_mapped(), peer_port, 0, 0))
            }
            (IpAddr::V4(v4), false) => SocketAddr::new(IpAddr::V4(v4), peer_port),
            (IpAddr::V6(v6), _) => {
                SocketAddr::V6(SocketAddrV6::new(v6, peer_port, 0, cfg.peer_scope_id))
            }
        };
        let alsa_dev = cfg.alsa_dev.clone();
        let sndbuf = cfg.mic_tx_sndbuf;

        let _ = thread::Builder::new()
            .name("cprx-mic-tx".into())
            .spawn(move || {
                run_uplink_mic_tx(
                    mic_tx_sock,
                    spec,
                    spf,
                    tx_key,
                    peer_addr,
                    &alsa_dev,
                    sndbuf,
                    stop_tx,
                    &*log_tx,
                );
            });
    }

    Ok((
        RtpAudioPorts {
            data_port: local_port,
            control_port: ctrl_port,
        },
        RtpAudioStreamHandle {
            stream_type: stype,
            lane,
            alt_underruns_start,
            stop,
            closed_notified,
            mixer,
            stats,
        },
    ))
}

#[allow(clippy::too_many_arguments)]
fn run_uplink_mic_tx(
    cloned_sock: Option<UdpSocket>,
    spec: AudioFormatSpec,
    spf: u32,
    tx_key: [u8; 32],
    peer_addr: SocketAddr,
    alsa_dev: &str,
    mic_tx_sndbuf: u32,
    stop: Arc<AtomicBool>,
    on_log: &dyn Fn(&str),
) {
    let sock = match cloned_sock {
        Some(s) => s,
        None => {
            let bind_addr = if peer_addr.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            match UdpSocket::bind(bind_addr) {
                Ok(s) => s,
                Err(_) => {
                    on_log("mic tx UDP bind failed");
                    return;
                }
            }
        }
    };

    // Bounded 32 KiB SO_SNDBUF + WMM AC_BE (BOTH IP_TOS & IPV6_TCLASS = 0x00 for dual-stack)
    let fd = sock.as_raw_fd();
    let sz = mic_tx_sndbuf.clamp(8_192, 262_144) as libc::c_int;
    let tos_be: libc::c_int = 0x00;
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            &sz as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        libc::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_TCLASS,
            &tos_be as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_TOS,
            &tos_be as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }

    let Ok(mut encoder) = UplinkEncoder::new(spec, spf) else {
        on_log("mic tx encoder init failed");
        return;
    };

    #[cfg(target_os = "linux")]
    let mut cap_pcm = {
        let (card, dev) = crate::alsa::parse_alsa_card_dev(alsa_dev);
        match crate::alsa::linux::KernelAlsaPcm::open_capture(card, dev, 48_000, 2, 480, 4) {
            Ok(p) => Some(p),
            Err(e) => {
                on_log(&format!(
                    "ALSA capture hw:{card},{dev} open failed ({e}); transmitting silence"
                ));
                None
            }
        }
    };
    #[cfg(not(target_os = "linux"))]
    let _ = alsa_dev;

    let target_pkt_frames: usize = match spec.codec {
        AudioCodecKind::Opus => {
            if spf > 0 {
                (spf as usize).clamp(160, 960)
            } else {
                (spec.sample_rate / 50) as usize
            }
        }
        _ => L16_MAX_UPLINK_FRAMES.min((spec.sample_rate / 50).max(160) as usize),
    };

    let mut raw_cap = vec![0i16; 480 * 2];
    let mut mono_acc: Vec<i16> = Vec::with_capacity(target_pkt_frames * 2);
    let mut encoded: Vec<u8> = Vec::with_capacity(1024);
    let mut rtp_wire: Vec<u8> = Vec::with_capacity(1100);
    let mut seq: u16 = 0;
    let mut rtp_ts: u32 = 0;
    let mut nonce_ctr: u64 = 0;
    let mut first_pkt = true;
    let mut acc_started_ms: Option<u64> = None;

    while !stop.load(Ordering::Relaxed) {
        let now_ms = mono_ms();

        #[cfg(target_os = "linux")]
        let cap_ch: u16 = if let Some(ref mut p) = cap_pcm {
            let need = p.period_frames.min(480) * usize::from(p.channels);
            if raw_cap.len() != need {
                raw_cap.resize(need, 0);
            }
            if p.read_interleaved(&mut raw_cap).is_err() {
                raw_cap.fill(0);
                thread::sleep(Duration::from_millis(10));
            }
            p.channels
        } else {
            raw_cap.resize(480 * 2, 0);
            raw_cap.fill(0);
            thread::sleep(Duration::from_millis(10));
            2
        };

        #[cfg(not(target_os = "linux"))]
        let cap_ch: u16 = {
            raw_cap.resize(480 * 2, 0);
            raw_cap.fill(0);
            thread::sleep(Duration::from_millis(10));
            2
        };

        if acc_started_ms.is_none() {
            acc_started_ms = Some(now_ms);
        }
        downsample_48k_to_mono(&raw_cap, cap_ch, spec.sample_rate, &mut mono_acc);

        while mono_acc.len() >= target_pkt_frames {
            let frame: Vec<i16> = mono_acc.drain(..target_pkt_frames).collect();
            let send_now = mono_ms();
            let age = acc_started_ms
                .map(|t| send_now.saturating_sub(t))
                .unwrap_or(0);
            acc_started_ms = (!mono_acc.is_empty()).then_some(send_now);

            // Real-time stale mic drop (>160 ms old) per WIRE_SPEC §11.1
            if age > MIC_MAX_FRAME_AGE_MS {
                rtp_ts = rtp_ts.wrapping_add(target_pkt_frames as u32);
                continue;
            }

            if encoder.encode(&frame, &mut encoded).is_ok() && !encoded.is_empty() {
                // PT = 100 (0x64) MainAudio uplink mic
                encrypt_rtp_packet(
                    &tx_key,
                    100,
                    first_pkt,
                    seq,
                    rtp_ts,
                    0,
                    nonce_ctr,
                    &encoded,
                    &mut rtp_wire,
                );
                let _ = sock.send_to(&rtp_wire, peer_addr);
                if first_pkt {
                    on_log(&format!(
                        "CARPLAY_MIC_TX_ACTIVE: codec={:?} rate={} spf={} peer={} wire_bytes={}",
                        spec.codec,
                        spec.sample_rate,
                        target_pkt_frames,
                        peer_addr,
                        rtp_wire.len()
                    ));
                }
                first_pkt = false;
                seq = seq.wrapping_add(1);
                nonce_ctr = nonce_ctr.wrapping_add(1);
            }
            rtp_ts = rtp_ts.wrapping_add(target_pkt_frames as u32);
        }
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
    fn vector_7_rtp_chacha20_poly1305_encrypt_decrypt_and_aad_binding() {
        let key = [0x42u8; 32];
        let l16_wire = [0x12u8, 0x34, 0xFF, 0xFF];
        let mut pkt = Vec::new();
        encrypt_rtp_packet(&key, 100, true, 1, 960, 0x1234_5678, 0, &l16_wire, &mut pkt);

        // Exact Vector 7 12-byte RTP header
        assert_eq!(
            &pkt[..12],
            &[
                0x80, 0xE4, 0x00, 0x01, 0x00, 0x00, 0x03, 0xC0, 0x12, 0x34, 0x56, 0x78
            ]
        );
        // Exact total length N + 36
        assert_eq!(pkt.len(), l16_wire.len() + 36);
        // Trailing 8-byte LE counter = 0
        assert_eq!(&pkt[pkt.len() - 8..], &[0u8; 8]);

        // Tampering with timestamp (AAD) must fail authentication
        let mut tampered = pkt.clone();
        tampered[7] ^= 0x01;
        assert!(decrypt_rtp_in_place(&key, &mut tampered).is_none());

        // Valid decrypt returns exact PT=100, seq=1, ts=960, L16 BE payload
        let (pt, seq, ts, pt_bytes) = decrypt_rtp_in_place(&key, &mut pkt).unwrap();
        assert_eq!((pt, seq, ts), (100, 1, 960));
        assert_eq!(pt_bytes, &l16_wire);
    }

    #[test]
    fn rtp_seq_advance_drops_out_of_order_and_handles_wraparound() {
        assert_eq!(rtp_seq_advance(None, 100), Some(0));
        assert_eq!(rtp_seq_advance(Some(100), 101), Some(0));
        assert_eq!(rtp_seq_advance(Some(100), 102), Some(1)); // 1 missing -> 1 PLC
        assert_eq!(rtp_seq_advance(Some(100), 104), Some(3)); // 3 missing -> 3 PLC
        // Duplicate or late out-of-order must return None so last_seq is NOT overwritten
        assert_eq!(rtp_seq_advance(Some(100), 100), None);
        assert_eq!(rtp_seq_advance(Some(100), 99), None);
        assert_eq!(rtp_seq_advance(Some(100), 95), None);
        // 16-bit wraparound 0xFFFF -> 0x0000
        assert_eq!(rtp_seq_advance(Some(0xFFFF), 0x0000), Some(0));
        assert_eq!(rtp_seq_advance(Some(0xFFFF), 0x0002), Some(2));
        assert_eq!(rtp_seq_advance(Some(0x0001), 0xFFFF), None); // late pre-wrap packet
    }

    #[test]
    fn audio_rx_err_limiter_logs_first_and_reports_suppressed_after_interval() {
        let t0 = Instant::now();
        let mut lim = AudioRxErrLimiter::new(Duration::from_secs(5));
        assert_eq!(lim.record(t0), Some(0));
        assert_eq!(lim.record(t0 + Duration::from_secs(1)), None);
        assert_eq!(lim.record(t0 + Duration::from_secs(4)), None);
        assert_eq!(lim.record(t0 + Duration::from_secs(5)), Some(2));
        assert_eq!(lim.record(t0 + Duration::from_secs(10)), Some(0));
    }

    #[test]
    fn rtp_audio_stream_logs_decrypt_and_decode_errors_instead_of_swallowing() {
        use crate::alsa::StereoPlaybackSink;
        use crate::mixer::{AudioMixerHandle, MixerCallbacks};
        use std::net::Ipv4Addr;
        use std::sync::Mutex;

        struct DummySink;
        impl StereoPlaybackSink for DummySink {
            fn ensure_open(&mut self) -> io::Result<()> {
                Ok(())
            }
            fn is_open(&self) -> bool {
                false
            }
            fn write_frames(&mut self, buf: &[i16]) -> io::Result<usize> {
                Ok(buf.len() / 2)
            }
            fn delay_frames(&self) -> Option<isize> {
                Some(0)
            }
            fn drop_and_prepare(&mut self) {}
            fn close(&mut self) {}
        }
        struct DummyCb;
        impl MixerCallbacks for DummyCb {
            fn on_alt_audio_state(&self, _active: bool) {}
            fn on_nav_split_state(&self, _active: bool) {}
            fn on_audio_error(&self, _msg: &str) {}
        }

        let mixer_stop = Arc::new(AtomicBool::new(false));
        let mixer =
            AudioMixerHandle::spawn(false, DummySink, Arc::new(DummyCb), Arc::clone(&mixer_stop));
        let secret = [0x33u8; 32];
        let conn_id = 42u64;
        let logs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let logs_c = Arc::clone(&logs);

        let cfg = RtpAudioStreamConfig {
            stream_type: 102,
            stream_connection_id: conn_id,
            audio_format: 1 << 22, // AAC-LC 44.1 kHz stereo
            audio_type: "media".into(),
            input: false,
            spf: 1024,
            peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            peer_scope_id: 0,
            peer_data_port: None,
            peer_control_port: None,
            shared_secret: secret,
            alsa_dev: "null".into(),
            mic_tx_sndbuf: 32_768,
        };
        let (ports, handle) = spawn_rtp_audio_stream(cfg, mixer, move |msg| {
            logs_c.lock().unwrap().push(msg.to_string());
        })
        .expect("spawn rtp audio stream");
        let port = ports.data_port;
        assert!(
            ports.control_port.is_some(),
            "MainHighAudio stream_type=102 must always bind UDP controlPort"
        );

        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        // 1) Corrupt/bad-key packet triggers kind=decrypt
        tx.send_to(&[0x80, 0x66, 0x00, 0x01, 0xAA, 0xBB], ("127.0.0.1", port))
            .unwrap();

        // 2) Properly encrypted packet with truncated AAC-LC CPE element triggers kind=decode
        let rx_key = derive_data_stream_keys(&secret, conn_id).server_read_key;
        let mut bad_aac_pkt = Vec::new();
        encrypt_rtp_packet(
            &rx_key,
            102,
            true,
            1,
            1024,
            0,
            0,
            &[0x21, 0x00],
            &mut bad_aac_pkt,
        );
        tx.send_to(&bad_aac_pkt, ("127.0.0.1", port)).unwrap();

        for _ in 0..40 {
            let g = logs.lock().unwrap();
            if g.iter().any(|l| l.contains("kind=decrypt"))
                && g.iter().any(|l| l.contains("kind=decode"))
            {
                break;
            }
            drop(g);
            thread::sleep(Duration::from_millis(15));
        }

        handle.stop();
        mixer_stop.store(true, Ordering::SeqCst);

        let got = logs.lock().unwrap();
        assert!(
            got.iter()
                .any(|l| l.contains("AUDIO_RX_ERR: stream_type=102 kind=decrypt")),
            "expected decrypt AUDIO_RX_ERR log, got: {got:?}"
        );
        assert!(
            got.iter().any(|l| {
                l.contains("AUDIO_RX_ERR: stream_type=102 kind=decode")
                    && l.contains("hex_prefix=2100")
            }),
            "expected decode AUDIO_RX_ERR with hex_prefix=2100 log, got: {got:?}"
        );
        let snap = handle.stats_snapshot();
        assert_eq!(snap.decrypt_errs, 1);
        assert_eq!(snap.decode_errs, 1);
        assert_eq!(snap.rx_packets, 0);
        assert_eq!(snap.rx_frames, 0);
    }

    #[test]
    fn rtp_audio_stream_logs_peak_i16_signal_and_tracks_close_totals() {
        use crate::alsa::StereoPlaybackSink;
        use crate::codecs::encode_i16_to_l16_be;
        use crate::mixer::{AudioMixerHandle, MixerCallbacks};
        use std::net::Ipv4Addr;
        use std::sync::Mutex;

        assert_eq!(peak_abs_i16(&[]), 0);
        assert_eq!(peak_abs_i16(&[0, 0, -500, 1200]), 1200);
        assert_eq!(peak_abs_i16(&[i16::MIN, 100]), 32_768);

        struct DummySink;
        impl StereoPlaybackSink for DummySink {
            fn ensure_open(&mut self) -> io::Result<()> {
                Ok(())
            }
            fn is_open(&self) -> bool {
                false
            }
            fn write_frames(&mut self, buf: &[i16]) -> io::Result<usize> {
                Ok(buf.len() / 2)
            }
            fn delay_frames(&self) -> Option<isize> {
                Some(0)
            }
            fn drop_and_prepare(&mut self) {}
            fn close(&mut self) {}
        }
        struct DummyCb;
        impl MixerCallbacks for DummyCb {
            fn on_alt_audio_state(&self, _active: bool) {}
            fn on_nav_split_state(&self, _active: bool) {}
            fn on_audio_error(&self, _msg: &str) {}
        }

        let mixer_stop = Arc::new(AtomicBool::new(false));
        let mixer =
            AudioMixerHandle::spawn(false, DummySink, Arc::new(DummyCb), Arc::clone(&mixer_stop));
        let secret = [0x55u8; 32];
        let conn_id = 77u64;
        let logs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let logs_c = Arc::clone(&logs);

        let cfg = RtpAudioStreamConfig {
            stream_type: 100,
            stream_connection_id: conn_id,
            audio_format: 1 << 15, // L16 BE 48 kHz stereo
            audio_type: "media".into(),
            input: false,
            spf: 0,
            peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            peer_scope_id: 0,
            peer_data_port: None,
            peer_control_port: None,
            shared_secret: secret,
            alsa_dev: "null".into(),
            mic_tx_sndbuf: 32_768,
        };
        let (ports, handle) = spawn_rtp_audio_stream(cfg, mixer, move |msg| {
            logs_c.lock().unwrap().push(msg.to_string());
        })
        .expect("spawn rtp L16 stream");
        let port = ports.data_port;
        assert_eq!(
            ports.control_port, None,
            "stream_type=100 without peer_control_port should not bind extra controlPort"
        );

        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let rx_key = derive_data_stream_keys(&secret, conn_id).server_read_key;

        // 1) Lead-in digital silence packet (8 stereo frames = 16 samples)
        let mut wire = Vec::new();
        let mut pkt = Vec::new();
        encode_i16_to_l16_be(&[0i16; 16], &mut wire);
        encrypt_rtp_packet(&rx_key, 100, true, 1, 0, 1, 0, &wire, &mut pkt);
        tx.send_to(&pkt, ("127.0.0.1", port)).unwrap();

        // 2) First non-silent music packet (peak = 18432)
        let mut samples2 = [0i16; 16];
        samples2[3] = -18_432;
        encode_i16_to_l16_be(&samples2, &mut wire);
        encrypt_rtp_packet(&rx_key, 100, false, 2, 8, 1, 1, &wire, &mut pkt);
        tx.send_to(&pkt, ("127.0.0.1", port)).unwrap();

        // 3) Louder packet (peak = 25000) -> updates max_peak_i16 without duplicate SIGNAL log
        let mut samples3 = [0i16; 16];
        samples3[4] = 25_000;
        encode_i16_to_l16_be(&samples3, &mut wire);
        encrypt_rtp_packet(&rx_key, 100, false, 3, 16, 1, 2, &wire, &mut pkt);
        tx.send_to(&pkt, ("127.0.0.1", port)).unwrap();

        for _ in 0..40 {
            if handle.stats_snapshot().rx_packets >= 3 {
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }

        handle.stop();
        mixer_stop.store(true, Ordering::SeqCst);

        let snap = handle.stats_snapshot();
        assert_eq!(snap.rx_packets, 3);
        assert_eq!(snap.rx_frames, 24);
        assert_eq!(snap.max_peak_i16, 25_000);
        assert_eq!(snap.decrypt_errs, 0);
        assert_eq!(snap.decode_errs, 0);

        let got = logs.lock().unwrap();
        assert!(
            got.iter().any(|l| {
                l.contains("CARPLAY_AUDIO_RX_ACTIVE: stream_type=100")
                    && l.contains("samples=16")
                    && l.contains("peak_i16=0")
            }),
            "expected CARPLAY_AUDIO_RX_ACTIVE with peak_i16=0, got: {got:?}"
        );
        let signal_logs: Vec<_> = got
            .iter()
            .filter(|l| l.contains("CARPLAY_AUDIO_RX_SIGNAL:"))
            .collect();
        assert_eq!(
            signal_logs.len(),
            1,
            "expected exactly one CARPLAY_AUDIO_RX_SIGNAL log, got: {got:?}"
        );
        assert!(
            signal_logs[0].contains("peak_i16=18432") && signal_logs[0].contains("after_pkts=2"),
            "unexpected CARPLAY_AUDIO_RX_SIGNAL line: {:?}",
            signal_logs[0]
        );
    }

    #[test]
    fn main_high_audio_102_control_port_drains_sync_0xd4_and_decodes_retransmit_0xd6() {
        use crate::alsa::StereoPlaybackSink;
        use crate::mixer::{AudioMixerHandle, MixerCallbacks};
        use std::net::Ipv4Addr;
        use std::sync::Mutex;

        struct DummySink;
        impl StereoPlaybackSink for DummySink {
            fn ensure_open(&mut self) -> io::Result<()> {
                Ok(())
            }
            fn is_open(&self) -> bool {
                false
            }
            fn write_frames(&mut self, buf: &[i16]) -> io::Result<usize> {
                Ok(buf.len() / 2)
            }
            fn delay_frames(&self) -> Option<isize> {
                Some(0)
            }
            fn drop_and_prepare(&mut self) {}
            fn close(&mut self) {}
        }
        struct DummyCb;
        impl MixerCallbacks for DummyCb {
            fn on_alt_audio_state(&self, _active: bool) {}
            fn on_nav_split_state(&self, _active: bool) {}
            fn on_audio_error(&self, _msg: &str) {}
        }

        const RAW_AAC_LC_STEREO_SILENT: [u8; 6] = [0x21, 0x00, 0x00, 0x00, 0x00, 0x1C];

        let mixer_stop = Arc::new(AtomicBool::new(false));
        let mixer =
            AudioMixerHandle::spawn(false, DummySink, Arc::new(DummyCb), Arc::clone(&mixer_stop));
        let secret = [0x77u8; 32];
        let conn_id = 10201u64;
        let logs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let logs_c = Arc::clone(&logs);

        let cfg = RtpAudioStreamConfig {
            stream_type: 102,
            stream_connection_id: conn_id,
            audio_format: 1 << 22, // AAC-LC 44.1 kHz stereo
            audio_type: "media".into(),
            input: false,
            spf: 1024,
            peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            peer_scope_id: 0,
            peer_data_port: None,
            peer_control_port: Some(57249),
            shared_secret: secret,
            alsa_dev: "null".into(),
            mic_tx_sndbuf: 32_768,
        };
        let (ports, handle) = spawn_rtp_audio_stream(cfg, mixer, move |msg| {
            logs_c.lock().unwrap().push(msg.to_string());
        })
        .expect("spawn MainHighAudio 102 stream");
        let ctrl_port = ports
            .control_port
            .expect("MainHighAudio 102 must bind controlPort");
        assert_ne!(ports.data_port, ctrl_port);

        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        // 1) RTCP AudioSync (0xD4, 20 B) on controlPort -> cleanly drained, logged once, 0 decrypt_errs!
        let mut sync_pkt = [0u8; 20];
        sync_pkt[0] = 0x80;
        sync_pkt[1] = RTCP_PT_AUDIO_SYNC;
        sync_pkt[3] = 0x04;
        tx.send_to(&sync_pkt, ("127.0.0.1", ctrl_port)).unwrap();

        // 2) RTCP Retransmit Response (0xD6) carrying an encrypted AAC-LC RTP packet on controlPort!
        let rx_key = derive_data_stream_keys(&secret, conn_id).server_read_key;
        let mut enc_rtp = Vec::new();
        encrypt_rtp_packet(
            &rx_key,
            102,
            true,
            1,
            1024,
            0x1122_3344,
            0,
            &RAW_AAC_LC_STEREO_SILENT,
            &mut enc_rtp,
        );
        let mut rtx_pkt = Vec::with_capacity(4 + enc_rtp.len());
        rtx_pkt.extend_from_slice(&[0x80, RTCP_PT_RETRANSMIT_RESP, 0x00, 0x00]);
        rtx_pkt.extend_from_slice(&enc_rtp);
        tx.send_to(&rtx_pkt, ("127.0.0.1", ctrl_port)).unwrap();

        for _ in 0..40 {
            let snap = handle.stats_snapshot();
            if snap.ctrl_rx_packets >= 2 && snap.rx_packets >= 1 {
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }

        handle.stop();
        mixer_stop.store(true, Ordering::SeqCst);

        let snap = handle.stats_snapshot();
        assert_eq!(snap.ctrl_rx_packets, 2);
        assert_eq!(snap.rx_packets, 1);
        assert_eq!(snap.rx_frames, 1024);
        assert_eq!(snap.decrypt_errs, 0);
        assert_eq!(snap.decode_errs, 0);

        let got = logs.lock().unwrap();
        assert!(
            got.iter()
                .any(|l| l.contains("CARPLAY_AUDIO_CTRL_RX: stream_type=102")
                    && l.contains("pt=0xd4")),
            "expected CARPLAY_AUDIO_CTRL_RX log for 0xD4 sync, got: {got:?}"
        );
        assert!(
            got.iter()
                .any(|l| l.contains("CARPLAY_AUDIO_RX_ACTIVE: stream_type=102")
                    && l.contains("codec=AacLc")),
            "expected CARPLAY_AUDIO_RX_ACTIVE from 0xD6 retransmit AAC-LC packet, got: {got:?}"
        );
    }

    #[test]
    fn alt_audio_101_opus_16k_decodes_natively_at_48khz_over_udp() {
        use crate::alsa::StereoPlaybackSink;
        use crate::mixer::{AudioMixerHandle, MixerCallbacks};
        use std::net::Ipv4Addr;
        use std::sync::Mutex;

        struct DummySink;
        impl StereoPlaybackSink for DummySink {
            fn ensure_open(&mut self) -> io::Result<()> {
                Ok(())
            }
            fn is_open(&self) -> bool {
                false
            }
            fn write_frames(&mut self, buf: &[i16]) -> io::Result<usize> {
                Ok(buf.len() / 2)
            }
            fn delay_frames(&self) -> Option<isize> {
                Some(0)
            }
            fn drop_and_prepare(&mut self) {}
            fn close(&mut self) {}
        }
        struct DummyCb;
        impl MixerCallbacks for DummyCb {
            fn on_alt_audio_state(&self, _active: bool) {}
            fn on_nav_split_state(&self, _active: bool) {}
            fn on_audio_error(&self, _msg: &str) {}
        }

        let mixer_stop = Arc::new(AtomicBool::new(false));
        let mixer =
            AudioMixerHandle::spawn(false, DummySink, Arc::new(DummyCb), Arc::clone(&mixer_stop));
        let secret = [0x88u8; 32];
        let conn_id = 10101u64;
        let logs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let logs_c = Arc::clone(&logs);

        let spec16 = AudioFormatSpec::from_airplay_mask(1 << 28).unwrap();
        let mut enc16 = UplinkEncoder::new(spec16, 320).unwrap();
        let pcm16: Vec<i16> = (0..320)
            .map(|i| ((i as f32 * 0.25).sin() * 14_000.0) as i16)
            .collect();
        let mut opus_payload = Vec::new();
        enc16.encode(&pcm16, &mut opus_payload).unwrap();

        let cfg = RtpAudioStreamConfig {
            stream_type: 101,
            stream_connection_id: conn_id,
            audio_format: 1 << 28, // Opus 16 kHz mono (AltAudio nav)
            audio_type: "default".into(),
            input: false,
            spf: 0,
            peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            peer_scope_id: 0,
            peer_data_port: None,
            peer_control_port: None,
            shared_secret: secret,
            alsa_dev: "null".into(),
            mic_tx_sndbuf: 32_768,
        };
        let (ports, handle) = spawn_rtp_audio_stream(cfg, mixer, move |msg| {
            logs_c.lock().unwrap().push(msg.to_string());
        })
        .expect("spawn AltAudio 101 Opus 16k stream");

        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let rx_key = derive_data_stream_keys(&secret, conn_id).server_read_key;
        let mut enc_rtp = Vec::new();
        encrypt_rtp_packet(&rx_key, 101, true, 1, 0, 9, 0, &opus_payload, &mut enc_rtp);
        tx.send_to(&enc_rtp, ("127.0.0.1", ports.data_port))
            .unwrap();

        for _ in 0..40 {
            if handle.stats_snapshot().rx_packets >= 1 {
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }

        handle.stop();
        mixer_stop.store(true, Ordering::SeqCst);

        let snap = handle.stats_snapshot();
        assert_eq!(snap.rx_packets, 1);
        assert_eq!(
            snap.rx_frames, 960,
            "16 kHz 20 ms Opus nav packet must decode natively to 960 frames @ 48 kHz"
        );
        assert_eq!(snap.decrypt_errs, 0);
        assert_eq!(snap.decode_errs, 0);
        let got = logs.lock().unwrap();
        assert!(
            got.iter().any(|l| {
                l.contains("CARPLAY_AUDIO_RX_ACTIVE: stream_type=101")
                    && l.contains("codec=Opus")
                    && l.contains("rate=16000 dec_rate=48000")
                    && l.contains("samples=960")
            }),
            "expected native 48 kHz Opus RX_ACTIVE log, got: {got:?}"
        );
    }
}
