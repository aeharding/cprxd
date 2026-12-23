// SPDX-License-Identifier: GPL-3.0-or-later
//! Encrypted CarPlay RTP Audio UDP Receiver (streams `100`, `101`, `102`) & Duplex Uplink
//! Microphone Transmitter (`type=100`, `input=true`, `PT=100`, `SO_SNDBUF=32768`, `AC_BE=0x00`,
//! drop `>160 ms` stale frames) (`docs/WIRE_SPEC.md` §11.1).

use crate::aec::{AecRefConsumerGuard, AecRefRing, TelephonyAec};
use crate::codecs::{
    AudioCodecKind, AudioFormatSpec, DownlinkDecoder, Stereo48kResampler, UplinkEncoder,
    downsample_48k_to_mono,
};
use crate::mixer::{AudioMixerHandle, MediaLaneProfile, MixerLane, classify_stream_lane};
pub use crate::rtp_reorder::{
    AAC_CONCEAL_FADE_FRAMES, RTCP_PT_AUDIO_SYNC, RTCP_PT_RETRANSMIT_REQ, RTCP_PT_RETRANSMIT_RESP,
    RTP_AAC_MAX_CONCEAL, RTP_REORDER_HOLDBACK_MS, RTP_REORDER_WINDOW, RTP_RTX_MAX_GAP,
    RTP_RTX_RETRY_MS, ReorderAction, ReorderDeltas, RtpReorderBuffer,
    encode_rtcp_retransmit_request, rtp_seq_advance, synthesize_aac_concealment_pcm,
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
pub const MIC_MAX_FRAME_AGE_MS: u64 = 160;
pub const L16_MAX_UPLINK_FRAMES: usize = 352;
pub const AUDIO_RX_ERR_LOG_INTERVAL: Duration = Duration::from_secs(5);
/// Bounded startup wait when claiming `AecRefRing` during back-to-back telephony stream handover
/// (a dying `cprx-mic-tx` thread may still be blocked in a `10 ms` ALSA read/sleep while holding
/// `AecRefConsumerGuard`). Zero delay when uncontended.
const AEC_ACTIVATE_RETRY_WINDOW: Duration = Duration::from_millis(60);
const AEC_ACTIVATE_RETRY_POLL: Duration = Duration::from_millis(3);

fn try_activate_aec_with_retry(
    ring: &Arc<AecRefRing>,
    stop: &AtomicBool,
    max_wait: Duration,
) -> Option<AecRefConsumerGuard> {
    if let Some(guard) = ring.try_activate() {
        return Some(guard);
    }
    if max_wait.is_zero() {
        return None;
    }
    let started = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        let elapsed = started.elapsed();
        if elapsed >= max_wait {
            break;
        }
        thread::sleep(
            max_wait
                .saturating_sub(elapsed)
                .min(AEC_ACTIVATE_RETRY_POLL),
        );
        if stop.load(Ordering::Relaxed) {
            break;
        }
        if let Some(guard) = ring.try_activate() {
            return Some(guard);
        }
    }
    None
}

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
    pub telephony_aec: bool,
}

/// Returns `true` iff the pure-Rust telephony AEC should engage for an uplink stream
/// (strictly enabled ONLY for `audioType == "telephony"` when `telephony_aec` is on; 100%
/// bypassed for Siri / `speechRecognition` / media / alerts).
pub fn should_enable_telephony_aec(telephony_aec: bool, audio_type: &str) -> bool {
    telephony_aec && audio_type.eq_ignore_ascii_case("telephony")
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

/// Extracts the wire payload-type byte for decrypt-error logging: RTCP (`from_rtx == true`)
/// carries an 8-bit packet type (e.g. `0xD6`), whereas RTP (`from_rtx == false`) masks off
/// the high Marker bit (`hdr1 & 0x7F`, e.g. `0xE0 -> 0x60`).
#[inline]
pub fn wire_packet_type_for_log(hdr1: u8, from_rtx: bool) -> u8 {
    if from_rtx { hdr1 } else { hdr1 & 0x7F }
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

/// Snapshot of per-stream RTP audio RX packet/frame/error/recovery counters emitted on `CARPLAY_CLOSE_AUDIO`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RtpAudioStatsSnapshot {
    pub rx_packets: u32,
    pub rx_frames: u32,
    pub ctrl_rx_packets: u32,
    pub decrypt_errs: u32,
    pub decode_errs: u32,
    pub rtp_ooo: u32,
    pub rtp_lost: u32,
    pub rtp_rtx_tx: u32,
    pub rtp_rtx_ok: u32,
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
    rtp_ooo: AtomicU32,
    rtp_lost: AtomicU32,
    rtp_rtx_tx: AtomicU32,
    rtp_rtx_ok: AtomicU32,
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

    #[inline]
    fn add_rtp_ooo(&self, delta: u32) {
        if delta > 0 {
            let next = self.rtp_ooo.load(Ordering::Relaxed).saturating_add(delta);
            self.rtp_ooo.store(next, Ordering::Release);
        }
    }

    #[inline]
    fn add_rtp_lost(&self, delta: u32) {
        if delta > 0 {
            let next = self.rtp_lost.load(Ordering::Relaxed).saturating_add(delta);
            self.rtp_lost.store(next, Ordering::Release);
        }
    }

    #[inline]
    fn inc_rtp_rtx_tx(&self) {
        let next = self.rtp_rtx_tx.load(Ordering::Relaxed).saturating_add(1);
        self.rtp_rtx_tx.store(next, Ordering::Release);
    }

    #[inline]
    fn inc_rtp_rtx_ok(&self) {
        let next = self.rtp_rtx_ok.load(Ordering::Relaxed).saturating_add(1);
        self.rtp_rtx_ok.store(next, Ordering::Release);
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
            rtp_ooo: self.rtp_ooo.load(Ordering::Acquire),
            rtp_lost: self.rtp_lost.load(Ordering::Acquire),
            rtp_rtx_tx: self.rtp_rtx_tx.load(Ordering::Acquire),
            rtp_rtx_ok: self.rtp_rtx_ok.load(Ordering::Acquire),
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

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

#[inline]
fn ip_matches_peer(src: IpAddr, peer: IpAddr) -> bool {
    canonical_ip(src) == canonical_ip(peer)
}

fn resolve_peer_udp_addr(
    peer_ip: IpAddr,
    peer_scope_id: u32,
    peer_port: u16,
    sock_is_v6: bool,
) -> SocketAddr {
    match (peer_ip, sock_is_v6) {
        (IpAddr::V4(v4), true) => {
            SocketAddr::V6(SocketAddrV6::new(v4.to_ipv6_mapped(), peer_port, 0, 0))
        }
        (IpAddr::V4(v4), false) => SocketAddr::new(IpAddr::V4(v4), peer_port),
        (IpAddr::V6(v6), _) => SocketAddr::V6(SocketAddrV6::new(v6, peer_port, 0, peer_scope_id)),
    }
}

fn decrypt_rtp_inner<'a>(key: &[u8; 32], pkt: &'a mut [u8]) -> Option<(u8, u16, u32, &'a [u8])> {
    if pkt.len() < RTP_MIN_ENC_PACKET_LEN {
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

/// Decrypts an AirPlay HAP-encrypted RTP packet in place (`WIRE_SPEC.md` §11.1, Vector 7).
/// Strictly enforces RFC 3550 `V == 2` (`(pkt[0] >> 6) == 2`) for `dataPort` packets.
/// Returns `(payload_type, seq, timestamp, plaintext_payload_slice)`.
pub fn decrypt_rtp_in_place<'a>(
    key: &[u8; 32],
    pkt: &'a mut [u8],
) -> Option<(u8, u16, u32, &'a [u8])> {
    if pkt.len() < RTP_MIN_ENC_PACKET_LEN || (pkt[0] >> 6) != 2 {
        return None;
    }
    decrypt_rtp_inner(key, pkt)
}

/// Decrypts an AirPlay RTCP Retransmit Response (`PT = 0xD6`) packet in place (`WIRE_SPEC.md` §11.1).
///
/// The outer 4-byte RTCP header is `[0x80, 0xD6, len_words_be]`, followed immediately by the
/// 12-byte-header encrypted RTP packet (`inner[2..4] = seq`, `inner[4..8] = ts`,
/// `inner[8..12] = ssrc`, `AAD = inner[4..12]`, ciphertext, 16 B Poly1305 tag, 8 B LE nonce).
/// Live iOS CarPlay `MainHighAudio (102)` zeroes `inner[0..2]` (`[0x00, 0x00]`) rather than
/// repeating `[0x80, 0x60]`; both `[0x00, 0x00]` and standard RFC 3550 `(inner[0] >> 6) == 2`
/// inner prefixes are accepted, while all other prefixes or Poly1305 mismatches are rejected.
pub fn decrypt_rtcp_retransmit_in_place<'a>(
    key: &[u8; 32],
    rtcp_pkt: &'a mut [u8],
) -> Option<(u8, u16, u32, &'a [u8])> {
    if rtcp_pkt.len() < 4 + RTP_MIN_ENC_PACKET_LEN
        || (rtcp_pkt[0] >> 6) != 2
        || rtcp_pkt[1] != RTCP_PT_RETRANSMIT_RESP
    {
        return None;
    }
    let inner = &mut rtcp_pkt[4..];
    let valid_inner_prefix = (inner[0] == 0x00 && inner[1] == 0x00) || (inner[0] >> 6) == 2;
    if !valid_inner_prefix {
        return None;
    }
    decrypt_rtp_inner(key, inner)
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

struct RtpRxWorker<FLog: Fn(&str)> {
    stype: u8,
    spec: AudioFormatSpec,
    dec_rate: u32,
    lane: MixerLane,
    use_reorder: bool,
    rx_key: [u8; 32],
    peer_ip: IpAddr,
    peer_scope_id: u32,
    peer_ctrl_addr: Option<SocketAddr>,
    mixer: AudioMixerHandle,
    stats: Arc<RtpAudioStats>,
    log: Arc<FLog>,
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
    rx_logged: bool,
    signal_logged: bool,
    ctrl_rx_logged: bool,
    decrypt_err_lim: AudioRxErrLimiter,
    decode_err_lim: AudioRxErrLimiter,
}

impl<FLog: Fn(&str)> RtpRxWorker<FLog> {
    fn maybe_latch_peer_ctrl_addr(&mut self, src: SocketAddr, ctrl_is_v6: bool) {
        if self.peer_ctrl_addr.is_some()
            || src.port() == 0
            || !ip_matches_peer(src.ip(), self.peer_ip)
        {
            return;
        }
        let canon = canonical_ip(src.ip());
        if !ctrl_is_v6 && canon.is_ipv6() {
            return;
        }
        let scope = match src {
            SocketAddr::V6(v6) if v6.scope_id() != 0 => v6.scope_id(),
            _ => self.peer_scope_id,
        };
        self.peer_ctrl_addr = Some(resolve_peer_udp_addr(canon, scope, src.port(), ctrl_is_v6));
    }

    fn send_rtx_req(&self, ctrl_sock: Option<&UdpSocket>, first_seq: u16, count: u16) -> bool {
        if let (Some(cs), Some(peer_addr)) = (ctrl_sock, self.peer_ctrl_addr) {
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
                    .stats
                    .record_decoded(self.pcm_raw.len() / self.ch_div, pkt_peak);
                if !self.rx_logged {
                    self.rx_logged = true;
                    if pkt_peak > 0 {
                        self.signal_logged = true;
                    }
                    (self.log)(&format!(
                        "CARPLAY_AUDIO_RX_ACTIVE: stream_type={} codec={:?} rate={} dec_rate={} ch={} samples={} peak_i16={} lane={:?}",
                        self.stype,
                        self.spec.codec,
                        self.spec.sample_rate,
                        self.dec_rate,
                        self.spec.channels,
                        self.pcm_raw.len(),
                        pkt_peak,
                        self.lane
                    ));
                } else if !self.signal_logged && pkt_peak > 0 {
                    self.signal_logged = true;
                    (self.log)(&format!(
                        "CARPLAY_AUDIO_RX_SIGNAL: stream_type={} peak_i16={pkt_peak} after_pkts={rx_pkts} lane={:?}",
                        self.stype, self.lane
                    ));
                }
                self.resampler.process(&self.pcm_raw, &mut self.pcm_48k);
                self.mixer.push_pcm(self.lane, &self.pcm_48k);
            }
            Ok(()) => {}
            Err(e) => {
                self.stats.inc_decode_err();
                if let Some(suppressed) = self.decode_err_lim.record(Instant::now()) {
                    let hex_prefix = format_hex_prefix(payload, 16);
                    (self.log)(&format!(
                        "AUDIO_RX_ERR: stream_type={} kind=decode codec={:?} payload_len={} hex_prefix={hex_prefix} err={e} suppressed={suppressed}",
                        self.stype,
                        self.spec.codec,
                        payload.len()
                    ));
                }
            }
        }
    }

    fn conceal_missing(&mut self, missing: u16) {
        if self.spec.codec == AudioCodecKind::Opus && (1..=3).contains(&missing) {
            for _ in 0..missing {
                if self.decoder.decode_plc(&mut self.pcm_raw) && !self.pcm_raw.is_empty() {
                    self.resampler.process(&self.pcm_raw, &mut self.pcm_48k);
                    self.mixer.push_pcm(self.lane, &self.pcm_48k);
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
                self.mixer.push_pcm(self.lane, &self.pcm_48k);
            }
        }
    }

    fn apply_reorder_actions(&mut self, ctrl_sock: Option<&UdpSocket>, deltas: ReorderDeltas) {
        self.stats.add_rtp_ooo(deltas.ooo);
        self.stats.add_rtp_lost(deltas.lost);
        for _ in 0..deltas.rtx_ok {
            self.stats.inc_rtp_rtx_ok();
        }
        let mut actions = std::mem::take(&mut self.reorder_actions);
        for action in actions.drain(..) {
            match action {
                ReorderAction::Deliver { payload, .. } => self.decode_and_push(&payload),
                ReorderAction::SendRtx { first_seq, count } => {
                    if self.send_rtx_req(ctrl_sock, first_seq, count) {
                        self.stats.inc_rtp_rtx_tx();
                    }
                }
                ReorderAction::LostGap { count, .. } => self.conceal_missing(count),
            }
        }
        self.reorder_actions = actions;
    }

    fn record_decrypt_err(&mut self, raw_pkt: &[u8], from_rtx: bool) {
        self.stats.inc_decrypt_err();
        if let Some(suppressed) = self.decrypt_err_lim.record(Instant::now()) {
            let hdr0 = raw_pkt.first().copied().unwrap_or(0);
            let hdr1 = raw_pkt.get(1).copied().unwrap_or(0);
            let pt = wire_packet_type_for_log(hdr1, from_rtx);
            let hex_prefix = format_hex_prefix(raw_pkt, 16);
            (self.log)(&format!(
                "AUDIO_RX_ERR: stream_type={} kind=decrypt from_rtx={from_rtx} pkt_len={} hdr0=0x{hdr0:02x} pt=0x{pt:02x} hex_prefix={hex_prefix} suppressed={suppressed}",
                self.stype,
                raw_pkt.len(),
            ));
        }
    }

    fn process_decrypted_rtp(
        &mut self,
        ctrl_sock: Option<&UdpSocket>,
        seq: u16,
        payload: &[u8],
        from_rtx: bool,
    ) {
        if self.use_reorder {
            // Zero-allocation fast path for the 99.75% in-order packets.
            if self.reorder.try_accept_in_order(seq, from_rtx) {
                if from_rtx {
                    self.stats.inc_rtp_rtx_ok();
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
                self.apply_reorder_actions(ctrl_sock, deltas);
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
                self.stats.add_rtp_ooo(1);
            }
            return;
        };
        self.last_seq = Some(seq);
        if from_rtx {
            self.stats.inc_rtp_rtx_ok();
        }
        if missing > 0 {
            self.stats.add_rtp_lost(u32::from(missing));
            self.conceal_missing(missing);
        }
        self.decode_and_push(payload);
    }

    fn handle_data_rtp(&mut self, ctrl_sock: Option<&UdpSocket>, raw_pkt: &mut [u8]) {
        let Some((_pt, seq, _ts, payload)) = decrypt_rtp_in_place(&self.rx_key, raw_pkt) else {
            self.record_decrypt_err(raw_pkt, false);
            return;
        };
        self.process_decrypted_rtp(ctrl_sock, seq, payload, false);
    }

    fn handle_ctrl_rtx(
        &mut self,
        ctrl_sock: &UdpSocket,
        raw_rtcp: &mut [u8],
        src_addr: SocketAddr,
        ctrl_is_v6: bool,
    ) {
        let Some((_pt, seq, _ts, payload)) =
            decrypt_rtcp_retransmit_in_place(&self.rx_key, raw_rtcp)
        else {
            self.record_decrypt_err(raw_rtcp, true);
            return;
        };
        self.maybe_latch_peer_ctrl_addr(src_addr, ctrl_is_v6);
        self.process_decrypted_rtp(Some(ctrl_sock), seq, payload, true);
    }

    fn poll_reorder_timeouts(&mut self, ctrl_sock: Option<&UdpSocket>) {
        if self.use_reorder && self.reorder.has_pending_gap() {
            self.reorder_actions.clear();
            let deltas = self
                .reorder
                .poll_timeouts(mono_ms(), &mut self.reorder_actions);
            self.apply_reorder_actions(ctrl_sock, deltas);
        }
    }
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
    let (ctrl_sock, ctrl_port, ctrl_sock_is_v6, peer_ctrl_addr) =
        if cfg.stream_type == 102 || cfg.peer_control_port.is_some() {
            let cs = bind_dual_stack_udp()?;
            let cp = cs.local_addr()?.port();
            let cs_is_v6 = cs.local_addr().map(|a| a.is_ipv6()).unwrap_or(false);
            cs.set_nonblocking(true)?;
            let peer_addr = cfg
                .peer_control_port
                .filter(|&p| p > 0 && (cs_is_v6 || cfg.peer_ip.is_ipv4()))
                .map(|p| resolve_peer_udp_addr(cfg.peer_ip, cfg.peer_scope_id, p, cs_is_v6));
            (Some(cs), Some(cp), cs_is_v6, peer_addr)
        } else {
            (None, None, false, None)
        };

    let log_cb = Arc::new(on_log);

    // Clone the exact SETUP `dataPort` UDP socket for duplex uplink Mic TX so source port matches
    // the advertised AirPlay `dataPort` (strict iOS 18/26 source-port check + 1 fewer FD).
    let mic_tx_sock = if cfg.input
        && cfg.peer_data_port.is_some_and(|p| p > 0)
        && (sock_is_v6 || cfg.peer_ip.is_ipv4())
    {
        match sock.try_clone() {
            Ok(s) => Some(s),
            Err(e) => {
                log_cb(&format!(
                    "CARPLAY_MIC_TX_WARN: UDP data socket clone failed ({e}); binding separate uplink socket"
                ));
                None
            }
        }
    } else {
        None
    };

    let (lane, _is_voice) = classify_stream_lane(cfg.stream_type, cfg.input, &cfg.audio_type);
    let keys = derive_data_stream_keys(&cfg.shared_secret, cfg.stream_connection_id);
    let stop = Arc::new(AtomicBool::new(false));
    let closed_notified = Arc::new(AtomicBool::new(false));
    let stats = Arc::new(RtpAudioStats::default());
    let alt_underruns_start = mixer.alt_underrun_count();

    let media_profile =
        (lane == MixerLane::Media).then_some(MediaLaneProfile::for_stream_type(cfg.stream_type));
    let use_reorder = media_profile == Some(MediaLaneProfile::MainHighBurst);
    mixer.on_stream_opened_with_profile(lane, media_profile);

    // 1. Spawn Downlink RTP RX (+ optional RTCP controlPort) single-thread `poll(2)` worker
    let stop_rx = Arc::clone(&stop);
    let closed_rx = Arc::clone(&closed_notified);
    let stats_rx = Arc::clone(&stats);
    let mixer_rx = mixer.clone();
    let log_rx = Arc::clone(&log_cb);
    let spf = cfg.spf;
    let stype = cfg.stream_type;
    let peer_ip_rx = cfg.peer_ip;
    let peer_scope_rx = cfg.peer_scope_id;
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

            let decoder = match DownlinkDecoder::new(spec, spf) {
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
            let mut worker = RtpRxWorker {
                stype,
                spec,
                dec_rate,
                lane,
                use_reorder,
                rx_key,
                peer_ip: peer_ip_rx,
                peer_scope_id: peer_scope_rx,
                peer_ctrl_addr,
                mixer: mixer_rx.clone(),
                stats: Arc::clone(&stats_rx),
                log: Arc::clone(&log_rx),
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
                rx_logged: false,
                signal_logged: false,
                ctrl_rx_logged: false,
                decrypt_err_lim: AudioRxErrLimiter::new(AUDIO_RX_ERR_LOG_INTERVAL),
                decode_err_lim: AudioRxErrLimiter::new(AUDIO_RX_ERR_LOG_INTERVAL),
            };
            let mut pkt_buf = [0u8; 8192];
            let mut ctrl_buf = [0u8; 8192];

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
                let poll_ms = if worker.use_reorder {
                    worker.reorder.poll_timeout_ms(mono_ms())
                } else {
                    50
                };
                let prc = unsafe { libc::poll(pfds.as_mut_ptr(), nfds, poll_ms) };
                if prc < 0 {
                    continue;
                }

                if prc > 0 {
                    // Drain RTCP controlPort packets (AudioSync 0xD4 / RetransmitResp 0xD6) non-blocking
                    if let Some(ref cs) = ctrl_sock
                        && (pfds[1].revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP)) != 0
                    {
                        for _ in 0..16 {
                            match cs.recv_from(&mut ctrl_buf) {
                                Ok((n, src_addr)) if n > 0 => {
                                    worker.stats.inc_ctrl_rx();
                                    let hdr0 = ctrl_buf[0];
                                    let pt = ctrl_buf.get(1).copied().unwrap_or(0);
                                    if !worker.ctrl_rx_logged {
                                        worker.ctrl_rx_logged = true;
                                        let hex_prefix = format_hex_prefix(&ctrl_buf[..n], 16);
                                        (worker.log)(&format!(
                                            "CARPLAY_AUDIO_CTRL_RX: stream_type={stype} len={n} hdr0=0x{hdr0:02x} pt=0x{pt:02x} hex_prefix={hex_prefix}"
                                        ));
                                    }
                                    if n >= 20 && (hdr0 >> 6) == 2 && pt == RTCP_PT_AUDIO_SYNC {
                                        worker.maybe_latch_peer_ctrl_addr(src_addr, ctrl_sock_is_v6);
                                    } else if n >= 4 + RTP_MIN_ENC_PACKET_LEN
                                        && (hdr0 >> 6) == 2
                                        && pt == RTCP_PT_RETRANSMIT_RESP
                                    {
                                        worker.handle_ctrl_rtx(
                                            cs,
                                            &mut ctrl_buf[..n],
                                            src_addr,
                                            ctrl_sock_is_v6,
                                        );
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
                            Ok(n) => worker.handle_data_rtp(ctrl_sock.as_ref(), &mut pkt_buf[..n]),
                            Err(e)
                                if matches!(
                                    e.kind(),
                                    io::ErrorKind::WouldBlock
                                        | io::ErrorKind::TimedOut
                                        | io::ErrorKind::Interrupted
                                ) => {}
                            Err(e) => {
                                if !stop_rx.load(Ordering::Relaxed) {
                                    (worker.log)(&format!(
                                        "AUDIO_RX_ERR: stream_type={stype} kind=recv err={e}"
                                    ));
                                }
                                break;
                            }
                        }
                    }
                }

                // Always service MainHighAudio reorder holdback & 30 ms RTX retry timers, even
                // when `poll(2)` returned 0 (idle/quiet gap)!
                worker.poll_reorder_timeouts(ctrl_sock.as_ref());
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
        let peer_addr = resolve_peer_udp_addr(
            cfg.peer_ip,
            cfg.peer_scope_id,
            peer_port,
            mic_tx_sock.is_some() && sock_is_v6,
        );
        let alsa_dev = cfg.alsa_dev.clone();
        let sndbuf = cfg.mic_tx_sndbuf;
        let aec_ref = should_enable_telephony_aec(cfg.telephony_aec, &cfg.audio_type)
            .then(|| mixer.aec_ref_ring());

        if let Err(e) = thread::Builder::new()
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
                    aec_ref,
                    stop_tx,
                    &*log_tx,
                );
            })
        {
            log_cb(&format!(
                "CARPLAY_MIC_TX_ERR: failed to spawn cprx-mic-tx thread: {e}"
            ));
        }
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
    aec_ref: Option<Arc<AecRefRing>>,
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

    // Activate pure-Rust telephony AEC ONLY when `audioType == "telephony"` and enabled.
    // Declared BEFORE `cap_pcm` so on thread exit `cap_pcm` closes ALSA capture FIRST and
    // `AecRefConsumerGuard` releases SECOND; `try_activate_aec_with_retry` handles back-to-back
    // telephony stream handovers without blocking uncontended starts (0 ms when free).
    let mut aec_ref = aec_ref;
    let mut aec_state = aec_ref.as_ref().and_then(|ring| {
        let guard = try_activate_aec_with_retry(ring, &stop, AEC_ACTIVATE_RETRY_WINDOW)?;
        Some((
            Arc::clone(ring),
            guard,
            TelephonyAec::new_boxed(spec.sample_rate),
            [0i16; 480],
        ))
    });
    if aec_state.is_some() {
        aec_ref = None;
    }
    if stop.load(Ordering::Relaxed) {
        return;
    }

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
    let mut mono_acc: Vec<i16> = Vec::with_capacity(target_pkt_frames * 2 + 512);
    let mut encoded: Vec<u8> = Vec::with_capacity(1024);
    let mut rtp_wire: Vec<u8> = Vec::with_capacity(1100);
    let mut seq: u16 = 0;
    let mut rtp_ts: u32 = 0;
    let mut nonce_ctr: u64 = 0;
    let mut first_pkt = true;
    let mut acc_started_ms: Option<u64> = None;
    #[cfg(target_os = "linux")]
    let mut cap_err_lim = AudioRxErrLimiter::new(AUDIO_RX_ERR_LOG_INTERVAL);
    let mut tx_err_lim = AudioRxErrLimiter::new(AUDIO_RX_ERR_LOG_INTERVAL);

    while !stop.load(Ordering::Relaxed) {
        let now_ms = mono_ms();

        #[cfg(target_os = "linux")]
        let cap_ch: u16 = if let Some(ref mut p) = cap_pcm {
            let need = p.period_frames.min(480) * usize::from(p.channels);
            if raw_cap.len() != need {
                raw_cap.resize(need, 0);
            }
            if let Err(e) = p.read_interleaved(&mut raw_cap) {
                if let Some(suppressed) = cap_err_lim.record(Instant::now()) {
                    on_log(&format!(
                        "CARPLAY_MIC_CAP_ERR: err={e} suppressed={suppressed}"
                    ));
                }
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
        // Lazy capture-loop retry: even if a prior `cprx-mic-tx` took >60 ms to exit ALSA,
        // claim `AecRefRing` as soon as it frees instead of staying stuck `aec=off` for the call.
        if aec_state.is_none()
            && let Some(ref ring) = aec_ref
            && let Some(guard) = ring.try_activate()
        {
            aec_state = Some((
                Arc::clone(ring),
                guard,
                TelephonyAec::new_boxed(spec.sample_rate),
                [0i16; 480],
            ));
            aec_ref = None;
            if !first_pkt {
                on_log(&format!(
                    "CARPLAY_MIC_AEC_ACTIVE: codec={:?} rate={} late=true",
                    spec.codec, spec.sample_rate
                ));
            }
        }
        if let Some((ref ring, _, ref mut aec, ref mut ref_48k)) = aec_state {
            let n_frames = (raw_cap.len() / usize::from(cap_ch.clamp(1, 2))).min(ref_48k.len());
            ring.pop_48k_frame(&mut ref_48k[..n_frames]);
            aec.process_48k_interleaved(&raw_cap, cap_ch, &ref_48k[..n_frames], &mut mono_acc);
        } else {
            downsample_48k_to_mono(&raw_cap, cap_ch, spec.sample_rate, &mut mono_acc);
        }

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
                if let Err(e) = sock.send_to(&rtp_wire, peer_addr)
                    && !matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    )
                    && let Some(suppressed) = tx_err_lim.record(Instant::now())
                {
                    on_log(&format!(
                        "CARPLAY_MIC_TX_ERR: send_to peer={peer_addr} err={e} suppressed={suppressed}"
                    ));
                }
                if first_pkt {
                    on_log(&format!(
                        "CARPLAY_MIC_TX_ACTIVE: codec={:?} rate={} spf={} aec={} peer={} wire_bytes={}",
                        spec.codec,
                        spec.sample_rate,
                        target_pkt_frames,
                        if aec_state.is_some() { "on" } else { "off" },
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
    fn rtcp_0xd6_decrypt_accepts_ios_zeroed_prefix_and_standard_header_and_rejects_tampered() {
        let key = [0x5Au8; 32];
        let payload_plain = [0x21u8, 0x00, 0x00, 0x00, 0x00, 0x1C];
        let mut enc_rtp = Vec::new();
        encrypt_rtp_packet(
            &key,
            0x60,
            false,
            0x5b1f,
            0x0000_f000,
            0x0000_0000,
            0x3c,
            &payload_plain,
            &mut enc_rtp,
        );

        // 1) Standard encapsulated RTP header (`[0x80, 0x60]`): decrypts cleanly via 0xD6
        let mut std_d6 = Vec::with_capacity(4 + enc_rtp.len());
        let words = ((enc_rtp.len() / 4) as u16).to_be_bytes();
        std_d6.extend_from_slice(&[0x80, RTCP_PT_RETRANSMIT_RESP, words[0], words[1]]);
        std_d6.extend_from_slice(&enc_rtp);
        let (pt, seq, ts, plain) =
            decrypt_rtcp_retransmit_in_place(&key, &mut std_d6).expect("standard 0xD6 must pass");
        assert_eq!((pt, seq, ts), (0x60, 0x5b1f, 0x0000_f000));
        assert_eq!(plain, &payload_plain);

        // 2) Live iOS CarPlay MainHighAudio 0xD6 wire layout (`inner[0..2] == [0x00, 0x00]`):
        //    80:d6:<words_be> 00:00:5b:1f 00:00:f0:00 00:00:00:00 <ct> <tag16> <nonce8_le>
        let mut ios_d6 = Vec::with_capacity(4 + enc_rtp.len());
        ios_d6.extend_from_slice(&[0x80, RTCP_PT_RETRANSMIT_RESP, words[0], words[1]]);
        ios_d6.extend_from_slice(&enc_rtp);
        ios_d6[4] = 0x00;
        ios_d6[5] = 0x00;
        let mut ios_d6_for_decrypt = ios_d6.clone();
        let (pt2, seq2, ts2, plain2) =
            decrypt_rtcp_retransmit_in_place(&key, &mut ios_d6_for_decrypt)
                .expect("iOS zeroed-prefix 0xD6 must pass Poly1305 AEAD");
        assert_eq!((pt2, seq2, ts2), (0x00, 0x5b1f, 0x0000_f000));
        assert_eq!(plain2, &payload_plain);

        // 3) Strict dataPort `decrypt_rtp_in_place` MUST still reject `[0x00, 0x00]` prefix!
        let mut zero_data = enc_rtp.clone();
        zero_data[0] = 0x00;
        zero_data[1] = 0x00;
        assert!(decrypt_rtp_in_place(&key, &mut zero_data).is_none());

        // 4) Tampered inner prefix (`[0x00, 0x60]`, `[0x40, 0x00]`, `[0x01, 0x00]`) -> rejected
        for bad in [[0x00u8, 0x60], [0x40, 0x00], [0x01, 0x00]] {
            let mut tampered = ios_d6.clone();
            tampered[4] = bad[0];
            tampered[5] = bad[1];
            assert!(
                decrypt_rtcp_retransmit_in_place(&key, &mut tampered).is_none(),
                "tampered inner prefix {bad:02x?} must be rejected"
            );
        }

        // 5) Bad outer PT / version / truncated / tampered AAD / tampered Poly1305 tag -> rejected
        let mut bad_pt = ios_d6.clone();
        bad_pt[1] = RTCP_PT_RETRANSMIT_REQ;
        assert!(decrypt_rtcp_retransmit_in_place(&key, &mut bad_pt).is_none());

        let mut bad_ver = ios_d6.clone();
        bad_ver[0] = 0x00;
        assert!(decrypt_rtcp_retransmit_in_place(&key, &mut bad_ver).is_none());

        let mut truncated = ios_d6[..39].to_vec();
        assert!(decrypt_rtcp_retransmit_in_place(&key, &mut truncated).is_none());

        let mut bad_aad = ios_d6.clone();
        bad_aad[8] ^= 0x01; // flip inner timestamp bit
        assert!(decrypt_rtcp_retransmit_in_place(&key, &mut bad_aad).is_none());

        let mut bad_tag = ios_d6.clone();
        let tag_idx = bad_tag.len() - 10;
        bad_tag[tag_idx] ^= 0x80;
        assert!(decrypt_rtcp_retransmit_in_place(&key, &mut bad_tag).is_none());

        // 6) Dual-stack peer IP matching (IPv4 vs IPv4-mapped IPv6)
        use std::net::{Ipv4Addr, Ipv6Addr};
        let v4 = IpAddr::V4(Ipv4Addr::new(192, 168, 100, 103));
        let mapped = IpAddr::V6(Ipv4Addr::new(192, 168, 100, 103).to_ipv6_mapped());
        let other_v4 = IpAddr::V4(Ipv4Addr::new(192, 168, 100, 200));
        let v6_ll = IpAddr::V6("fe80::14ea:835b:9d90:20aa".parse::<Ipv6Addr>().unwrap());
        assert!(ip_matches_peer(mapped, v4));
        assert!(ip_matches_peer(v4, mapped));
        assert!(!ip_matches_peer(other_v4, v4));
        assert!(!ip_matches_peer(v6_ll, v4));
        assert!(ip_matches_peer(v6_ll, v6_ll));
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
            telephony_aec: true,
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
            telephony_aec: true,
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
            telephony_aec: true,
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
        assert_eq!(snap.rtp_rtx_ok, 1);
        assert_eq!(snap.rtp_ooo, 0);
        assert_eq!(snap.rtp_lost, 0);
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
            telephony_aec: true,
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

    #[test]
    fn alt_audio_101_supports_fullband_opus_48k_and_pcm_48k_stereo_end_to_end() {
        use crate::alsa::StereoPlaybackSink;
        use crate::codecs::encode_i16_to_l16_be;
        use crate::mixer::{AudioMixerHandle, MixerCallbacks};
        use std::net::Ipv4Addr;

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

        // 1) stream_type=101 with FMT_OPUS_48000_MONO (1 << 30): 48 kHz mono 20 ms -> 960 frames
        let mixer_stop = Arc::new(AtomicBool::new(false));
        let mixer =
            AudioMixerHandle::spawn(false, DummySink, Arc::new(DummyCb), Arc::clone(&mixer_stop));
        let logs = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let logs_c = Arc::clone(&logs);

        let secret = [0x33u8; 32];
        let conn_id_opus = 0x1122_3344_5566_7788u64;
        let spec48 = AudioFormatSpec::from_airplay_mask(1 << 30).unwrap();
        let mut enc48 = UplinkEncoder::new(spec48, 960).unwrap();
        let pcm48_mono: Vec<i16> = (0..960)
            .map(|i| ((i as f32 * 0.12).sin() * 14_000.0) as i16)
            .collect();
        let mut opus_payload = Vec::new();
        enc48.encode(&pcm48_mono, &mut opus_payload).unwrap();

        let cfg_opus = RtpAudioStreamConfig {
            stream_type: 101,
            stream_connection_id: conn_id_opus,
            audio_format: 1 << 30, // FMT_OPUS_48000_MONO
            audio_type: "default".into(),
            input: false,
            spf: 960,
            peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            peer_scope_id: 0,
            peer_data_port: None,
            peer_control_port: None,
            shared_secret: secret,
            alsa_dev: "null".into(),
            mic_tx_sndbuf: 32_768,
            telephony_aec: true,
        };
        let (ports_opus, handle_opus) =
            spawn_rtp_audio_stream(cfg_opus, mixer.clone(), move |msg| {
                logs_c.lock().unwrap().push(msg.to_string());
            })
            .expect("spawn AltAudio 101 Opus 48k stream");

        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let rx_key_opus = derive_data_stream_keys(&secret, conn_id_opus).server_read_key;
        let mut enc_rtp = Vec::new();
        encrypt_rtp_packet(
            &rx_key_opus,
            101,
            true,
            1,
            0,
            11,
            0,
            &opus_payload,
            &mut enc_rtp,
        );
        tx.send_to(&enc_rtp, ("127.0.0.1", ports_opus.data_port))
            .unwrap();

        for _ in 0..40 {
            if handle_opus.stats_snapshot().rx_packets >= 1 {
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
        handle_opus.stop();
        let snap_opus = handle_opus.stats_snapshot();
        assert_eq!(snap_opus.rx_packets, 1);
        assert_eq!(snap_opus.rx_frames, 960);
        assert_eq!(snap_opus.decrypt_errs, 0);
        assert_eq!(snap_opus.decode_errs, 0);
        {
            let got = logs.lock().unwrap();
            assert!(
                got.iter().any(|l| {
                    l.contains("CARPLAY_AUDIO_RX_ACTIVE: stream_type=101")
                        && l.contains("codec=Opus")
                        && l.contains("rate=48000 dec_rate=48000")
                        && l.contains("samples=960")
                }),
                "expected full-band 48 kHz Opus RX_ACTIVE log, got: {got:?}"
            );
        }

        // 2) stream_type=101 with FMT_PCM_48000_STEREO (1 << 15): 48 kHz stereo L16 BE -> 480 frames
        let logs_pcm = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let logs_pcm_c = Arc::clone(&logs_pcm);
        let conn_id_pcm = 0x8877_6655_4433_2211u64;
        let pcm48_stereo: Vec<i16> = (0..480)
            .flat_map(|i| {
                let v = ((i as f32 * 0.2).sin() * 12_000.0) as i16;
                [v, -v]
            })
            .collect();
        let mut l16_payload = Vec::new();
        encode_i16_to_l16_be(&pcm48_stereo, &mut l16_payload);

        let cfg_pcm = RtpAudioStreamConfig {
            stream_type: 101,
            stream_connection_id: conn_id_pcm,
            audio_format: 1 << 15, // FMT_PCM_48000_STEREO
            audio_type: "default".into(),
            input: false,
            spf: 480,
            peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            peer_scope_id: 0,
            peer_data_port: None,
            peer_control_port: None,
            shared_secret: secret,
            alsa_dev: "null".into(),
            mic_tx_sndbuf: 32_768,
            telephony_aec: true,
        };
        let (ports_pcm, handle_pcm) = spawn_rtp_audio_stream(cfg_pcm, mixer, move |msg| {
            logs_pcm_c.lock().unwrap().push(msg.to_string());
        })
        .expect("spawn AltAudio 101 PCM 48k stereo stream");

        let rx_key_pcm = derive_data_stream_keys(&secret, conn_id_pcm).server_read_key;
        encrypt_rtp_packet(
            &rx_key_pcm,
            96,
            true,
            1,
            0,
            12,
            0,
            &l16_payload,
            &mut enc_rtp,
        );
        tx.send_to(&enc_rtp, ("127.0.0.1", ports_pcm.data_port))
            .unwrap();

        for _ in 0..40 {
            if handle_pcm.stats_snapshot().rx_packets >= 1 {
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
        handle_pcm.stop();
        mixer_stop.store(true, Ordering::SeqCst);

        let snap_pcm = handle_pcm.stats_snapshot();
        assert_eq!(snap_pcm.rx_packets, 1);
        assert_eq!(snap_pcm.rx_frames, 480);
        assert_eq!(snap_pcm.decrypt_errs, 0);
        assert_eq!(snap_pcm.decode_errs, 0);
        assert!(snap_pcm.max_peak_i16 > 10_000);
        let got_pcm = logs_pcm.lock().unwrap();
        assert!(
            got_pcm.iter().any(|l| {
                l.contains("CARPLAY_AUDIO_RX_ACTIVE: stream_type=101")
                    && l.contains("codec=L16Be")
                    && l.contains("rate=48000 dec_rate=48000 ch=2 samples=960")
                    && l.contains("lane=AltPrompt")
            }),
            "expected 48 kHz L16Be stereo RX_ACTIVE log, got: {got_pcm:?}"
        );
    }

    #[test]
    fn main_high_102_udp_rtx_0xd5_roundtrip_and_ooo_recovery_end_to_end() {
        use crate::alsa::StereoPlaybackSink;
        use crate::mixer::{AudioMixerHandle, MixerCallbacks};
        use std::net::Ipv4Addr;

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

        let peer_ctrl = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer_ctrl
            .set_read_timeout(Some(Duration::from_millis(1_000)))
            .unwrap();
        let peer_ctrl_port = peer_ctrl.local_addr().unwrap().port();

        let mixer_stop = Arc::new(AtomicBool::new(false));
        let mixer =
            AudioMixerHandle::spawn(false, DummySink, Arc::new(DummyCb), Arc::clone(&mixer_stop));
        let secret = [0x99u8; 32];
        let conn_id = 2121u64;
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
            peer_control_port: Some(peer_ctrl_port),
            shared_secret: secret,
            alsa_dev: "null".into(),
            mic_tx_sndbuf: 32_768,
            telephony_aec: true,
        };
        let (ports, handle) =
            spawn_rtp_audio_stream(cfg, mixer, |_| {}).expect("spawn MainHighAudio 102");
        let ctrl_port = ports.control_port.expect("MainHighAudio 102 controlPort");

        const RAW_AAC_LC_STEREO_SILENT: [u8; 6] = [0x21, 0x00, 0x00, 0x00, 0x00, 0x1C];

        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let rx_key = derive_data_stream_keys(&secret, conn_id).server_read_key;
        let send_seq = |sock: &UdpSocket, port: u16, seq: u16, wrap_0xd6: bool| {
            let mut enc = Vec::new();
            encrypt_rtp_packet(
                &rx_key,
                102,
                seq == 1,
                seq,
                u32::from(seq) * 1024,
                0x5566_7788,
                u64::from(seq),
                &RAW_AAC_LC_STEREO_SILENT,
                &mut enc,
            );
            if wrap_0xd6 {
                // Exact live iOS CarPlay MainHighAudio 0xD6 wire framing: outer 4 B
                // `[0x80, 0xD6, len_words_be]` + inner encrypted RTP with zeroed `inner[0..2]`.
                let words = ((enc.len() / 4) as u16).to_be_bytes();
                let mut rtx = Vec::with_capacity(4 + enc.len());
                rtx.extend_from_slice(&[0x80, RTCP_PT_RETRANSMIT_RESP, words[0], words[1]]);
                enc[0] = 0x00;
                enc[1] = 0x00;
                rtx.extend_from_slice(&enc);
                sock.send_to(&rtx, ("127.0.0.1", port)).unwrap();
            } else {
                sock.send_to(&enc, ("127.0.0.1", port)).unwrap();
            }
        };

        // Send seq=1, skip seq=2, send seq=3 -> cprxd must transmit exact 8-byte 0xD5 to peer_ctrl!
        send_seq(&tx, ports.data_port, 1, false);
        send_seq(&tx, ports.data_port, 3, false);

        let mut req_buf = [0u8; 32];
        let (n, _from) = peer_ctrl
            .recv_from(&mut req_buf)
            .expect("peer_ctrl must receive RTCP 0xD5 Retransmit Request");
        assert_eq!(n, 8);
        assert_eq!(
            &req_buf[..8],
            &[0x80, 0xD5, 0x00, 0x01, 0x00, 0x02, 0x00, 0x01],
            "expected exact AirPlay 0xD5 request for missing seq=2 count=1"
        );

        // Reply on cprxd's controlPort with 0xD6 carrying encrypted seq=2
        send_seq(&peer_ctrl, ctrl_port, 2, true);

        // Wait briefly for 1,2,3 to decode before testing dataPort OOO (5 then 4)
        for _ in 0..40 {
            if handle.stats_snapshot().rx_packets >= 3 {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }

        // Send seq=5 before seq=4 on dataPort -> recovered OOO without loss
        send_seq(&tx, ports.data_port, 5, false);
        thread::sleep(Duration::from_millis(5));
        send_seq(&tx, ports.data_port, 4, false);

        for _ in 0..50 {
            if handle.stats_snapshot().rx_packets >= 5 {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }

        handle.stop();
        mixer_stop.store(true, Ordering::SeqCst);

        let snap = handle.stats_snapshot();
        assert_eq!(snap.rx_packets, 5);
        assert_eq!(snap.rx_frames, 5 * 1024);
        assert!(snap.rtp_rtx_tx >= 1, "expected >=1 0xD5 RTX TX: {snap:?}");
        assert_eq!(snap.rtp_rtx_ok, 1, "expected 1 0xD6 RTX recovery: {snap:?}");
        assert_eq!(
            snap.rtp_ooo, 1,
            "expected 1 dataPort OOO recovery: {snap:?}"
        );
        assert_eq!(snap.rtp_lost, 0, "expected 0 unrecovered losses: {snap:?}");
        assert_eq!(snap.decrypt_errs, 0);
        assert_eq!(snap.decode_errs, 0);
    }

    #[test]
    fn main_high_102_learns_peer_ctrl_addr_from_0xd4_sync_when_setup_omits_control_port() {
        use crate::alsa::StereoPlaybackSink;
        use crate::mixer::{AudioMixerHandle, MixerCallbacks};
        use std::net::Ipv4Addr;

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

        let peer_ctrl = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer_ctrl
            .set_read_timeout(Some(Duration::from_millis(1_000)))
            .unwrap();

        let mixer_stop = Arc::new(AtomicBool::new(false));
        let mixer =
            AudioMixerHandle::spawn(false, DummySink, Arc::new(DummyCb), Arc::clone(&mixer_stop));
        let secret = [0xA5u8; 32];
        let conn_id = 2122u64;
        // Peer omitted `controlPort` in SETUP (`peer_control_port: None`), so `cprxd` must learn
        // it from the first valid peer-IP RTCP 0xD4 AudioSync packet via `recv_from()`.
        let cfg = RtpAudioStreamConfig {
            stream_type: 102,
            stream_connection_id: conn_id,
            audio_format: 1 << 22,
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
            telephony_aec: true,
        };
        let (ports, handle) =
            spawn_rtp_audio_stream(cfg, mixer, |_| {}).expect("spawn MainHighAudio 102");
        let ctrl_port = ports.control_port.expect("MainHighAudio 102 controlPort");

        // 1) Peer sends RTCP 0xD4 AudioSync (20 B) -> cprxd latches peer_ctrl_addr
        let mut sync_pkt = [0u8; 20];
        sync_pkt[0] = 0x80;
        sync_pkt[1] = RTCP_PT_AUDIO_SYNC;
        sync_pkt[3] = 0x04;
        peer_ctrl
            .send_to(&sync_pkt, ("127.0.0.1", ctrl_port))
            .unwrap();
        for _ in 0..40 {
            if handle.stats_snapshot().ctrl_rx_packets >= 1 {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(handle.stats_snapshot().ctrl_rx_packets, 1);

        // 2) Send seq=1 and seq=3 on dataPort -> learned peer_ctrl receives 0xD5 for seq=2!
        const RAW_AAC_LC_STEREO_SILENT: [u8; 6] = [0x21, 0x00, 0x00, 0x00, 0x00, 0x1C];
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let rx_key = derive_data_stream_keys(&secret, conn_id).server_read_key;
        let send_seq = |sock: &UdpSocket, port: u16, seq: u16, wrap_ios_0xd6: bool| {
            let mut enc = Vec::new();
            encrypt_rtp_packet(
                &rx_key,
                0x60,
                seq == 1,
                seq,
                u32::from(seq) * 1024,
                0,
                u64::from(seq),
                &RAW_AAC_LC_STEREO_SILENT,
                &mut enc,
            );
            if wrap_ios_0xd6 {
                let words = ((enc.len() / 4) as u16).to_be_bytes();
                let mut rtx = Vec::with_capacity(4 + enc.len());
                rtx.extend_from_slice(&[0x80, RTCP_PT_RETRANSMIT_RESP, words[0], words[1]]);
                enc[0] = 0x00;
                enc[1] = 0x00;
                rtx.extend_from_slice(&enc);
                sock.send_to(&rtx, ("127.0.0.1", port)).unwrap();
            } else {
                sock.send_to(&enc, ("127.0.0.1", port)).unwrap();
            }
        };

        send_seq(&tx, ports.data_port, 1, false);
        send_seq(&tx, ports.data_port, 3, false);

        let mut req_buf = [0u8; 32];
        let (n, _from) = peer_ctrl
            .recv_from(&mut req_buf)
            .expect("learned peer_ctrl must receive RTCP 0xD5 Retransmit Request");
        assert_eq!(n, 8);
        assert_eq!(
            &req_buf[..8],
            &[0x80, 0xD5, 0x00, 0x01, 0x00, 0x02, 0x00, 0x01]
        );

        // 3) Reply with iOS zeroed-prefix 0xD6 for seq=2 -> 0 decrypt_errs, 0 losses!
        send_seq(&peer_ctrl, ctrl_port, 2, true);
        for _ in 0..40 {
            if handle.stats_snapshot().rx_packets >= 3 {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }

        handle.stop();
        mixer_stop.store(true, Ordering::SeqCst);

        let snap = handle.stats_snapshot();
        assert_eq!(snap.rx_packets, 3);
        assert_eq!(snap.rx_frames, 3 * 1024);
        assert!(snap.rtp_rtx_tx >= 1);
        assert_eq!(snap.rtp_rtx_ok, 1);
        assert_eq!(snap.rtp_lost, 0);
        assert_eq!(snap.decrypt_errs, 0);
        assert_eq!(snap.decode_errs, 0);
    }

    #[test]
    fn wire_packet_type_for_log_preserves_8bit_rtcp_and_masks_rtp_marker() {
        // RTP (from_rtx=false): mask off Marker bit (bit 7)
        assert_eq!(wire_packet_type_for_log(0xE0, false), 0x60);
        assert_eq!(wire_packet_type_for_log(0x66, false), 0x66);
        // RTCP (from_rtx=true): preserve full 8-bit RTCP packet type (0xD6, NOT 0x56!)
        assert_eq!(
            wire_packet_type_for_log(RTCP_PT_RETRANSMIT_RESP, true),
            0xD6
        );
        assert_eq!(wire_packet_type_for_log(RTCP_PT_AUDIO_SYNC, true), 0xD4);

        // End-to-end check: a bad-tag RTCP 0xD6 packet on controlPort logs `pt=0xd6` (not `0x56`)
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
        let logs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let logs_c = Arc::clone(&logs);
        let cfg = RtpAudioStreamConfig {
            stream_type: 102,
            stream_connection_id: 2201,
            audio_format: 1 << 22,
            audio_type: "media".into(),
            input: false,
            spf: 1024,
            peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            peer_scope_id: 0,
            peer_data_port: None,
            peer_control_port: None,
            shared_secret: [0x11u8; 32],
            alsa_dev: "null".into(),
            mic_tx_sndbuf: 32_768,
            telephony_aec: true,
        };
        let (ports, handle) = spawn_rtp_audio_stream(cfg, mixer, move |msg| {
            logs_c.lock().unwrap().push(msg.to_string());
        })
        .expect("spawn MainHighAudio 102");
        let ctrl_port = ports.control_port.expect("MainHighAudio 102 controlPort");

        let mut bad_d6 = vec![0u8; 4 + RTP_MIN_ENC_PACKET_LEN];
        bad_d6[0] = 0x80;
        bad_d6[1] = RTCP_PT_RETRANSMIT_RESP;
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        tx.send_to(&bad_d6, ("127.0.0.1", ctrl_port)).unwrap();

        for _ in 0..40 {
            if handle.stats_snapshot().decrypt_errs >= 1 {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }

        handle.stop();
        mixer_stop.store(true, Ordering::SeqCst);

        let got = logs.lock().unwrap();
        assert!(
            got.iter().any(|l| {
                l.contains("AUDIO_RX_ERR: stream_type=102 kind=decrypt from_rtx=true")
                    && l.contains("pt=0xd6")
                    && !l.contains("pt=0x56")
            }),
            "expected failed RTCP 0xD6 decrypt log with full 8-bit pt=0xd6, got: {got:?}"
        );
    }

    #[test]
    fn telephony_aec_gating_engages_strictly_for_telephony_streams() {
        assert!(should_enable_telephony_aec(true, "telephony"));
        assert!(should_enable_telephony_aec(true, "Telephony"));
        assert!(!should_enable_telephony_aec(false, "telephony"));
        assert!(!should_enable_telephony_aec(true, "speechRecognition"));
        assert!(!should_enable_telephony_aec(true, "default"));
        assert!(!should_enable_telephony_aec(true, "media"));
        assert!(!should_enable_telephony_aec(true, "alert"));
        assert!(!should_enable_telephony_aec(true, ""));
    }

    #[test]
    fn telephony_aec_handover_reclaims_ring_across_async_prior_guard_drop() {
        use crate::alsa::StereoPlaybackSink;
        use crate::mixer::{AudioMixerHandle, MixerCallbacks};
        use std::net::Ipv4Addr;
        use std::sync::Mutex;

        // 1) Unit checks on `try_activate_aec_with_retry`: uncontended, contended+release, stop abort
        let ring_u = Arc::new(AecRefRing::new());
        let stop_u = AtomicBool::new(false);
        let t0 = Instant::now();
        let g0 = try_activate_aec_with_retry(&ring_u, &stop_u, Duration::from_millis(60))
            .expect("uncontended ring must activate immediately");
        assert!(
            t0.elapsed() < Duration::from_millis(15),
            "uncontended activate should not sleep"
        );
        // Contended + stop abort exits promptly well before max_wait
        let stop_abort = Arc::new(AtomicBool::new(false));
        let stop_abort_t = Arc::clone(&stop_abort);
        let abort_setter = thread::spawn(move || {
            thread::sleep(Duration::from_millis(8));
            stop_abort_t.store(true, Ordering::Release);
        });
        let t1 = Instant::now();
        assert!(
            try_activate_aec_with_retry(&ring_u, &stop_abort, Duration::from_millis(250)).is_none()
        );
        assert!(
            t1.elapsed() < Duration::from_millis(100),
            "stop flag must abort AEC retry early"
        );
        abort_setter.join().unwrap();
        // Contended + async release succeeds cleanly
        let dropper = thread::spawn(move || {
            thread::sleep(Duration::from_millis(12));
            drop(g0);
        });
        let g1 = try_activate_aec_with_retry(&ring_u, &stop_u, Duration::from_millis(100))
            .expect("must claim ring after async guard drop");
        dropper.join().unwrap();
        assert!(ring_u.is_active());
        drop(g1);
        assert!(!ring_u.is_active());

        // 2) Full `spawn_rtp_audio_stream` back-to-back telephony handover tests:
        //    (a) prior guard drops inside startup retry window (18 ms) -> `aec=on` on first packet
        //    (b) prior guard drops after startup retry window (95 ms) -> lazy loop activates AEC!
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
        let aec_ring = mixer.aec_ref_ring();
        let peer_rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer_port = peer_rx.local_addr().unwrap().port();

        let make_tel_cfg = |conn_id: u64| RtpAudioStreamConfig {
            stream_type: 100,
            stream_connection_id: conn_id,
            audio_format: 1 << 28, // 16 kHz Opus mono telephony
            audio_type: "telephony".into(),
            input: true,
            spf: 320,
            peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            peer_scope_id: 0,
            peer_data_port: Some(peer_port),
            peer_control_port: None,
            shared_secret: [0x22u8; 32],
            alsa_dev: "null".into(),
            mic_tx_sndbuf: 32_768,
            telephony_aec: true,
        };

        // Case (a): Prior telephony guard dropped asynchronously at +18 ms (inside 60 ms window)
        let prior_a = aec_ring.try_activate().expect("acquire prior guard A");
        let logs_a: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let logs_a_c = Arc::clone(&logs_a);
        let (_ports_a, handle_a) =
            spawn_rtp_audio_stream(make_tel_cfg(5001), mixer.clone(), move |m| {
                logs_a_c.lock().unwrap().push(m.to_string());
            })
            .expect("spawn telephony A");
        let drop_a = thread::spawn(move || {
            thread::sleep(Duration::from_millis(18));
            drop(prior_a);
        });
        let mut saw_aec_on = false;
        for _ in 0..80 {
            if logs_a
                .lock()
                .unwrap()
                .iter()
                .any(|l| l.contains("CARPLAY_MIC_TX_ACTIVE:") && l.contains("aec=on"))
            {
                saw_aec_on = true;
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        drop_a.join().unwrap();
        assert!(
            saw_aec_on,
            "handover within startup retry window must log aec=on, got: {:?}",
            logs_a.lock().unwrap()
        );
        assert!(aec_ring.is_active());
        handle_a.stop();
        for _ in 0..50 {
            if !aec_ring.is_active() {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert!(
            !aec_ring.is_active(),
            "stopping stream A must release AEC ring"
        );

        // Case (b): Prior telephony guard held past 60 ms window (+95 ms) -> lazy loop claims AEC!
        let prior_b = aec_ring.try_activate().expect("acquire prior guard B");
        let logs_b: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let logs_b_c = Arc::clone(&logs_b);
        let (_ports_b, handle_b) = spawn_rtp_audio_stream(make_tel_cfg(5002), mixer, move |m| {
            logs_b_c.lock().unwrap().push(m.to_string());
        })
        .expect("spawn telephony B");
        let drop_b = thread::spawn(move || {
            thread::sleep(Duration::from_millis(95));
            drop(prior_b);
        });
        let mut saw_late_or_on = false;
        for _ in 0..100 {
            let g = logs_b.lock().unwrap();
            if g.iter().any(|l| {
                l.contains("CARPLAY_MIC_AEC_ACTIVE:") && l.contains("late=true")
                    || (l.contains("CARPLAY_MIC_TX_ACTIVE:") && l.contains("aec=on"))
            }) {
                saw_late_or_on = true;
                break;
            }
            drop(g);
            thread::sleep(Duration::from_millis(10));
        }
        drop_b.join().unwrap();
        assert!(
            saw_late_or_on && aec_ring.is_active(),
            "late guard release must still activate telephony AEC, got: {:?}",
            logs_b.lock().unwrap()
        );
        handle_b.stop();
        for _ in 0..50 {
            if !aec_ring.is_active() {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert!(
            !aec_ring.is_active(),
            "stopping stream B must release AEC ring"
        );
        mixer_stop.store(true, Ordering::SeqCst);
    }
}
