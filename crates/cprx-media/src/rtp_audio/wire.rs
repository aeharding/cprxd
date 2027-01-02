// SPDX-License-Identifier: GPL-3.0-or-later
//! RTP/RTCP AEAD packet encryption/decryption, dual-stack UDP binding, atomic RX stats,
//! and monotonic time helpers.

use super::{
    RTCP_PT_RETRANSMIT_RESP, RTP_HEADER_LEN, RTP_MIN_ENC_PACKET_LEN, RTP_NONCE_TAIL_LEN,
    RTP_TAG_LEN, RtpAudioStatsSnapshot,
};
use cprx_hap::aead;
use std::io;
use std::net::{IpAddr, SocketAddr, SocketAddrV6, UdpSocket};
use std::os::unix::io::FromRawFd;
use std::sync::atomic::{AtomicU32, Ordering};

/// Single-writer 32-bit atomic counters updated by the RTP RX thread (zero 64-bit atomics).
#[derive(Default)]
pub(super) struct RtpAudioStats {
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
    pub(super) fn record_decoded(&self, frames: usize, peak: u16) -> u32 {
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
    pub(super) fn inc_ctrl_rx(&self) {
        let next = self
            .ctrl_rx_packets
            .load(Ordering::Relaxed)
            .saturating_add(1);
        self.ctrl_rx_packets.store(next, Ordering::Release);
    }

    #[inline]
    pub(super) fn inc_decrypt_err(&self) {
        let next = self.decrypt_errs.load(Ordering::Relaxed).saturating_add(1);
        self.decrypt_errs.store(next, Ordering::Release);
    }

    #[inline]
    pub(super) fn inc_decode_err(&self) {
        let next = self.decode_errs.load(Ordering::Relaxed).saturating_add(1);
        self.decode_errs.store(next, Ordering::Release);
    }

    #[inline]
    pub(super) fn add_rtp_ooo(&self, delta: u32) {
        if delta > 0 {
            let next = self.rtp_ooo.load(Ordering::Relaxed).saturating_add(delta);
            self.rtp_ooo.store(next, Ordering::Release);
        }
    }

    #[inline]
    pub(super) fn add_rtp_lost(&self, delta: u32) {
        if delta > 0 {
            let next = self.rtp_lost.load(Ordering::Relaxed).saturating_add(delta);
            self.rtp_lost.store(next, Ordering::Release);
        }
    }

    #[inline]
    pub(super) fn inc_rtp_rtx_tx(&self) {
        let next = self.rtp_rtx_tx.load(Ordering::Relaxed).saturating_add(1);
        self.rtp_rtx_tx.store(next, Ordering::Release);
    }

    #[inline]
    pub(super) fn inc_rtp_rtx_ok(&self) {
        let next = self.rtp_rtx_ok.load(Ordering::Relaxed).saturating_add(1);
        self.rtp_rtx_ok.store(next, Ordering::Release);
    }

    pub(super) fn snapshot(&self) -> RtpAudioStatsSnapshot {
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

pub(super) fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

#[inline]
pub(super) fn ip_matches_peer(src: IpAddr, peer: IpAddr) -> bool {
    canonical_ip(src) == canonical_ip(peer)
}

pub(super) fn resolve_peer_udp_addr(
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

/// Header metadata and nonce counter for an outgoing HAP-encrypted RTP packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RtpPacketHeader {
    pub pt: u8,
    pub marker: bool,
    pub seq: u16,
    pub timestamp: u32,
    pub ssrc: u32,
    pub nonce_counter: u64,
}

/// Encrypts an uplink microphone RTP packet (`WIRE_SPEC.md` §11.1, Vector 7).
/// Writes `hdr(12) || ciphertext(N) || tag(16) || nonce_le(8)` into `out`.
pub fn encrypt_rtp_packet(key: &[u8; 32], hdr: RtpPacketHeader, payload: &[u8], out: &mut Vec<u8>) {
    out.clear();
    out.reserve(RTP_MIN_ENC_PACKET_LEN + payload.len());
    out.push(0x80); // V=2, P=0, X=0, CC=0
    out.push((if hdr.marker { 0x80 } else { 0x00 }) | (hdr.pt & 0x7F));
    out.extend_from_slice(&hdr.seq.to_be_bytes());
    out.extend_from_slice(&hdr.timestamp.to_be_bytes());
    out.extend_from_slice(&hdr.ssrc.to_be_bytes());

    let mut aad = [0u8; 8];
    aad.copy_from_slice(&out[4..12]);

    out.extend_from_slice(payload);
    let nonce = aead::hap_counter_nonce(hdr.nonce_counter);
    let tag = aead::seal_in_place(key, &nonce, &aad, &mut out[RTP_HEADER_LEN..]);
    out.extend_from_slice(&tag);
    out.extend_from_slice(&hdr.nonce_counter.to_le_bytes());
}

pub(super) fn bind_dual_stack_udp() -> io::Result<UdpSocket> {
    use std::os::unix::io::{AsRawFd, OwnedFd};

    // SAFETY: `libc::socket` creates a new unbound UDP/IPv6 socket fd with standard constants.
    #[cfg(target_os = "linux")]
    let raw = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    // SAFETY: `libc::socket` creates a new unbound UDP/IPv6 socket fd with standard constants.
    #[cfg(not(target_os = "linux"))]
    let raw = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM, 0) };

    if raw >= 0 {
        // SAFETY: `raw` is a freshly created, uniquely owned socket descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let raw = fd.as_raw_fd();
        #[cfg(not(target_os = "linux"))]
        // SAFETY: `raw` is a valid open socket fd owned exclusively by `fd`.
        let cloexec_ok = unsafe {
            let flags = libc::fcntl(raw, libc::F_GETFD);
            flags >= 0 && libc::fcntl(raw, libc::F_SETFD, flags | libc::FD_CLOEXEC) >= 0
        };
        #[cfg(target_os = "linux")]
        let cloexec_ok = true;

        // IPV6_V6ONLY=0 MUST be set BEFORE bind() (post-bind returns EINVAL on Linux/macOS).
        let zero: libc::c_int = 0;
        let rcvbuf: libc::c_int = 262_144;
        // SAFETY: `raw` is an open IPv6 socket fd and both option pointers point to valid `c_int`s
        // of exact length `size_of::<libc::c_int>()`.
        let v6only_ok = cloexec_ok
            && unsafe {
                libc::setsockopt(
                    raw,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_V6ONLY,
                    (&raw const zero).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                ) == 0
            };
        if v6only_ok {
            // Best-effort receive buffer enlargement (kernel may clamp to rmem_max).
            // SAFETY: `raw` is an open socket fd and `&rcvbuf` is a valid `c_int`.
            let _ = unsafe {
                libc::setsockopt(
                    raw,
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    (&raw const rcvbuf).cast::<libc::c_void>(),
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            // SAFETY: `libc::sockaddr_in6` is a plain-old-data C struct where all-zero bits are valid.
            let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            addr.sin6_port = 0;
            // SAFETY: `raw` is an open IPv6 socket fd and `&addr` points to a valid `sockaddr_in6`.
            if unsafe {
                libc::bind(
                    raw,
                    (&raw const addr).cast::<libc::sockaddr>(),
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            } == 0
            {
                return Ok(UdpSocket::from(fd));
            }
        }
    }
    UdpSocket::bind("0.0.0.0:0")
}

pub(super) fn mono_ms() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid stack-allocated `libc::timespec` writable by `clock_gettime`.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } == 0 && ts.tv_sec >= 0 {
        return (ts.tv_sec as u64)
            .saturating_mul(1_000)
            .saturating_add((ts.tv_nsec.max(0) as u64) / 1_000_000);
    }
    0
}
