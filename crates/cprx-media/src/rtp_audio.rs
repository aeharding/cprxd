// SPDX-License-Identifier: GPL-3.0-or-later
//! Encrypted CarPlay RTP Audio UDP Receiver (streams `100`, `101`, `102`) & Duplex Uplink
//! Microphone Transmitter (`type=100`, `input=true`, `PT=100`, `SO_SNDBUF=32768`, `AC_BE=0x00`,
//! drop `>160 ms` stale frames) (`docs/WIRE_SPEC.md` §11.1).

use crate::codecs::{
    AudioCodecKind, AudioFormatSpec, DownlinkDecoder, Stereo48kResampler, UplinkEncoder,
    downsample_48k_to_mono,
};
use crate::mixer::{AudioMixerHandle, MediaLaneProfile, MixerLane, classify_stream_lane};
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
/// Bounded sequence reorder window for `MainHighAudio (102)` (`16` packets ≈ `370 ms` @ 44.1 kHz).
pub const RTP_REORDER_WINDOW: usize = 16;
/// Holdback timeout before declaring a missing `MainHighAudio (102)` packet permanently lost (`100 ms`).
/// Sits strictly inside the `550 ms` prefill / `600 ms` Media ring with zero added end-to-end latency.
pub const RTP_REORDER_HOLDBACK_MS: u64 = 100;
/// Delay before sending the single bounded AirPlay RTCP `0xD5` Retransmit Request retry (`30 ms`).
pub const RTP_RTX_RETRY_MS: u64 = 30;
/// Maximum contiguous missing RTP gap eligible for an AirPlay RTCP `0xD5` Retransmit Request.
pub const RTP_RTX_MAX_GAP: u16 = 8;
/// Maximum consecutive unrecoverable `AacLc` packets concealed per gap (`1..=3`) so small RF drops
/// preserve exact sample-clock timing without synthesizing long silence on stream jumps.
pub const RTP_AAC_MAX_CONCEAL: u16 = 3;
/// Short linear fade-out ramp length (`64` samples ≈ `1.45 ms` @ 44.1 kHz) on unrecovered `AacLc`
/// concealment so missing packets never produce a hard step click.
pub const AAC_CONCEAL_FADE_FRAMES: usize = 64;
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

/// Encodes an 8-byte AirPlay RTCP Retransmit Request (`PT = 0xD5`) requesting `count` contiguous
/// missing RTP packets starting at `first_seq` (`WIRE_SPEC.md` §11.1).
#[inline]
pub fn encode_rtcp_retransmit_request(first_seq: u16, count: u16) -> [u8; 8] {
    let seq_b = first_seq.to_be_bytes();
    let cnt_b = count.to_be_bytes();
    [
        0x80,
        RTCP_PT_RETRANSMIT_REQ,
        0x00,
        0x01,
        seq_b[0],
        seq_b[1],
        cnt_b[0],
        cnt_b[1],
    ]
}

/// Synthesizes one concealed `AacLc` PCM frame block (`frames * channels` samples) using a short
/// smooth linear fade-out from `(last_l, last_r)` to silence so an unrecovered RF packet loss
/// preserves exact sample-clock timing without a hard step click.
pub fn synthesize_aac_concealment_pcm(
    last_l: i16,
    last_r: i16,
    channels: u8,
    frames: usize,
    out: &mut Vec<i16>,
) {
    out.clear();
    let ch = usize::from(channels.clamp(1, 2));
    if frames == 0 {
        return;
    }
    out.resize(frames * ch, 0);
    let fade = frames.min(AAC_CONCEAL_FADE_FRAMES);
    if fade == 0 || (last_l == 0 && last_r == 0) {
        return;
    }
    let denom = (fade + 1) as f32;
    for i in 0..fade {
        let gain = ((fade - i) as f32) / denom;
        let l = (f32::from(last_l) * gain).round().clamp(-32768.0, 32767.0) as i16;
        if ch == 2 {
            let r = (f32::from(last_r) * gain).round().clamp(-32768.0, 32767.0) as i16;
            out[i * 2] = l;
            out[i * 2 + 1] = r;
        } else {
            out[i] = l;
        }
    }
}

/// Action emitted by [`RtpReorderBuffer`] for the `MainHighAudio (102)` RX pipeline.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReorderAction {
    /// Deliver decrypted payload in exact RTP sequence order (`from_rtx` indicates `0xD6` recovery).
    Deliver {
        seq: u16,
        payload: Vec<u8>,
        from_rtx: bool,
    },
    /// Transmit an AirPlay RTCP `0xD5` Retransmit Request for `count` packets starting at `first_seq`.
    SendRtx { first_seq: u16, count: u16 },
    /// Permanently lost contiguous gap of `count` packets starting at `first_seq` (after holdback
    /// timeout or reorder-window overflow).
    LostGap { first_seq: u16, count: u16 },
}

#[derive(Clone)]
struct BufferedRtpPacket {
    seq: u16,
    payload: Vec<u8>,
    from_rtx: bool,
}

/// Bounded sequence-ordered RTP reorder & RTCP `0xD5` retransmit state machine for
/// `MainHighAudio (102)` (`16` slots, `100 ms` holdback, `30 ms` single bounded RTX retry).
///
/// Zero heap allocations occur in the common in-order fast path (`try_accept_in_order`).
pub struct RtpReorderBuffer {
    next_seq: Option<u16>,
    highest_seen: Option<u16>,
    slots: [Option<BufferedRtpPacket>; RTP_REORDER_WINDOW],
    buffered_count: usize,
    gap_started_ms: Option<u64>,
    gap_rtx_sent_count: u8,
    gap_rtx_last_ms: Option<u64>,
    last_rtx_req: Option<(u16, u16, u64)>,
    ooo_count: u32,
    lost_count: u32,
    rtx_tx_count: u32,
    rtx_ok_count: u32,
}

impl Default for RtpReorderBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl RtpReorderBuffer {
    pub fn new() -> Self {
        Self {
            next_seq: None,
            highest_seen: None,
            slots: std::array::from_fn(|_| None),
            buffered_count: 0,
            gap_started_ms: None,
            gap_rtx_sent_count: 0,
            gap_rtx_last_ms: None,
            last_rtx_req: None,
            ooo_count: 0,
            lost_count: 0,
            rtx_tx_count: 0,
            rtx_ok_count: 0,
        }
    }

    #[inline]
    pub fn has_pending_gap(&self) -> bool {
        self.buffered_count > 0 && self.gap_started_ms.is_some()
    }

    #[inline]
    pub fn ooo_count(&self) -> u32 {
        self.ooo_count
    }

    #[inline]
    pub fn lost_count(&self) -> u32 {
        self.lost_count
    }

    #[inline]
    pub fn rtx_tx_count(&self) -> u32 {
        self.rtx_tx_count
    }

    #[inline]
    pub fn rtx_ok_count(&self) -> u32 {
        self.rtx_ok_count
    }

    /// Computes the optimal `poll(2)` timeout in milliseconds (`50 ms` when quiescent, `1..=20 ms`
    /// while a missing-packet holdback / `0xD5` retry deadline is armed).
    pub fn poll_timeout_ms(&self, now_ms: u64) -> i32 {
        let Some(started) = self.gap_started_ms else {
            return 50;
        };
        if self.buffered_count == 0 {
            return 50;
        }
        let mut rem = started
            .saturating_add(RTP_REORDER_HOLDBACK_MS)
            .saturating_sub(now_ms);
        if self.gap_rtx_sent_count == 1
            && let Some(last_rtx) = self.gap_rtx_last_ms
        {
            let retry_rem = last_rtx
                .saturating_add(RTP_RTX_RETRY_MS)
                .saturating_sub(now_ms);
            rem = rem.min(retry_rem);
        }
        rem.clamp(1, 20) as i32
    }

    /// Zero-allocation fast path for the common in-order packet (or very first packet of stream).
    /// Returns `true` when the caller may decode `payload` directly without buffering.
    pub fn try_accept_in_order(&mut self, seq: u16, from_rtx: bool) -> bool {
        match self.next_seq {
            None => {
                self.next_seq = Some(seq.wrapping_add(1));
                self.highest_seen = Some(seq);
                if from_rtx {
                    self.rtx_ok_count = self.rtx_ok_count.saturating_add(1);
                }
                true
            }
            Some(expected) if seq == expected && self.buffered_count == 0 => {
                self.next_seq = Some(seq.wrapping_add(1));
                if self
                    .highest_seen
                    .is_none_or(|hi| (seq.wrapping_sub(hi) as i16) > 0)
                {
                    self.highest_seen = Some(seq);
                }
                if from_rtx {
                    self.rtx_ok_count = self.rtx_ok_count.saturating_add(1);
                }
                self.clear_gap_timer();
                true
            }
            Some(_) => false,
        }
    }

    /// Processes an out-of-order, gap-creating, or buffered-window packet and appends ordered
    /// [`ReorderAction`]s into `actions`. Returns `(new_ooo, new_lost, new_rtx_tx, new_rtx_ok)`.
    pub fn push_packet(
        &mut self,
        seq: u16,
        payload: &[u8],
        from_rtx: bool,
        now_ms: u64,
        actions: &mut Vec<ReorderAction>,
    ) -> (u32, u32, u32, u32) {
        let prev_ooo = self.ooo_count;
        let prev_lost = self.lost_count;
        let prev_rtx_tx = self.rtx_tx_count;
        let prev_rtx_ok = self.rtx_ok_count;

        if self.try_accept_in_order(seq, from_rtx) {
            actions.push(ReorderAction::Deliver {
                seq,
                payload: payload.to_vec(),
                from_rtx,
            });
            return self.delta_since(prev_ooo, prev_lost, prev_rtx_tx, prev_rtx_ok);
        }

        let is_behind_highest = !from_rtx
            && self
                .highest_seen
                .is_some_and(|hi| (seq.wrapping_sub(hi) as i16) < 0);
        if self
            .highest_seen
            .is_none_or(|hi| (seq.wrapping_sub(hi) as i16) > 0)
        {
            self.highest_seen = Some(seq);
        }

        let mut next = self.next_seq.unwrap_or(seq);
        let delta = seq.wrapping_sub(next) as i16;

        if delta < 0 {
            if is_behind_highest {
                self.ooo_count = self.ooo_count.saturating_add(1);
            }
            // Stale / already delivered or already expired packet: ignore cleanly.
            return self.delta_since(prev_ooo, prev_lost, prev_rtx_tx, prev_rtx_ok);
        }

        if delta == 0 {
            if is_behind_highest {
                self.ooo_count = self.ooo_count.saturating_add(1);
            }
            if from_rtx {
                self.rtx_ok_count = self.rtx_ok_count.saturating_add(1);
            }
            actions.push(ReorderAction::Deliver {
                seq,
                payload: payload.to_vec(),
                from_rtx,
            });
            next = next.wrapping_add(1);
            self.next_seq = Some(next);
            self.drain_contiguous(actions);
            self.refresh_gap_after_advance(now_ms, actions);
            return self.delta_since(prev_ooo, prev_lost, prev_rtx_tx, prev_rtx_ok);
        }

        // Huge discontinuity (> 64 packets ≈ > 1.5 s): reset cleanly to new stream sequence.
        if delta > 64 {
            self.clear_slots();
            self.clear_gap_timer();
            self.last_rtx_req = None;
            self.next_seq = Some(seq.wrapping_add(1));
            self.highest_seen = Some(seq);
            if from_rtx {
                self.rtx_ok_count = self.rtx_ok_count.saturating_add(1);
            }
            actions.push(ReorderAction::Deliver {
                seq,
                payload: payload.to_vec(),
                from_rtx,
            });
            return self.delta_since(prev_ooo, prev_lost, prev_rtx_tx, prev_rtx_ok);
        }

        // Reorder window overflow (`16 <= delta <= 64`): expire oldest missing head(s) so
        // buffered packets remain strictly bounded within `RTP_REORDER_WINDOW`.
        let mut head_advanced = false;
        while (seq.wrapping_sub(next) as i16) >= (RTP_REORDER_WINDOW as i16) {
            head_advanced = true;
            if let Some(pkt) = self.take_slot(next) {
                actions.push(ReorderAction::Deliver {
                    seq: pkt.seq,
                    payload: pkt.payload,
                    from_rtx: pkt.from_rtx,
                });
                next = next.wrapping_add(1);
            } else {
                let first_lost = next;
                let mut lost_cnt = 0u16;
                while (seq.wrapping_sub(next) as i16) >= (RTP_REORDER_WINDOW as i16)
                    && !self.has_slot(next)
                {
                    next = next.wrapping_add(1);
                    lost_cnt = lost_cnt.saturating_add(1);
                }
                if lost_cnt > 0 {
                    self.lost_count = self.lost_count.saturating_add(u32::from(lost_cnt));
                    actions.push(ReorderAction::LostGap {
                        first_seq: first_lost,
                        count: lost_cnt,
                    });
                }
            }
        }
        self.next_seq = Some(next);
        if head_advanced {
            self.drain_contiguous(actions);
            next = self.next_seq.unwrap_or(next);
        }

        // Now guaranteed `0 <= (seq - next) < RTP_REORDER_WINDOW`.
        if seq == next {
            if is_behind_highest {
                self.ooo_count = self.ooo_count.saturating_add(1);
            }
            if from_rtx {
                self.rtx_ok_count = self.rtx_ok_count.saturating_add(1);
            }
            actions.push(ReorderAction::Deliver {
                seq,
                payload: payload.to_vec(),
                from_rtx,
            });
            self.next_seq = Some(next.wrapping_add(1));
            self.drain_contiguous(actions);
            self.refresh_gap_after_advance(now_ms, actions);
        } else {
            let idx = (seq as usize) % RTP_REORDER_WINDOW;
            let already_present = self.slots[idx].as_ref().is_some_and(|p| p.seq == seq);
            if !already_present {
                if is_behind_highest {
                    self.ooo_count = self.ooo_count.saturating_add(1);
                }
                if self.slots[idx].is_none() {
                    self.buffered_count += 1;
                }
                if from_rtx {
                    self.rtx_ok_count = self.rtx_ok_count.saturating_add(1);
                }
                self.slots[idx] = Some(BufferedRtpPacket {
                    seq,
                    payload: payload.to_vec(),
                    from_rtx,
                });
            }
            if head_advanced {
                self.refresh_gap_after_advance(now_ms, actions);
            } else if self.gap_started_ms.is_none() {
                self.arm_new_gap(now_ms, actions);
            }
        }

        self.delta_since(prev_ooo, prev_lost, prev_rtx_tx, prev_rtx_ok)
    }

    /// Checks active holdback timeout (`100 ms`) and single bounded `0xD5` RTX retry (`30 ms`).
    /// Returns `(new_ooo, new_lost, new_rtx_tx, new_rtx_ok)`.
    pub fn poll_timeouts(
        &mut self,
        now_ms: u64,
        actions: &mut Vec<ReorderAction>,
    ) -> (u32, u32, u32, u32) {
        let prev_ooo = self.ooo_count;
        let prev_lost = self.lost_count;
        let prev_rtx_tx = self.rtx_tx_count;
        let prev_rtx_ok = self.rtx_ok_count;

        let Some(started) = self.gap_started_ms else {
            return (0, 0, 0, 0);
        };
        if self.buffered_count == 0 {
            self.clear_gap_timer();
            return (0, 0, 0, 0);
        }

        let elapsed = now_ms.saturating_sub(started);
        if elapsed >= RTP_REORDER_HOLDBACK_MS {
            let Some(mut next) = self.next_seq else {
                self.clear_gap_timer();
                return (0, 0, 0, 0);
            };
            let first_lost = next;
            let mut lost_cnt = 0u16;
            while lost_cnt < (RTP_REORDER_WINDOW as u16) && !self.has_slot(next) {
                next = next.wrapping_add(1);
                lost_cnt = lost_cnt.saturating_add(1);
            }
            if lost_cnt > 0 {
                self.lost_count = self.lost_count.saturating_add(u32::from(lost_cnt));
                actions.push(ReorderAction::LostGap {
                    first_seq: first_lost,
                    count: lost_cnt,
                });
            }
            if lost_cnt as usize >= RTP_REORDER_WINDOW {
                self.clear_slots();
            }
            self.next_seq = Some(next);
            self.drain_contiguous(actions);
            self.refresh_gap_after_advance(now_ms, actions);
        } else if self.gap_rtx_sent_count == 1
            && self
                .gap_rtx_last_ms
                .is_some_and(|t| now_ms.saturating_sub(t) >= RTP_RTX_RETRY_MS)
            && let Some(next) = self.next_seq
        {
            let missing = self.contiguous_missing_at_head(next);
            if (1..=RTP_RTX_MAX_GAP).contains(&missing) {
                self.rtx_tx_count = self.rtx_tx_count.saturating_add(1);
                self.gap_rtx_sent_count = 2;
                self.gap_rtx_last_ms = Some(now_ms);
                self.last_rtx_req = Some((next, missing, now_ms));
                actions.push(ReorderAction::SendRtx {
                    first_seq: next,
                    count: missing,
                });
            }
        }

        self.delta_since(prev_ooo, prev_lost, prev_rtx_tx, prev_rtx_ok)
    }

    #[inline]
    fn delta_since(
        &self,
        prev_ooo: u32,
        prev_lost: u32,
        prev_rtx_tx: u32,
        prev_rtx_ok: u32,
    ) -> (u32, u32, u32, u32) {
        (
            self.ooo_count.saturating_sub(prev_ooo),
            self.lost_count.saturating_sub(prev_lost),
            self.rtx_tx_count.saturating_sub(prev_rtx_tx),
            self.rtx_ok_count.saturating_sub(prev_rtx_ok),
        )
    }

    #[inline]
    fn has_slot(&self, seq: u16) -> bool {
        let idx = (seq as usize) % RTP_REORDER_WINDOW;
        self.slots[idx].as_ref().is_some_and(|p| p.seq == seq)
    }

    fn take_slot(&mut self, seq: u16) -> Option<BufferedRtpPacket> {
        let idx = (seq as usize) % RTP_REORDER_WINDOW;
        if self.slots[idx].as_ref().is_some_and(|p| p.seq == seq) {
            self.buffered_count = self.buffered_count.saturating_sub(1);
            return self.slots[idx].take();
        }
        None
    }

    fn clear_slots(&mut self) {
        self.slots.fill(None);
        self.buffered_count = 0;
    }

    fn clear_gap_timer(&mut self) {
        self.gap_started_ms = None;
        self.gap_rtx_sent_count = 0;
        self.gap_rtx_last_ms = None;
    }

    fn drain_contiguous(&mut self, actions: &mut Vec<ReorderAction>) {
        let Some(mut next) = self.next_seq else {
            return;
        };
        while let Some(pkt) = self.take_slot(next) {
            actions.push(ReorderAction::Deliver {
                seq: pkt.seq,
                payload: pkt.payload,
                from_rtx: pkt.from_rtx,
            });
            next = next.wrapping_add(1);
        }
        self.next_seq = Some(next);
    }

    fn contiguous_missing_at_head(&self, next: u16) -> u16 {
        let mut count = 0u16;
        let mut cur = next;
        while (count as usize) < RTP_REORDER_WINDOW && !self.has_slot(cur) {
            count += 1;
            cur = cur.wrapping_add(1);
        }
        count
    }

    fn arm_new_gap(&mut self, now_ms: u64, actions: &mut Vec<ReorderAction>) {
        self.gap_started_ms = Some(now_ms);
        self.gap_rtx_sent_count = 0;
        self.gap_rtx_last_ms = None;
        if let Some(next) = self.next_seq {
            let missing = self.contiguous_missing_at_head(next);
            if (1..=RTP_RTX_MAX_GAP).contains(&missing) {
                // Avoid firing an immediate duplicate 0xD5 when the remaining missing tail
                // was already requested as part of a multi-packet 0xD5 `< 30 ms` ago (e.g.,
                // when two back-to-back 0xD6 responses are being drained from the socket).
                if let Some((r_first, r_count, r_ms)) = self.last_rtx_req {
                    let off = next.wrapping_sub(r_first);
                    if now_ms.saturating_sub(r_ms) < RTP_RTX_RETRY_MS
                        && off < r_count
                        && u32::from(off) + u32::from(missing) <= u32::from(r_count)
                    {
                        self.gap_rtx_sent_count = 1;
                        self.gap_rtx_last_ms = Some(r_ms);
                        return;
                    }
                }
                self.rtx_tx_count = self.rtx_tx_count.saturating_add(1);
                self.gap_rtx_sent_count = 1;
                self.gap_rtx_last_ms = Some(now_ms);
                self.last_rtx_req = Some((next, missing, now_ms));
                actions.push(ReorderAction::SendRtx {
                    first_seq: next,
                    count: missing,
                });
            }
        }
    }

    fn refresh_gap_after_advance(&mut self, now_ms: u64, actions: &mut Vec<ReorderAction>) {
        if self.buffered_count == 0 {
            self.clear_gap_timer();
        } else {
            self.arm_new_gap(now_ms, actions);
        }
    }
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

struct RtpRxWorker<FLog: Fn(&str)> {
    stype: u8,
    spec: AudioFormatSpec,
    dec_rate: u32,
    lane: MixerLane,
    use_reorder: bool,
    rx_key: [u8; 32],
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

    fn apply_reorder_actions(
        &mut self,
        ctrl_sock: Option<&UdpSocket>,
        deltas: (u32, u32, u32, u32),
    ) {
        self.stats.add_rtp_ooo(deltas.0);
        self.stats.add_rtp_lost(deltas.1);
        for _ in 0..deltas.3 {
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

    fn handle_raw_rtp(
        &mut self,
        ctrl_sock: Option<&UdpSocket>,
        raw_pkt: &mut [u8],
        from_rtx: bool,
    ) {
        let n = raw_pkt.len();
        let Some((_pt, seq, _ts, payload)) = decrypt_rtp_in_place(&self.rx_key, raw_pkt) else {
            self.stats.inc_decrypt_err();
            if let Some(suppressed) = self.decrypt_err_lim.record(Instant::now()) {
                let hdr0 = raw_pkt.first().copied().unwrap_or(0);
                let hdr1 = raw_pkt.get(1).copied().unwrap_or(0);
                (self.log)(&format!(
                    "AUDIO_RX_ERR: stream_type={} kind=decrypt pkt_len={n} hdr0=0x{hdr0:02x} pt=0x{:02x} suppressed={suppressed}",
                    self.stype,
                    hdr1 & 0x7F
                ));
            }
            return;
        };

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
    let (ctrl_sock, ctrl_port, peer_ctrl_addr) =
        if cfg.stream_type == 102 || cfg.peer_control_port.is_some() {
            let cs = bind_dual_stack_udp()?;
            let cp = cs.local_addr()?.port();
            let cs_is_v6 = cs.local_addr().map(|a| a.is_ipv6()).unwrap_or(false);
            cs.set_nonblocking(true)?;
            let peer_addr = cfg
                .peer_control_port
                .filter(|&p| p > 0 && (cs_is_v6 || cfg.peer_ip.is_ipv4()))
                .map(|p| resolve_peer_udp_addr(cfg.peer_ip, cfg.peer_scope_id, p, cs_is_v6));
            (Some(cs), Some(cp), peer_addr)
        } else {
            (None, None, None)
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
                            match cs.recv(&mut ctrl_buf) {
                                Ok(n) if n > 0 => {
                                    worker.stats.inc_ctrl_rx();
                                    let hdr0 = ctrl_buf[0];
                                    let pt = ctrl_buf.get(1).copied().unwrap_or(0);
                                    if !worker.ctrl_rx_logged {
                                        worker.ctrl_rx_logged = true;
                                        (worker.log)(&format!(
                                            "CARPLAY_AUDIO_CTRL_RX: stream_type={stype} len={n} hdr0=0x{hdr0:02x} pt=0x{pt:02x}"
                                        ));
                                    }
                                    // AirPlay RTCP Retransmit Response (PT=0xD6) encapsulates the
                                    // original encrypted RTP packet immediately after the 4 B header.
                                    if n >= 4 + RTP_MIN_ENC_PACKET_LEN
                                        && (hdr0 >> 6) == 2
                                        && pt == RTCP_PT_RETRANSMIT_RESP
                                    {
                                        worker.handle_raw_rtp(
                                            Some(cs),
                                            &mut ctrl_buf[4..n],
                                            true,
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
                            Ok(n) => worker.handle_raw_rtp(
                                ctrl_sock.as_ref(),
                                &mut pkt_buf[..n],
                                false,
                            ),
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
    fn rtp_reorder_buffer_recovers_ooo_and_emits_0xd5_rtx_with_bounded_retry_and_wraparound() {
        // 1) Exact AirPlay 8-byte RTCP Retransmit Request (PT=0xD5) wire vector
        assert_eq!(
            encode_rtcp_retransmit_request(0x1234, 3),
            [0x80, 0xD5, 0x00, 0x01, 0x12, 0x34, 0x00, 0x03]
        );

        let mut rb = RtpReorderBuffer::new();
        let mut acts = Vec::new();

        // 2) Zero-alloc fast path for first & in-order packets
        assert!(rb.try_accept_in_order(10, false));
        assert!(rb.try_accept_in_order(11, false));
        assert_eq!(rb.poll_timeout_ms(100), 50);

        // 3) Out-of-order recovery (`12` delayed behind `13`) -> emits 0xD5, then drains 12+13
        rb.push_packet(13, &[13], false, 100, &mut acts);
        assert_eq!(
            acts,
            vec![ReorderAction::SendRtx {
                first_seq: 12,
                count: 1
            }]
        );
        assert!(rb.has_pending_gap());
        assert!(rb.poll_timeout_ms(105) <= 20);

        // Duplicate of buffered `13` must be ignored without inflating ooo_count or rtx_tx_count
        acts.clear();
        let dup_deltas = rb.push_packet(13, &[13], false, 106, &mut acts);
        assert!(acts.is_empty());
        assert_eq!(dup_deltas, (0, 0, 0, 0));

        // Late arrival of `12` on dataPort resolves OOO with 0 losses
        acts.clear();
        let ooo_deltas = rb.push_packet(12, &[12], false, 110, &mut acts);
        assert_eq!(ooo_deltas, (1, 0, 0, 0));
        assert_eq!(
            acts,
            vec![
                ReorderAction::Deliver {
                    seq: 12,
                    payload: vec![12],
                    from_rtx: false
                },
                ReorderAction::Deliver {
                    seq: 13,
                    payload: vec![13],
                    from_rtx: false
                },
            ]
        );
        assert!(!rb.has_pending_gap());

        // 4) Single bounded 30 ms 0xD5 retry + 0xD6 recovery (no 3rd 0xD5 send!)
        acts.clear();
        rb.push_packet(15, &[15], false, 200, &mut acts);
        assert_eq!(
            acts,
            vec![ReorderAction::SendRtx {
                first_seq: 14,
                count: 1
            }]
        );
        acts.clear();
        rb.poll_timeouts(229, &mut acts);
        assert!(acts.is_empty(), "retry must not fire before 30 ms");
        rb.poll_timeouts(230, &mut acts);
        assert_eq!(
            acts,
            vec![ReorderAction::SendRtx {
                first_seq: 14,
                count: 1
            }]
        );
        acts.clear();
        rb.poll_timeouts(275, &mut acts);
        assert!(acts.is_empty(), "retry must be strictly bounded to 1 retry");
        let rtx_deltas = rb.push_packet(14, &[14], true, 280, &mut acts);
        assert_eq!(rtx_deltas, (0, 0, 0, 1));
        assert_eq!(
            acts,
            vec![
                ReorderAction::Deliver {
                    seq: 14,
                    payload: vec![14],
                    from_rtx: true
                },
                ReorderAction::Deliver {
                    seq: 15,
                    payload: vec![15],
                    from_rtx: false
                },
            ]
        );

        // 5) Multi-packet gap `(16, 17)` dedup: when `16` arrives via 0xD6 right after 0xD5(16, 2),
        //    do NOT spam a duplicate immediate 0xD5(17, 1) while `17` is already in flight!
        acts.clear();
        rb.push_packet(18, &[18], false, 300, &mut acts);
        assert_eq!(
            acts,
            vec![ReorderAction::SendRtx {
                first_seq: 16,
                count: 2
            }]
        );
        acts.clear();
        rb.push_packet(16, &[16], true, 305, &mut acts);
        assert_eq!(
            acts,
            vec![ReorderAction::Deliver {
                seq: 16,
                payload: vec![16],
                from_rtx: true
            }]
        );
        acts.clear();
        rb.push_packet(17, &[17], true, 306, &mut acts);
        assert_eq!(
            acts,
            vec![
                ReorderAction::Deliver {
                    seq: 17,
                    payload: vec![17],
                    from_rtx: true
                },
                ReorderAction::Deliver {
                    seq: 18,
                    payload: vec![18],
                    from_rtx: false
                },
            ]
        );

        // 6) Unrecovered gap expires cleanly after 100 ms holdback -> LostGap + Deliver
        acts.clear();
        rb.push_packet(20, &[20], false, 400, &mut acts);
        acts.clear();
        rb.poll_timeouts(500, &mut acts);
        assert_eq!(
            acts,
            vec![
                ReorderAction::LostGap {
                    first_seq: 19,
                    count: 1
                },
                ReorderAction::Deliver {
                    seq: 20,
                    payload: vec![20],
                    from_rtx: false
                },
            ]
        );
        assert_eq!(rb.lost_count(), 1);

        // 7) 16-bit sequence wraparound (`0xFFFE -> 0x0000 -> 0xFFFF`)
        let mut wrap = RtpReorderBuffer::new();
        assert!(wrap.try_accept_in_order(0xFFFE, false));
        acts.clear();
        wrap.push_packet(0x0000, &[0], false, 10, &mut acts);
        assert_eq!(
            acts,
            vec![ReorderAction::SendRtx {
                first_seq: 0xFFFF,
                count: 1
            }]
        );
        acts.clear();
        wrap.push_packet(0xFFFF, &[0xFF], false, 15, &mut acts);
        assert_eq!(
            acts,
            vec![
                ReorderAction::Deliver {
                    seq: 0xFFFF,
                    payload: vec![0xFF],
                    from_rtx: false
                },
                ReorderAction::Deliver {
                    seq: 0x0000,
                    payload: vec![0],
                    from_rtx: false
                },
            ]
        );
        assert_eq!(wrap.ooo_count(), 1);
        assert_eq!(wrap.lost_count(), 0);

        // 8) Window overflow (`delta == 16`) expires missing head cleanly without panic
        let mut ov = RtpReorderBuffer::new();
        assert!(ov.try_accept_in_order(100, false));
        acts.clear();
        ov.push_packet(102, &[2], false, 10, &mut acts); // 101 missing, 102 buffered
        acts.clear();
        ov.push_packet(117, &[17], false, 20, &mut acts); // delta = 16 -> expires 101, delivers 102
        assert!(
            matches!(
                acts.first(),
                Some(ReorderAction::LostGap {
                    first_seq: 101,
                    count: 1
                })
            ),
            "expected LostGap for 101 on window overflow, got {acts:?}"
        );
        assert!(
            matches!(acts.get(1), Some(ReorderAction::Deliver { seq: 102, .. })),
            "expected buffered 102 delivered on window overflow, got {acts:?}"
        );

        // 9) Huge discontinuity (`delta > 64`) resets cleanly
        acts.clear();
        ov.push_packet(300, &[99], false, 30, &mut acts);
        assert_eq!(
            acts,
            vec![ReorderAction::Deliver {
                seq: 300,
                payload: vec![99],
                from_rtx: false
            }]
        );
        assert!(!ov.has_pending_gap());
        assert!(ov.try_accept_in_order(301, false));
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
                let mut rtx = Vec::with_capacity(4 + enc.len());
                rtx.extend_from_slice(&[0x80, RTCP_PT_RETRANSMIT_RESP, 0x00, 0x00]);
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
    fn aac_lc_unrecovered_gap_conceals_with_smooth_fade_and_exact_frame_count() {
        let mut out = Vec::new();
        synthesize_aac_concealment_pcm(12_000, -12_000, 2, 1_024, &mut out);
        assert_eq!(out.len(), 2_048);

        // Smooth monotonic fade across AAC_CONCEAL_FADE_FRAMES (64) without step discontinuity
        let mut prev_l = 12_000i16;
        let mut prev_r = -12_000i16;
        for f in 0..AAC_CONCEAL_FADE_FRAMES {
            let l = out[f * 2];
            let r = out[f * 2 + 1];
            assert!(
                l >= 0 && l <= prev_l && (prev_l - l) <= 250,
                "left fade step too sharp at frame {f}: prev={prev_l} cur={l}"
            );
            assert!(
                r <= 0 && r >= prev_r && (r - prev_r) <= 250,
                "right fade step too sharp at frame {f}: prev={prev_r} cur={r}"
            );
            prev_l = l;
            prev_r = r;
        }
        assert!(prev_l <= 250 && prev_r >= -250);
        // Exact zero tail after fade-out
        for &s in &out[AAC_CONCEAL_FADE_FRAMES * 2..] {
            assert_eq!(s, 0);
        }

        // Mono concealment preserves exact sample count
        synthesize_aac_concealment_pcm(8_000, 8_000, 1, 512, &mut out);
        assert_eq!(out.len(), 512);
        assert!(out[0] > 7_000 && out[0] < 8_000);
        assert_eq!(out[AAC_CONCEAL_FADE_FRAMES], 0);
    }

    #[test]
    fn main_high_102_half_percent_udp_loss_and_ooo_soak_has_zero_mixer_underruns() {
        use crate::mixer::{MediaLaneProfile, MixerCore};
        use std::collections::VecDeque;

        // Deterministic 180-second (18,000 × 10 ms periods) real-car Wi-Fi soak driving:
        //   418 ms burst volleys -> 0.5% combined UDP loss + OOO -> RtpReorderBuffer
        //   -> Stereo48kResampler (44.1 kHz -> 48 kHz) -> MixerCore (MainHighBurst)
        // Half of affected packets are recovered via OOO / 0xD6 within 30 ms; half are
        // permanently unrecovered and concealed via smooth fade-out after 100 ms holdback.
        let mut reorder = RtpReorderBuffer::new();
        let mut actions = Vec::new();
        let mut resampler = Stereo48kResampler::new(44_100, 2);
        let mut core = MixerCore::new(false);
        core.on_stream_opened_with_profile(
            MixerLane::Media,
            Some(MediaLaneProfile::MainHighBurst),
            0,
        );

        let mut pcm_44k = vec![0i16; 1_024 * 2];
        for f in 0..1_024 {
            let s = ((f as f32 * 0.08).sin() * 6_000.0) as i16;
            pcm_44k[f * 2] = s;
            pcm_44k[f * 2 + 1] = -s;
        }
        let mut pcm_conceal = Vec::with_capacity(2_048);
        let mut pcm_48k = Vec::with_capacity(2_500);
        let mut mix_out = [0i16; 480 * 2];

        // Pending delayed OOO or 0xD6 packets: `(deliver_at_ms, seq, from_rtx)`
        let mut delayed: VecDeque<(u64, u16, bool)> = VecDeque::new();
        let mut last_lr = (0i16, 0i16);

        let mut seq = 1u16;
        let mut pkt_num = 0u32;
        // Accumulate exact 44,100 Hz frames per 10 ms period (`441` frames/period) and emit
        // bursts every 420 ms (~18 packets/burst) matching Wave 19/20 iOS MainHighAudio pacing.
        let mut burst_frames_acc = 0u64;

        let deliver_pkt = |now_ms: u64,
                           resampler: &mut Stereo48kResampler,
                           core: &mut MixerCore,
                           pcm_44k: &[i16],
                           pcm_48k: &mut Vec<i16>,
                           last_lr: &mut (i16, i16)| {
            *last_lr = (pcm_44k[pcm_44k.len() - 2], pcm_44k[pcm_44k.len() - 1]);
            resampler.process(pcm_44k, pcm_48k);
            core.push_pcm(MixerLane::Media, pcm_48k, now_ms);
        };
        let conceal_gap = |now_ms: u64,
                           count: u16,
                           resampler: &mut Stereo48kResampler,
                           core: &mut MixerCore,
                           pcm_conceal: &mut Vec<i16>,
                           pcm_48k: &mut Vec<i16>,
                           last_lr: &mut (i16, i16)| {
            for _ in 0..count.min(RTP_AAC_MAX_CONCEAL) {
                synthesize_aac_concealment_pcm(last_lr.0, last_lr.1, 2, 1_024, pcm_conceal);
                *last_lr = (0, 0);
                resampler.process(pcm_conceal, pcm_48k);
                core.push_pcm(MixerLane::Media, pcm_48k, now_ms);
            }
        };

        for period in 0u64..18_000 {
            let now_ms = period * 10;

            // 1) Deliver any scheduled OOO / 0xD6 retransmitted packets due now
            let mut remaining = VecDeque::new();
            while let Some((due_ms, dseq, from_rtx)) = delayed.pop_front() {
                if due_ms <= now_ms {
                    actions.clear();
                    reorder.push_packet(dseq, &[], from_rtx, now_ms, &mut actions);
                    for a in actions.drain(..) {
                        match a {
                            ReorderAction::Deliver { .. } => deliver_pkt(
                                now_ms,
                                &mut resampler,
                                &mut core,
                                &pcm_44k,
                                &mut pcm_48k,
                                &mut last_lr,
                            ),
                            ReorderAction::LostGap { count, .. } => conceal_gap(
                                now_ms,
                                count,
                                &mut resampler,
                                &mut core,
                                &mut pcm_conceal,
                                &mut pcm_48k,
                                &mut last_lr,
                            ),
                            ReorderAction::SendRtx { .. } => {}
                        }
                    }
                } else {
                    remaining.push_back((due_ms, dseq, from_rtx));
                }
            }
            delayed = remaining;

            // 2) Generate burst volley every 420 ms (~18 AAC-LC 1024-sample packets @ 44.1 kHz)
            burst_frames_acc += 441;
            if period.is_multiple_of(42) {
                while burst_frames_acc >= 1_024 {
                    burst_frames_acc -= 1_024;
                    let cur_seq = seq;
                    seq = seq.wrapping_add(1);
                    pkt_num += 1;

                    // 0.5% impairment rate (`1` in every `200` packets):
                    //   - pkt_num % 600 == 200 -> delayed OOO on dataPort (+20 ms)
                    //   - pkt_num % 600 == 400 -> dropped on dataPort, recovered by 0xD6 (+20 ms)
                    //   - pkt_num % 600 == 0   -> permanently lost on Wi-Fi (concealed @ +100 ms)
                    if pkt_num.is_multiple_of(200) {
                        match pkt_num % 600 {
                            200 => delayed.push_back((now_ms + 20, cur_seq, false)),
                            400 => delayed.push_back((now_ms + 20, cur_seq, true)),
                            _ => {} // permanently unrecovered RF drop
                        }
                        continue;
                    }

                    if reorder.try_accept_in_order(cur_seq, false) {
                        deliver_pkt(
                            now_ms,
                            &mut resampler,
                            &mut core,
                            &pcm_44k,
                            &mut pcm_48k,
                            &mut last_lr,
                        );
                    } else {
                        actions.clear();
                        reorder.push_packet(cur_seq, &[], false, now_ms, &mut actions);
                        for a in actions.drain(..) {
                            match a {
                                ReorderAction::Deliver { .. } => deliver_pkt(
                                    now_ms,
                                    &mut resampler,
                                    &mut core,
                                    &pcm_44k,
                                    &mut pcm_48k,
                                    &mut last_lr,
                                ),
                                ReorderAction::LostGap { count, .. } => conceal_gap(
                                    now_ms,
                                    count,
                                    &mut resampler,
                                    &mut core,
                                    &mut pcm_conceal,
                                    &mut pcm_48k,
                                    &mut last_lr,
                                ),
                                ReorderAction::SendRtx { .. } => {}
                            }
                        }
                    }
                }
            }

            // 3) Poll reorder holdback & RTX retry timers
            if reorder.has_pending_gap() {
                actions.clear();
                reorder.poll_timeouts(now_ms, &mut actions);
                for a in actions.drain(..) {
                    match a {
                        ReorderAction::Deliver { .. } => deliver_pkt(
                            now_ms,
                            &mut resampler,
                            &mut core,
                            &pcm_44k,
                            &mut pcm_48k,
                            &mut last_lr,
                        ),
                        ReorderAction::LostGap { count, .. } => conceal_gap(
                            now_ms,
                            count,
                            &mut resampler,
                            &mut core,
                            &mut pcm_conceal,
                            &mut pcm_48k,
                            &mut last_lr,
                        ),
                        ReorderAction::SendRtx { .. } => {}
                    }
                }
            }

            // 4) Mix one 10 ms (480 frames @ 48 kHz) ALSA output period
            let _ = core.mix_period(&mut mix_out, now_ms);
        }

        let snap = core.ring_stats_snapshot();
        assert_eq!(
            snap.media_underruns, 0,
            "180 s 0.5% loss+OOO soak must have ZERO media underruns: {snap:?}"
        );
        assert_eq!(
            snap.media_trims, 0,
            "180 s 0.5% loss+OOO soak must have ZERO media trims: {snap:?}"
        );
        assert_eq!(
            snap.media_drift_ppm, 0,
            "reorder + 0xD6 + AAC concealment must keep exact sample-clock neutrality (drift_ppm=0): {snap:?}"
        );
        assert!(reorder.ooo_count() > 0, "expected OOO recoveries");
        assert!(reorder.rtx_ok_count() > 0, "expected 0xD6 RTX recoveries");
        assert!(
            reorder.lost_count() > 0,
            "expected concealed permanent drops"
        );
    }
}
