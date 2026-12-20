// SPDX-License-Identifier: GPL-3.0-or-later
//! Pure deterministic RTP sequence tracking, bounded `MainHighAudio (102)` reorder buffer,
//! AirPlay RTCP `0xD5` Retransmit Request framing, and smooth `AacLc` fade-out concealment
//! (`docs/WIRE_SPEC.md` §11.1).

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

/// Named counter increments produced by a single [`RtpReorderBuffer`] operation.
///
/// Actual wire `0xD5` transmissions are counted at the UDP `send_to` site when executing
/// [`ReorderAction::SendRtx`] so telemetry reflects kernel-accepted socket writes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReorderDeltas {
    pub ooo: u32,
    pub lost: u32,
    pub rtx_ok: u32,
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
    /// [`ReorderAction`]s into `actions`.
    pub fn push_packet(
        &mut self,
        seq: u16,
        payload: &[u8],
        from_rtx: bool,
        now_ms: u64,
        actions: &mut Vec<ReorderAction>,
    ) -> ReorderDeltas {
        let prev_ooo = self.ooo_count;
        let prev_lost = self.lost_count;
        let prev_rtx_ok = self.rtx_ok_count;

        if self.try_accept_in_order(seq, from_rtx) {
            actions.push(ReorderAction::Deliver {
                seq,
                payload: payload.to_vec(),
                from_rtx,
            });
            return self.delta_since(prev_ooo, prev_lost, prev_rtx_ok);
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
            return self.delta_since(prev_ooo, prev_lost, prev_rtx_ok);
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
            return self.delta_since(prev_ooo, prev_lost, prev_rtx_ok);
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
            return self.delta_since(prev_ooo, prev_lost, prev_rtx_ok);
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

        self.delta_since(prev_ooo, prev_lost, prev_rtx_ok)
    }

    /// Checks active holdback timeout (`100 ms`) and single bounded `0xD5` RTX retry (`30 ms`).
    pub fn poll_timeouts(
        &mut self,
        now_ms: u64,
        actions: &mut Vec<ReorderAction>,
    ) -> ReorderDeltas {
        let prev_ooo = self.ooo_count;
        let prev_lost = self.lost_count;
        let prev_rtx_ok = self.rtx_ok_count;

        let Some(started) = self.gap_started_ms else {
            return ReorderDeltas::default();
        };
        if self.buffered_count == 0 {
            self.clear_gap_timer();
            return ReorderDeltas::default();
        }

        let elapsed = now_ms.saturating_sub(started);
        if elapsed >= RTP_REORDER_HOLDBACK_MS {
            let Some(mut next) = self.next_seq else {
                self.clear_gap_timer();
                return ReorderDeltas::default();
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

        self.delta_since(prev_ooo, prev_lost, prev_rtx_ok)
    }

    #[inline]
    fn delta_since(&self, prev_ooo: u32, prev_lost: u32, prev_rtx_ok: u32) -> ReorderDeltas {
        ReorderDeltas {
            ooo: self.ooo_count.saturating_sub(prev_ooo),
            lost: self.lost_count.saturating_sub(prev_lost),
            rtx_ok: self.rtx_ok_count.saturating_sub(prev_rtx_ok),
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codecs::Stereo48kResampler;
    use crate::mixer::{MediaLaneProfile, MixerCore, MixerLane};
    use std::collections::VecDeque;

    #[test]
    fn rtp_seq_advance_drops_out_of_order_and_handles_wraparound() {
        assert_eq!(rtp_seq_advance(None, 100), Some(0));
        assert_eq!(rtp_seq_advance(Some(100), 101), Some(0));
        assert_eq!(rtp_seq_advance(Some(100), 103), Some(2));
        // Duplicate / out-of-order rejected cleanly
        assert_eq!(rtp_seq_advance(Some(100), 100), None);
        assert_eq!(rtp_seq_advance(Some(100), 99), None);
        assert_eq!(rtp_seq_advance(Some(100), 50), None);
        // 16-bit sequence wraparound
        assert_eq!(rtp_seq_advance(Some(65_535), 0), Some(0));
        assert_eq!(rtp_seq_advance(Some(65_534), 1), Some(2));
        assert_eq!(rtp_seq_advance(Some(0), 65_535), None);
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
        assert_eq!(dup_deltas, ReorderDeltas::default());

        // Late arrival of `12` on dataPort resolves OOO with 0 losses
        acts.clear();
        let ooo_deltas = rb.push_packet(12, &[12], false, 110, &mut acts);
        assert_eq!(
            ooo_deltas,
            ReorderDeltas {
                ooo: 1,
                lost: 0,
                rtx_ok: 0
            }
        );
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
        assert_eq!(
            rtx_deltas,
            ReorderDeltas {
                ooo: 0,
                lost: 0,
                rtx_ok: 1
            }
        );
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
        // Deterministic 180-second (18,000 × 10 ms periods) real-car Wi-Fi soak driving:
        //   420 ms burst volleys -> 0.5% combined UDP loss + OOO -> RtpReorderBuffer
        //   -> Stereo48kResampler (44.1 kHz -> 48 kHz) -> MixerCore (MainHighBurst)
        // Two-thirds of affected packets recover via OOO / 0xD6 within 20 ms; one-third are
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
