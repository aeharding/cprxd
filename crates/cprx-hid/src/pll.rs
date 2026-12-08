// SPDX-License-Identifier: GPL-3.0-or-later
//! Wait-free ARMv7 32-bit seqlock 60 Hz Video-Frame PLL (`docs/GREENLIGHT_IPC_ABI.md` §5.4).
//!
//! Uses strictly `AtomicU32` (ZERO 64-bit atomics / ZERO `libatomic` `__atomic_*_8` imports).

use std::sync::atomic::{AtomicU32, Ordering, fence};

pub const FRAME_US: u64 = 16_667;
const OUTLIER_MIN_US: u64 = 14_000;
const OUTLIER_MAX_US: u64 = 19_000;
const ERR_CLAMP_US: i64 = 2_500;

/// Wait-free 60 Hz Video-Frame PLL synchronizing touch resampler ticks to live H.264 frames.
pub struct VideoFramePll {
    seq: AtomicU32,
    anchor_lo: AtomicU32,
    anchor_hi: AtomicU32,
    prev_vf_lo: AtomicU32,
    prev_vf_hi: AtomicU32,
    has_prev_vf: AtomicU32,
    locked_gen: AtomicU32,
    reset_gen: AtomicU32,
    writer_lock: AtomicU32,
}

impl Default for VideoFramePll {
    fn default() -> Self {
        Self::new()
    }
}

impl VideoFramePll {
    pub const fn new() -> Self {
        Self {
            seq: AtomicU32::new(0),
            anchor_lo: AtomicU32::new(0),
            anchor_hi: AtomicU32::new(0),
            prev_vf_lo: AtomicU32::new(0),
            prev_vf_hi: AtomicU32::new(0),
            has_prev_vf: AtomicU32::new(0),
            locked_gen: AtomicU32::new(0),
            reset_gen: AtomicU32::new(2), // Always even; locked sentinel = reset_gen | 1 (odd, never 0)
            writer_lock: AtomicU32::new(0),
        }
    }

    /// Resets PLL lock on session start / disconnect (non-blocking).
    pub fn reset(&self) {
        self.reset_gen.fetch_add(2, Ordering::Release);
        self.has_prev_vf.store(0, Ordering::Release);
    }

    /// Called by the Screen H.264 TCP receiver on every decoded `VideoFrame` arrival.
    /// Non-blocking try-lock; returns immediately if contended.
    pub fn observe_frame(&self, now_us: u64) {
        if self.writer_lock.swap(1, Ordering::Acquire) != 0 {
            return;
        }

        let rgen = self.reset_gen.load(Ordering::Acquire);
        let locked_sentinel = rgen | 1;
        let already_locked = self.locked_gen.load(Ordering::Relaxed) == locked_sentinel;

        let had_prev = self.has_prev_vf.load(Ordering::Relaxed) != 0;
        let prev_vf = ((self.prev_vf_hi.load(Ordering::Relaxed) as u64) << 32)
            | (self.prev_vf_lo.load(Ordering::Relaxed) as u64);

        self.prev_vf_lo.store(now_us as u32, Ordering::Relaxed);
        self.prev_vf_hi
            .store((now_us >> 32) as u32, Ordering::Relaxed);
        self.has_prev_vf.store(1, Ordering::Relaxed);

        if had_prev {
            let dt = now_us.saturating_sub(prev_vf);
            if (OUTLIER_MIN_US..=OUTLIER_MAX_US).contains(&dt) {
                let new_anchor = if !already_locked {
                    now_us
                } else {
                    let cur_anchor = ((self.anchor_hi.load(Ordering::Relaxed) as u64) << 32)
                        | (self.anchor_lo.load(Ordering::Relaxed) as u64);
                    let diff = now_us.saturating_sub(cur_anchor);
                    let steps = (diff + FRAME_US / 2) / FRAME_US;
                    let predicted = cur_anchor.saturating_add(steps.saturating_mul(FRAME_US));
                    let raw_err = (now_us as i64).saturating_sub(predicted as i64);
                    let err = raw_err.clamp(-ERR_CLAMP_US, ERR_CLAMP_US);
                    let adj = err >> 4; // err / 16 (sar4)
                    if adj >= 0 {
                        predicted.saturating_add(adj as u64)
                    } else {
                        predicted.saturating_sub(adj.unsigned_abs())
                    }
                };

                let s = self.seq.load(Ordering::Relaxed);
                self.seq.store(s.wrapping_add(1), Ordering::Relaxed);
                fence(Ordering::Release);
                self.anchor_lo.store(new_anchor as u32, Ordering::Relaxed);
                self.anchor_hi
                    .store((new_anchor >> 32) as u32, Ordering::Relaxed);
                self.seq.store(s.wrapping_add(2), Ordering::Release);
                self.locked_gen.store(locked_sentinel, Ordering::Release);
            }
        }

        self.writer_lock.store(0, Ordering::Release);
    }

    /// Reads the current locked anchor via wait-free seqlock retry loop (max 8 tries).
    pub fn read_anchor_us(&self) -> Option<u64> {
        for _ in 0..8 {
            let rgen1 = self.reset_gen.load(Ordering::Acquire);
            let lgen = self.locked_gen.load(Ordering::Acquire);
            if lgen != (rgen1 | 1) {
                return None;
            }
            let s1 = self.seq.load(Ordering::Acquire);
            if (s1 & 1) != 0 {
                continue;
            }
            let lo = self.anchor_lo.load(Ordering::Relaxed);
            let hi = self.anchor_hi.load(Ordering::Relaxed);
            fence(Ordering::Acquire);
            let s2 = self.seq.load(Ordering::Relaxed);
            let rgen2 = self.reset_gen.load(Ordering::Relaxed);
            if s1 == s2 && rgen1 == rgen2 {
                return Some(((hi as u64) << 32) | (lo as u64));
            }
        }
        None
    }

    /// Computes next 60 Hz resampler tick timestamp snapped to PLL phase (or free-running if unlocked).
    pub fn next_tick_us(&self, now_us: u64, min_gap_us: u64, phase_us: u64) -> u64 {
        let floor = now_us.saturating_add(min_gap_us);
        let Some(anchor) = self.read_anchor_us() else {
            return now_us.saturating_add(FRAME_US);
        };
        let target_base = anchor.saturating_add(phase_us % FRAME_US);
        if target_base >= floor {
            // Pull back if anchor was somehow >1 frame ahead
            let ahead = (target_base - floor) / FRAME_US;
            target_base - ahead * FRAME_US
        } else {
            let behind = floor - target_base;
            let k = behind.div_ceil(FRAME_US);
            target_base.saturating_add(k.saturating_mul(FRAME_US))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locks_on_60hz_frames_filters_outliers_and_resets_cleanly() {
        let pll = VideoFramePll::new();
        assert!(pll.read_anchor_us().is_none());

        // Single frame does not lock yet
        pll.observe_frame(1_000_000);
        assert!(pll.read_anchor_us().is_none());

        // Outlier gap (50 ms idle screen) does not lock
        pll.observe_frame(1_050_000);
        assert!(pll.read_anchor_us().is_none());

        // Valid 60 Hz frame (16.667 ms later) locks PLL
        pll.observe_frame(1_066_667);
        assert_eq!(pll.read_anchor_us(), Some(1_066_667));

        // Slight drift (+160 us) adjusts gently by err/16 = +10 us
        pll.observe_frame(1_083_494);
        assert_eq!(pll.read_anchor_us(), Some(1_083_344));

        // Next tick snaps cleanly onto anchor + k * 16667 >= now + min_gap
        let tick = pll.next_tick_us(1_084_000, 2_000, 0);
        assert_eq!(tick, 1_083_344 + FRAME_US);

        pll.reset();
        assert!(pll.read_anchor_us().is_none());
    }
}
