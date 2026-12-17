// SPDX-License-Identifier: GPL-3.0-or-later
//! Fixed-point 50 Hz -> 60 Hz PWL-EMA Multi-Touch Resampler (`docs/IPC_V1.md` §5).

use crate::descriptors::{DISPLAY_HEIGHT, DISPLAY_WIDTH};

pub const MAX_SLOTS: usize = 4;
const HIST_CAP: usize = 4;
/// Minimum continuous stationary duration before mid-drag velocity is zeroed.
/// Preserves release velocity across a single ~10 ms lift-debounce coordinate repeat while still
/// stopping accidental flings when the user genuinely holds still (>= 25 ms) before lifting.
const STATIONARY_ZERO_VELOCITY_US: u64 = 25_000;
/// Maximum age of the last real movement sample for velocity-consistent lift evaluation.
/// Covers 50–100 Hz panels plus single-frame UART/VSync jitter without causing accidental flings
/// after a long hold.
const LIFT_EXTRAP_WINDOW_US: u64 = 50_000;
/// Maximum idle window after the last real movement sample during which 60 Hz ticks stay active.
const STREAMING_IDLE_US: u64 = 35_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TouchResamplerConfig {
    pub enabled: bool,
    pub latency_us: u64,
    pub max_pred_us: u64,
    pub multitouch: bool,
    pub display_width: u16,
    pub display_height: u16,
}

impl Default for TouchResamplerConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            latency_us: 10_000,
            max_pred_us: 8_000,
            multitouch: true,
            display_width: DISPLAY_WIDTH,
            display_height: DISPLAY_HEIGHT,
        }
    }
}

/// Immediate HID report(s) produced by [`TouchResampler::feed`].
///
/// When a finger lifts and its velocity-consistent release coordinate advances beyond the last
/// emitted `Move` coordinate, `pre_up_move` flushes a final `touch=1` report at the release
/// coordinate immediately before `report` carries `touch=0`. This ensures iOS gesture recognizers
/// (including third-party `CPMapTemplate` pan/fling handlers) observe real `touchesMoved`
/// displacement right before `touchesEnded`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TouchFeedReports {
    pub pre_up_move: Option<Vec<u8>>,
    pub report: Option<Vec<u8>>,
}

impl TouchFeedReports {
    pub fn is_empty(&self) -> bool {
        self.pre_up_move.is_none() && self.report.is_none()
    }
}

impl IntoIterator for TouchFeedReports {
    type Item = Vec<u8>;
    type IntoIter =
        std::iter::Chain<std::option::IntoIter<Vec<u8>>, std::option::IntoIter<Vec<u8>>>;

    fn into_iter(self) -> Self::IntoIter {
        self.pre_up_move.into_iter().chain(self.report)
    }
}

#[derive(Debug, Clone, Copy, Default)]
struct Sample {
    t_us: u64,
    x: u16,
    y: u16,
}

#[derive(Debug, Clone, Default)]
struct FingerSlot {
    hist: [Sample; HIST_CAP],
    count: usize,
    vx_q12: i32,
    vy_q12: i32,
    /// Velocity immediately prior to `hist[count - 1]`, saved so `< 2 ms` burst overwrites
    /// recompute the EMA against `prev()` without losing displacement or double-blending.
    prev_vx_q12: i32,
    prev_vy_q12: i32,
    /// Set once identical `(x, y)` mid-drag repeats persist >= `STATIONARY_ZERO_VELOCITY_US`.
    /// Keeps `hist` intact for monotonicity while suppressing spurious ticks and flings.
    stationary_at_us: Option<u64>,
    emit_x: u16,
    emit_y: u16,
    active: bool,
    moved: bool,
    has_emitted: bool,
    /// True once `tick()` has emitted a moved sample on the `now_us - latency_us` timeline.
    has_ticked: bool,
    dirty: bool,
}

impl FingerSlot {
    fn last(&self) -> Sample {
        self.hist[self.count - 1]
    }

    fn prev(&self) -> Option<Sample> {
        if self.count >= 2 {
            Some(self.hist[self.count - 2])
        } else {
            None
        }
    }

    fn push_sample(&mut self, s: Sample) {
        if self.count < HIST_CAP {
            self.hist[self.count] = s;
            self.count += 1;
        } else {
            self.hist.copy_within(1..HIST_CAP, 0);
            self.hist[HIST_CAP - 1] = s;
        }
    }

    fn reset_single(&mut self, s: Sample) {
        self.hist[0] = s;
        self.count = 1;
        self.vx_q12 = 0;
        self.vy_q12 = 0;
        self.prev_vx_q12 = 0;
        self.prev_vy_q12 = 0;
        self.stationary_at_us = None;
    }

    fn is_streaming(&self, now_us: u64) -> bool {
        self.active
            && self.moved
            && self.stationary_at_us.is_none()
            && self.count >= 2
            && now_us.saturating_sub(self.last().t_us) <= STREAMING_IDLE_US
    }

    fn monotonic_clamp(&self, x: u16, y: u16) -> (u16, u16) {
        if self.has_emitted
            && self.count > 0
            && let Some(prev) = self.prev()
        {
            let last = self.last();
            let rdx = i64::from(last.x) - i64::from(prev.x);
            let rdy = i64::from(last.y) - i64::from(prev.y);
            let cdx = i64::from(x) - i64::from(self.emit_x);
            let cdy = i64::from(y) - i64::from(self.emit_y);
            if cdx * rdx + cdy * rdy < 0 {
                return (self.emit_x, self.emit_y);
            }
        }
        (x, y)
    }

    fn eval_at(&self, t_eval: u64, max_pred_us: u64, max_x: u16, max_y: u16) -> (u16, u16) {
        if self.count == 0 {
            return (self.emit_x, self.emit_y);
        }
        let last = self.last();
        let (xq12, yq12): (i64, i64) = if t_eval <= last.t_us {
            // Piecewise-Linear interpolation between bracketing real samples
            let mut found = None;
            for i in 0..self.count.saturating_sub(1) {
                let s0 = self.hist[i];
                let s1 = self.hist[i + 1];
                let dt = s1.t_us.saturating_sub(s0.t_us);
                if s0.t_us <= t_eval && t_eval <= s1.t_us && dt > 0 && dt <= 1_000_000 {
                    let frac_num = (t_eval - s0.t_us) as i64;
                    let dt_i = dt as i64;
                    let x = i64::from(s0.x) * 4096
                        + ((i64::from(s1.x) - i64::from(s0.x)) * 4096 * frac_num) / dt_i;
                    let y = i64::from(s0.y) * 4096
                        + ((i64::from(s1.y) - i64::from(s0.y)) * 4096 * frac_num) / dt_i;
                    found = Some((x, y));
                    break;
                }
            }
            match found {
                Some(p) => p,
                None => {
                    let first = self.hist[0];
                    if t_eval < first.t_us {
                        (i64::from(first.x) * 4096, i64::from(first.y) * 4096)
                    } else {
                        (i64::from(last.x) * 4096, i64::from(last.y) * 4096)
                    }
                }
            }
        } else {
            // Bounded extrapolation: never exceed min(max_pred_us, 0.6 * dt_last)
            let dt_last = self
                .prev()
                .map(|p| last.t_us.saturating_sub(p.t_us))
                .unwrap_or(20_000);
            let cap = max_pred_us.min((dt_last.saturating_mul(3)) / 5);
            let pred_us = t_eval.saturating_sub(last.t_us).min(cap) as i64;
            let x = i64::from(last.x) * 4096 + (i64::from(self.vx_q12) * pred_us) / 1000;
            let y = i64::from(last.y) * 4096 + (i64::from(self.vy_q12) * pred_us) / 1000;
            (x, y)
        };

        // Single General Monotonicity Invariant (Chromium rule)
        if self.has_emitted
            && let Some(prev) = self.prev()
        {
            let rdx = i64::from(last.x) - i64::from(prev.x);
            let rdy = i64::from(last.y) - i64::from(prev.y);
            let cdx = xq12 - i64::from(self.emit_x) * 4096;
            let cdy = yq12 - i64::from(self.emit_y) * 4096;
            if cdx * rdx + cdy * rdy < 0 {
                return (self.emit_x, self.emit_y);
            }
        }

        let ox = ((xq12 + 2048) >> 12).clamp(0, i64::from(max_x)) as u16;
        let oy = ((yq12 + 2048) >> 12).clamp(0, i64::from(max_y)) as u16;
        (ox, oy)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TouchContact {
    pub slot: u8,
    pub down: bool,
    pub x: u16,
    pub y: u16,
}

/// 4-slot 50/100->60 Hz PWL-EMA touch resampler producing USB HID reports.
pub struct TouchResampler {
    cfg: TouchResamplerConfig,
    slots: [FingerSlot; MAX_SLOTS],
}

impl TouchResampler {
    pub fn new(cfg: TouchResamplerConfig) -> Self {
        Self {
            cfg,
            slots: std::array::from_fn(|_| FingerSlot::default()),
        }
    }

    pub fn reset(&mut self) {
        self.slots = std::array::from_fn(|_| FingerSlot::default());
    }

    pub fn any_streaming(&self, now_us: u64) -> bool {
        self.cfg.enabled && self.slots.iter().any(|s| s.is_streaming(now_us))
    }

    /// Feeds one or more contacts from an incoming `T` or `MT` UDP datagram at `now_us`.
    /// Returns any immediate edge report(s) (`Down`, first move, optional pre-`Up` `Move` flush,
    /// and `Up`) that MUST be dispatched in order.
    pub fn feed(&mut self, contacts: &[TouchContact], now_us: u64) -> TouchFeedReports {
        let mut emit_now = false;
        let mut pending_lifts: [Option<(u16, u16)>; MAX_SLOTS] = [None; MAX_SLOTS];
        let mut need_pre_up_move = false;

        for c in contacts {
            let idx = usize::from(c.slot);
            if idx >= MAX_SLOTS {
                continue;
            }
            let x = c.x.min(self.cfg.display_width);
            let y = c.y.min(self.cfg.display_height);
            let s = &mut self.slots[idx];

            if !self.cfg.enabled {
                if c.down {
                    if !s.active || x != s.emit_x || y != s.emit_y {
                        s.active = true;
                        s.emit_x = x;
                        s.emit_y = y;
                        s.has_emitted = true;
                        emit_now = true;
                    }
                } else if s.active {
                    if (self.cfg.multitouch || idx == 0) && (x != s.emit_x || y != s.emit_y) {
                        need_pre_up_move = true;
                    }
                    pending_lifts[idx] = Some((x, y));
                }
                continue;
            }

            if c.down {
                if !s.active {
                    // 1. Finger Down: 0 ms press latency
                    s.active = true;
                    s.moved = false;
                    s.has_ticked = false;
                    s.reset_single(Sample { t_us: now_us, x, y });
                    s.emit_x = x;
                    s.emit_y = y;
                    s.has_emitted = true;
                    s.dirty = false;
                    emit_now = true;
                } else {
                    let last = s.last();
                    if x == last.x && y == last.y {
                        if !s.moved {
                            // 2. Stationary pre-move repeat
                            s.hist[s.count - 1].t_us = now_us;
                        } else if s.stationary_at_us.is_some()
                            || now_us.saturating_sub(last.t_us) >= STATIONARY_ZERO_VELOCITY_US
                        {
                            // 3. Genuine stationary hold (>= 25 ms): zero velocity and pause
                            // streaming ticks without wiping `hist` (preserves monotonicity on Up).
                            s.vx_q12 = 0;
                            s.vy_q12 = 0;
                            s.prev_vx_q12 = 0;
                            s.prev_vy_q12 = 0;
                            s.stationary_at_us = Some(now_us);
                        }
                        // Else (< 25 ms single lift-debounce repeat): keep velocity intact!
                    } else if !s.moved {
                        // 4. First movement: 0 ms drag-start latency
                        s.moved = true;
                        s.has_ticked = false;
                        s.stationary_at_us = None;
                        let dt_us = now_us.saturating_sub(last.t_us);
                        if (2_000..=35_000).contains(&dt_us) {
                            s.prev_vx_q12 = 0;
                            s.prev_vy_q12 = 0;
                            s.vx_q12 = (((i64::from(x) - i64::from(last.x)) * 4_096_000)
                                / (dt_us as i64)) as i32;
                            s.vy_q12 = (((i64::from(y) - i64::from(last.y)) * 4_096_000)
                                / (dt_us as i64)) as i32;
                            s.push_sample(Sample { t_us: now_us, x, y });
                        } else {
                            s.reset_single(Sample { t_us: now_us, x, y });
                        }
                        s.emit_x = x;
                        s.emit_y = y;
                        s.has_emitted = true;
                        s.dirty = false;
                        emit_now = true;
                    } else if let Some(stat_t) = s.stationary_at_us.take() {
                        // 5a. Resuming movement after a genuine >= 25 ms stationary hold
                        let dt_us = now_us.saturating_sub(stat_t);
                        if (2_000..=60_000).contains(&dt_us) {
                            s.hist[0] = Sample {
                                t_us: stat_t,
                                x: last.x,
                                y: last.y,
                            };
                            s.hist[1] = Sample { t_us: now_us, x, y };
                            s.count = 2;
                            s.prev_vx_q12 = 0;
                            s.prev_vy_q12 = 0;
                            s.vx_q12 = (((i64::from(x) - i64::from(last.x)) * 4_096_000)
                                / (dt_us as i64)) as i32;
                            s.vy_q12 = (((i64::from(y) - i64::from(last.y)) * 4_096_000)
                                / (dt_us as i64)) as i32;
                            s.dirty = true;
                        } else {
                            s.reset_single(Sample { t_us: now_us, x, y });
                            s.emit_x = x;
                            s.emit_y = y;
                            s.has_emitted = true;
                            s.has_ticked = false;
                            emit_now = true;
                        }
                    } else {
                        // 5b. Subsequent mid-drag moves
                        let dt_us = now_us.saturating_sub(last.t_us);
                        if dt_us < 2_000 {
                            // Burst arrival (< 2 ms apart, e.g. VSync-batched samples): overwrite
                            // the latest sample and recompute velocity against `prev()` blended
                            // with the saved pre-burst velocity so speed is never halved or lost.
                            s.hist[s.count - 1] = Sample { t_us: now_us, x, y };
                            if let Some(prev) = s.prev() {
                                let prev_dt = now_us.saturating_sub(prev.t_us);
                                if (2_000..=60_000).contains(&prev_dt) {
                                    let vx_inst = (((i64::from(x) - i64::from(prev.x)) * 4_096_000)
                                        / (prev_dt as i64))
                                        as i32;
                                    let vy_inst = (((i64::from(y) - i64::from(prev.y)) * 4_096_000)
                                        / (prev_dt as i64))
                                        as i32;
                                    if s.count <= 2 || prev_dt > 50_000 {
                                        s.vx_q12 = vx_inst;
                                        s.vy_q12 = vy_inst;
                                    } else {
                                        s.vx_q12 = ((166i64 * i64::from(vx_inst)
                                            + 90i64 * i64::from(s.prev_vx_q12))
                                            / 256)
                                            as i32;
                                        s.vy_q12 = ((166i64 * i64::from(vy_inst)
                                            + 90i64 * i64::from(s.prev_vy_q12))
                                            / 256)
                                            as i32;
                                    }
                                }
                            }
                            s.dirty = true;
                        } else if dt_us > 60_000 {
                            s.reset_single(Sample { t_us: now_us, x, y });
                            s.emit_x = x;
                            s.emit_y = y;
                            s.has_emitted = true;
                            s.has_ticked = false;
                            emit_now = true;
                        } else {
                            let vx_inst = (((i64::from(x) - i64::from(last.x)) * 4_096_000)
                                / (dt_us as i64)) as i32;
                            let vy_inst = (((i64::from(y) - i64::from(last.y)) * 4_096_000)
                                / (dt_us as i64)) as i32;
                            s.prev_vx_q12 = s.vx_q12;
                            s.prev_vy_q12 = s.vy_q12;
                            if s.count < 2 || dt_us > 50_000 {
                                s.vx_q12 = vx_inst;
                                s.vy_q12 = vy_inst;
                            } else {
                                // Exact 0.65 * v_new + 0.35 * v_prev EMA truncating toward zero
                                s.vx_q12 = ((166i64 * i64::from(vx_inst)
                                    + 90i64 * i64::from(s.vx_q12))
                                    / 256) as i32;
                                s.vy_q12 = ((166i64 * i64::from(vy_inst)
                                    + 90i64 * i64::from(s.vy_q12))
                                    / 256) as i32;
                            }
                            s.push_sample(Sample { t_us: now_us, x, y });
                            s.dirty = true;
                        }
                    }
                }
            } else if s.active {
                // Velocity-consistent Finger Up
                let (lift_x, lift_y) = if s.count > 0 {
                    let last = s.last();
                    if x == last.x && y == last.y {
                        let since_last_us = now_us.saturating_sub(last.t_us);
                        if s.moved
                            && s.stationary_at_us.is_none()
                            && (s.vx_q12 != 0 || s.vy_q12 != 0)
                            && since_last_us <= LIFT_EXTRAP_WINDOW_US
                        {
                            // Match the active emission timeline: once `tick()` has shifted
                            // emissions to `now_us - latency_us`, evaluate there so the pre-Up
                            // Move preserves exact finger velocity regardless of tick phase.
                            // For ultra-short flicks that lift before any tick, evaluate at
                            // `now_us` (matching FirstMove's 0 ms latency).
                            let t_lift = if s.has_ticked {
                                now_us.saturating_sub(self.cfg.latency_us)
                            } else {
                                now_us
                            };
                            s.eval_at(
                                t_lift,
                                self.cfg.max_pred_us,
                                self.cfg.display_width,
                                self.cfg.display_height,
                            )
                        } else {
                            // Genuine hold-still, stationary tap, or >50 ms idle gap: lift at the
                            // last emitted coordinate with zero sudden jump (no accidental fling).
                            (s.emit_x, s.emit_y)
                        }
                    } else {
                        s.monotonic_clamp(x, y)
                    }
                } else {
                    (x, y)
                };

                if (self.cfg.multitouch || idx == 0) && (lift_x != s.emit_x || lift_y != s.emit_y) {
                    need_pre_up_move = true;
                }
                pending_lifts[idx] = Some((lift_x, lift_y));
            }
        }

        // Flush a final `touch=1` Move to the release coordinate BEFORE lifting any slot whose
        // release coordinate advanced past its last emitted coordinate.
        let pre_up_move = if need_pre_up_move {
            for (idx, lift) in pending_lifts.iter().enumerate() {
                if let Some((lift_x, lift_y)) = *lift {
                    let s = &mut self.slots[idx];
                    s.emit_x = lift_x;
                    s.emit_y = lift_y;
                    s.has_emitted = true;
                    s.dirty = false;
                }
            }
            Some(self.encode_report())
        } else {
            None
        };

        for (idx, lift) in pending_lifts.iter().enumerate() {
            if let Some((lift_x, lift_y)) = *lift {
                let s = &mut self.slots[idx];
                s.active = false;
                s.moved = false;
                s.has_ticked = false;
                s.vx_q12 = 0;
                s.vy_q12 = 0;
                s.prev_vx_q12 = 0;
                s.prev_vy_q12 = 0;
                s.stationary_at_us = None;
                s.count = 0;
                s.emit_x = lift_x;
                s.emit_y = lift_y;
                s.dirty = false;
                emit_now = true;
            }
        }

        let report = if emit_now {
            Some(self.encode_report())
        } else {
            None
        };

        TouchFeedReports {
            pre_up_move,
            report,
        }
    }

    /// Evaluates the 60 Hz resampler tick at `now_us` and emits a report if any active finger moved.
    pub fn tick(&mut self, now_us: u64) -> Option<Vec<u8>> {
        if !self.cfg.enabled {
            return None;
        }
        let t_eval = now_us.saturating_sub(self.cfg.latency_us);
        let mut changed = false;

        for s in &mut self.slots {
            if !s.is_streaming(now_us) {
                continue;
            }
            let (nx, ny) = s.eval_at(
                t_eval,
                self.cfg.max_pred_us,
                self.cfg.display_width,
                self.cfg.display_height,
            );
            if nx != s.emit_x || ny != s.emit_y {
                s.emit_x = nx;
                s.emit_y = ny;
                s.has_emitted = true;
                s.has_ticked = true;
                s.dirty = false;
                changed = true;
            }
        }

        if changed {
            Some(self.encode_report())
        } else {
            None
        }
    }

    /// Encodes the current slot states into either the 24-byte 4-finger Multi-Touch HID report
    /// or the 5-byte single-touch fallback report.
    pub fn encode_report(&self) -> Vec<u8> {
        if self.cfg.multitouch {
            let mut out = vec![0u8; 24];
            for (i, s) in self.slots.iter().enumerate() {
                let base = i * 6;
                out[base] = i as u8;
                out[base + 1] = u8::from(s.active);
                out[base + 2..base + 4].copy_from_slice(&s.emit_x.to_le_bytes());
                out[base + 4..base + 6].copy_from_slice(&s.emit_y.to_le_bytes());
            }
            out
        } else {
            let s = &self.slots[0];
            let mut out = vec![0u8; 5];
            out[0] = u8::from(s.active);
            out[1..3].copy_from_slice(&s.emit_x.to_le_bytes());
            out[3..5].copy_from_slice(&s.emit_y.to_le_bytes());
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_slot_xy(rep: &[u8], slot: usize) -> (bool, u16, u16) {
        let base = slot * 6;
        (
            rep[base + 1] != 0,
            u16::from_le_bytes([rep[base + 2], rep[base + 3]]),
            u16::from_le_bytes([rep[base + 4], rep[base + 5]]),
        )
    }

    fn decode_slot0_xy(rep: &[u8]) -> (bool, u16, u16) {
        decode_slot_xy(rep, 0)
    }

    #[test]
    fn resamples_50hz_drag_monotonically_at_60hz_with_zero_backward_snap() {
        let mut rs = TouchResampler::new(TouchResamplerConfig::default());

        // Down at t=0 -> immediate 0 ms emit
        let r0 = rs
            .feed(
                &[TouchContact {
                    slot: 0,
                    down: true,
                    x: 100,
                    y: 200,
                }],
                0,
            )
            .report
            .expect("immediate down report");
        assert_eq!(decode_slot0_xy(&r0), (true, 100, 200));

        // First move at t=20ms -> immediate 0 ms drag-start emit
        let r1 = rs
            .feed(
                &[TouchContact {
                    slot: 0,
                    down: true,
                    x: 140,
                    y: 200,
                }],
                20_000,
            )
            .report
            .expect("immediate first-move report");
        assert_eq!(decode_slot0_xy(&r1), (true, 140, 200));

        // Feed 50 Hz samples (40ms, 60ms, 80ms, 100ms) while ticking at 60 Hz
        let mut prev_x = 140u16;
        for step in 2..=5u64 {
            let hw_t = step * 20_000;
            let hw_x = 100 + (step as u16) * 40;
            let _ = rs.feed(
                &[TouchContact {
                    slot: 0,
                    down: true,
                    x: hw_x,
                    y: 200,
                }],
                hw_t,
            );
            for sub in [hw_t + 6_000, hw_t + 16_667] {
                if let Some(rep) = rs.tick(sub) {
                    let (down, x, y) = decode_slot0_xy(&rep);
                    assert!(down);
                    assert_eq!(y, 200);
                    assert!(
                        x >= prev_x,
                        "Chromium monotonicity violated: {x} < {prev_x} at t={sub}"
                    );
                    prev_x = x;
                }
            }
        }

        // Lift at t=110ms -> immediate lift report (plus optional pre-Up Move)
        let lift = rs.feed(
            &[TouchContact {
                slot: 0,
                down: false,
                x: 300,
                y: 200,
            }],
            110_000,
        );
        if let Some(pre) = lift.pre_up_move {
            let (down, x, y) = decode_slot0_xy(&pre);
            assert!(down);
            assert_eq!(y, 200);
            assert!(x >= prev_x);
            prev_x = x;
        }
        let up = lift.report.expect("immediate up report");
        let (down, x, _) = decode_slot0_xy(&up);
        assert!(!down);
        assert!(x >= prev_x);
    }

    #[test]
    fn crisp_100hz_flick_flushes_final_move_before_up_with_exact_release_velocity() {
        let mut rs = TouchResampler::new(TouchResamplerConfig::default());

        // Constant 4.0 px/ms flick over 50 ms at 100 Hz, with LVDS-synthesized zero-delta Up
        // at t=50 ms (same coordinate as last Move at t=40 ms).
        let _ = rs.feed(
            &[TouchContact {
                slot: 0,
                down: true,
                x: 100,
                y: 240,
            }],
            0,
        );
        let first = rs.feed(
            &[TouchContact {
                slot: 0,
                down: true,
                x: 140,
                y: 240,
            }],
            10_000,
        );
        assert!(first.pre_up_move.is_none());
        assert_eq!(decode_slot0_xy(&first.report.unwrap()), (true, 140, 240));

        let _ = rs.feed(
            &[TouchContact {
                slot: 0,
                down: true,
                x: 180,
                y: 240,
            }],
            20_000,
        );
        let tick1 = rs.tick(26_667).expect("60 Hz tick emits at t=26.67ms");
        let (d1, x1, _) = decode_slot0_xy(&tick1);
        assert!(d1);
        assert_eq!(x1, 167); // eval_at(16.667ms) = 140 + 4 * 6.667 = 166.7 -> 167

        let _ = rs.feed(
            &[TouchContact {
                slot: 0,
                down: true,
                x: 220,
                y: 240,
            }],
            30_000,
        );
        let _ = rs.feed(
            &[TouchContact {
                slot: 0,
                down: true,
                x: 260,
                y: 240,
            }],
            40_000,
        );
        let tick2 = rs.tick(43_333).expect("60 Hz tick emits at t=43.33ms");
        let (d2, x2, _) = decode_slot0_xy(&tick2);
        assert!(d2);
        assert_eq!(x2, 233); // eval_at(33.333ms) = 220 + 4 * 3.333 = 233

        // Zero-delta LVDS Up at t=50ms -> must flush touch=1 at x=260 BEFORE touch=0 at x=260.
        // Displacement: 260 - 233 = +27 px over 6.667 ms = 4.05 px/ms (exact finger velocity!).
        let lift = rs.feed(
            &[TouchContact {
                slot: 0,
                down: false,
                x: 260,
                y: 240,
            }],
            50_000,
        );
        let pre = lift
            .pre_up_move
            .expect("must flush final Move (touch=1) before Up on active flick");
        let up = lift
            .report
            .expect("must emit Up (touch=0) after pre_up_move");
        assert_eq!(decode_slot0_xy(&pre), (true, 260, 240));
        assert_eq!(decode_slot0_xy(&up), (false, 260, 240));
    }

    #[test]
    fn single_10ms_stationary_repeat_preserves_fling_while_25ms_hold_zeros_velocity() {
        // Part A: Single 10 ms lift-debounce repeat right before Up preserves fling velocity.
        let mut rs = TouchResampler::new(TouchResamplerConfig::default());
        let _ = rs.feed(
            &[TouchContact {
                slot: 0,
                down: true,
                x: 100,
                y: 240,
            }],
            0,
        );
        let _ = rs.feed(
            &[TouchContact {
                slot: 0,
                down: true,
                x: 140,
                y: 240,
            }],
            10_000,
        );
        let _ = rs.feed(
            &[TouchContact {
                slot: 0,
                down: true,
                x: 180,
                y: 240,
            }],
            20_000,
        );
        let _ = rs.tick(26_667);
        let _ = rs.feed(
            &[TouchContact {
                slot: 0,
                down: true,
                x: 220,
                y: 240,
            }],
            30_000,
        );
        let _ = rs.feed(
            &[TouchContact {
                slot: 0,
                down: true,
                x: 260,
                y: 240,
            }],
            40_000,
        );
        let tick = rs.tick(43_333).expect("tick emits x=233");
        let (_, emit_before_repeat, _) = decode_slot0_xy(&tick);
        assert_eq!(emit_before_repeat, 233);

        // Single 10 ms stationary repeat at t=50ms -> must NOT zero vx_q12!
        let _ = rs.feed(
            &[TouchContact {
                slot: 0,
                down: true,
                x: 260,
                y: 240,
            }],
            50_000,
        );
        assert!(
            rs.slots[0].vx_q12 > 0,
            "single 10 ms stationary repeat must not zero velocity"
        );

        let lift = rs.feed(
            &[TouchContact {
                slot: 0,
                down: false,
                x: 260,
                y: 240,
            }],
            60_000,
        );
        let pre = lift
            .pre_up_move
            .expect("preserved velocity must flush pre-Up Move");
        let (pre_down, pre_x, _) = decode_slot0_xy(&pre);
        assert!(pre_down);
        assert!(
            pre_x >= 260,
            "expected preserved velocity lift >= 260, got {pre_x}"
        );
        let (up_down, up_x, _) = decode_slot0_xy(&lift.report.unwrap());
        assert!(!up_down);
        assert_eq!(up_x, pre_x);

        // Part B: Genuine >= 25 ms stationary hold zeroes velocity and emits NO accidental fling.
        let mut rs_hold = TouchResampler::new(TouchResamplerConfig::default());
        for (t, x) in [(0, 100), (10_000, 140), (20_000, 180), (30_000, 220)] {
            let _ = rs_hold.feed(
                &[TouchContact {
                    slot: 0,
                    down: true,
                    x,
                    y: 240,
                }],
                t,
            );
        }
        let tick_hold = rs_hold.tick(36_667).expect("tick emits mid-drag");
        let (_, last_emit_x, _) = decode_slot0_xy(&tick_hold);
        // Hold still at x=220 for 30 ms (40ms, 50ms, 60ms -> 30 ms >= 25 ms threshold)
        for t in [40_000, 50_000, 60_000] {
            let _ = rs_hold.feed(
                &[TouchContact {
                    slot: 0,
                    down: true,
                    x: 220,
                    y: 240,
                }],
                t,
            );
        }
        assert_eq!(rs_hold.slots[0].vx_q12, 0);
        assert!(!rs_hold.any_streaming(60_000));
        let hold_lift = rs_hold.feed(
            &[TouchContact {
                slot: 0,
                down: false,
                x: 220,
                y: 240,
            }],
            70_000,
        );
        assert!(
            hold_lift.pre_up_move.is_none(),
            "genuine hold-still lift must not inject a sudden pre-Up Move fling"
        );
        let (up_down, up_x, _) = decode_slot0_xy(&hold_lift.report.unwrap());
        assert!(!up_down);
        assert_eq!(up_x, last_emit_x);
    }

    #[test]
    fn sub_2ms_vsync_burst_samples_preserve_full_velocity() {
        let mut rs = TouchResampler::new(TouchResamplerConfig::default());
        let _ = rs.feed(
            &[TouchContact {
                slot: 0,
                down: true,
                x: 100,
                y: 200,
            }],
            0,
        );
        // Burst 1: two 100 Hz samples drained 30 us apart in one 60 Hz VSync tick (~3.6 px/ms)
        let _ = rs.feed(
            &[TouchContact {
                slot: 0,
                down: true,
                x: 130,
                y: 200,
            }],
            16_670,
        );
        let _ = rs.feed(
            &[TouchContact {
                slot: 0,
                down: true,
                x: 160,
                y: 200,
            }],
            16_700,
        );
        // Velocity should reflect full (160 - 100) / 16.70ms = ~3.59 px/ms (~14716 q12),
        // NOT the stale half-speed 1.80 px/ms (~7371 q12) from the first sample alone!
        let v1_px_per_ms = f64::from(rs.slots[0].vx_q12) / 4096.0;
        assert!(
            v1_px_per_ms > 3.4 && v1_px_per_ms < 3.8,
            "burst 1 velocity corrupted: {v1_px_per_ms:.2} px/ms"
        );

        // Burst 2: two more samples 30 us apart at t=33.34ms / 33.37ms (+60 px in 16.67ms)
        let _ = rs.feed(
            &[TouchContact {
                slot: 0,
                down: true,
                x: 190,
                y: 200,
            }],
            33_340,
        );
        let _ = rs.feed(
            &[TouchContact {
                slot: 0,
                down: true,
                x: 220,
                y: 200,
            }],
            33_370,
        );
        let v2_px_per_ms = f64::from(rs.slots[0].vx_q12) / 4096.0;
        assert!(
            v2_px_per_ms > 3.4 && v2_px_per_ms < 3.8,
            "burst 2 velocity corrupted: {v2_px_per_ms:.2} px/ms"
        );
    }

    #[test]
    fn gap_over_24ms_before_zero_delta_up_preserves_lift_velocity_without_cliff() {
        let mut rs = TouchResampler::new(TouchResamplerConfig::default());
        let _ = rs.feed(
            &[TouchContact {
                slot: 0,
                down: true,
                x: 100,
                y: 200,
            }],
            0,
        );
        let _ = rs.feed(
            &[TouchContact {
                slot: 0,
                down: true,
                x: 140,
                y: 200,
            }],
            10_000,
        );
        let _ = rs.feed(
            &[TouchContact {
                slot: 0,
                down: true,
                x: 180,
                y: 200,
            }],
            20_000,
        );
        let tick = rs.tick(26_667).expect("tick emits x=167");
        assert_eq!(decode_slot0_xy(&tick), (true, 167, 200));

        // 30 ms gap (> old 24 ms cliff, <= 50 ms window) before zero-delta Up at t=50ms
        let lift = rs.feed(
            &[TouchContact {
                slot: 0,
                down: false,
                x: 180,
                y: 200,
            }],
            50_000,
        );
        let pre = lift
            .pre_up_move
            .expect("30 ms gap must not drop un-emitted last movement at Up");
        let (pre_down, pre_x, _) = decode_slot0_xy(&pre);
        assert!(pre_down);
        assert!(
            pre_x >= 180,
            "expected pre-Up Move to reach >= 180 across 30 ms gap, got {pre_x}"
        );
        let (up_down, up_x, _) = decode_slot0_xy(&lift.report.unwrap());
        assert!(!up_down);
        assert_eq!(up_x, pre_x);
    }

    #[test]
    fn multitouch_two_finger_pinch_preserves_both_contacts_and_single_finger_lift() {
        let mut rs = TouchResampler::new(TouchResamplerConfig::default());

        // Two fingers touch down simultaneously at (300, 240) and (500, 240)
        let down = rs
            .feed(
                &[
                    TouchContact {
                        slot: 0,
                        down: true,
                        x: 300,
                        y: 240,
                    },
                    TouchContact {
                        slot: 1,
                        down: true,
                        x: 500,
                        y: 240,
                    },
                ],
                0,
            )
            .report
            .expect("immediate 2-finger down report");
        assert_eq!(decode_slot_xy(&down, 0), (true, 300, 240));
        assert_eq!(decode_slot_xy(&down, 1), (true, 500, 240));

        // Pinch outward at 100 Hz (slot 0 moves left, slot 1 moves right)
        for step in 1..=4u64 {
            let t = step * 10_000;
            let dx = (step as u16) * 20;
            let _ = rs.feed(
                &[
                    TouchContact {
                        slot: 0,
                        down: true,
                        x: 300 - dx,
                        y: 240,
                    },
                    TouchContact {
                        slot: 1,
                        down: true,
                        x: 500 + dx,
                        y: 240,
                    },
                ],
                t,
            );
            if step == 3 {
                let tick = rs.tick(t + 3_333).expect("tick updates both pinch slots");
                let (d0, x0, _) = decode_slot_xy(&tick, 0);
                let (d1, x1, _) = decode_slot_xy(&tick, 1);
                assert!(d0 && d1);
                assert!(x0 < 280 && x1 > 520);
            }
        }

        // Slot 0 lifts while Slot 1 remains active and moving
        let lift0 = rs.feed(
            &[
                TouchContact {
                    slot: 0,
                    down: false,
                    x: 220,
                    y: 240,
                },
                TouchContact {
                    slot: 1,
                    down: true,
                    x: 600,
                    y: 240,
                },
            ],
            50_000,
        );
        let pre = lift0
            .pre_up_move
            .expect("lifting slot 0 must flush pre-Up Move while keeping both slots down");
        assert_eq!(decode_slot_xy(&pre, 0), (true, 220, 240));
        assert!(
            decode_slot_xy(&pre, 1).0,
            "slot 1 must stay down in pre_up_move"
        );

        let up0 = lift0.report.expect("lift report for slot 0");
        assert_eq!(decode_slot_xy(&up0, 0), (false, 220, 240));
        assert!(
            decode_slot_xy(&up0, 1).0,
            "slot 1 must remain active after slot 0 lifts"
        );
        assert!(rs.any_streaming(50_000), "slot 1 must continue streaming");
    }

    #[test]
    fn passthrough_mode_emits_zero_latency_moves_and_preserves_pre_up_move_fling() {
        let mut rs = TouchResampler::new(TouchResamplerConfig {
            enabled: false,
            ..TouchResamplerConfig::default()
        });

        // 1) Down -> immediate report, zero streaming timer wakeups
        let down = rs.feed(
            &[TouchContact {
                slot: 0,
                down: true,
                x: 200,
                y: 240,
            }],
            0,
        );
        assert!(down.pre_up_move.is_none());
        assert_eq!(decode_slot_xy(&down.report.unwrap(), 0), (true, 200, 240));
        assert!(!rs.any_streaming(0));

        // 2) Mid-drag moves emit immediately (0 ms delay); identical stationary repeat deduplicates
        let m1 = rs.feed(
            &[TouchContact {
                slot: 0,
                down: true,
                x: 230,
                y: 240,
            }],
            10_000,
        );
        assert_eq!(decode_slot_xy(&m1.report.unwrap(), 0), (true, 230, 240));
        assert!(!rs.any_streaming(10_000));

        let dup = rs.feed(
            &[TouchContact {
                slot: 0,
                down: true,
                x: 230,
                y: 240,
            }],
            15_000,
        );
        assert!(dup.is_empty());

        // 3) Finger Up at an advanced release coordinate flushes pre_up_move before Up
        let up = rs.feed(
            &[TouchContact {
                slot: 0,
                down: false,
                x: 265,
                y: 240,
            }],
            20_000,
        );
        assert_eq!(
            decode_slot_xy(&up.pre_up_move.expect("pre_up_move flush"), 0),
            (true, 265, 240)
        );
        assert_eq!(
            decode_slot_xy(&up.report.expect("up report"), 0),
            (false, 265, 240)
        );
        assert!(!rs.any_streaming(20_000));
    }
}
