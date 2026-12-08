// SPDX-License-Identifier: GPL-3.0-or-later
//! Fixed-point 50 Hz -> 60 Hz PWL-EMA Multi-Touch Resampler (`docs/IPC_V1.md` §5).

use crate::descriptors::{DISPLAY_HEIGHT, DISPLAY_WIDTH};

pub const MAX_SLOTS: usize = 4;
const HIST_CAP: usize = 4;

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
    emit_x: u16,
    emit_y: u16,
    active: bool,
    moved: bool,
    has_emitted: bool,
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
    }

    fn is_streaming(&self, now_us: u64) -> bool {
        self.active
            && self.moved
            && self.count >= 2
            && now_us.saturating_sub(self.last().t_us) <= 23_000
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

/// 4-slot 50->60 Hz PWL-EMA touch resampler producing USB HID reports.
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
    /// Returns `Some(hid_report)` when an immediate edge report (Down, first move, or Up) MUST be sent.
    pub fn feed(&mut self, contacts: &[TouchContact], now_us: u64) -> Option<Vec<u8>> {
        let mut emit_now = false;

        for c in contacts {
            let idx = usize::from(c.slot);
            if idx >= MAX_SLOTS {
                continue;
            }
            let x = c.x.min(self.cfg.display_width);
            let y = c.y.min(self.cfg.display_height);
            let s = &mut self.slots[idx];

            if !self.cfg.enabled {
                if c.down != s.active || x != s.emit_x || y != s.emit_y {
                    s.active = c.down;
                    s.emit_x = x;
                    s.emit_y = y;
                    s.has_emitted = true;
                    emit_now = true;
                }
                continue;
            }

            if c.down {
                if !s.active {
                    // 1. Finger Down: 0 ms press latency
                    s.active = true;
                    s.moved = false;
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
                        } else {
                            // 3. Stationary mid-drag repeat: zero velocity to prevent overshoot
                            s.vx_q12 = 0;
                            s.vy_q12 = 0;
                        }
                    } else if !s.moved {
                        // 4. First movement: 0 ms drag-start latency
                        s.moved = true;
                        let dt_us = now_us.saturating_sub(last.t_us);
                        if (2_000..=35_000).contains(&dt_us) {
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
                    } else {
                        // 5. Subsequent mid-drag moves
                        let dt_us = now_us.saturating_sub(last.t_us);
                        if dt_us < 2_000 {
                            s.hist[s.count - 1] = Sample { t_us: now_us, x, y };
                        } else if dt_us > 60_000 {
                            s.reset_single(Sample { t_us: now_us, x, y });
                            s.emit_x = x;
                            s.emit_y = y;
                            s.has_emitted = true;
                            emit_now = true;
                        } else {
                            let vx_inst = (((i64::from(x) - i64::from(last.x)) * 4_096_000)
                                / (dt_us as i64)) as i32;
                            let vy_inst = (((i64::from(y) - i64::from(last.y)) * 4_096_000)
                                / (dt_us as i64)) as i32;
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
                        if now_us.saturating_sub(last.t_us) <= 24_000 && s.moved {
                            s.eval_at(
                                now_us,
                                self.cfg.max_pred_us,
                                self.cfg.display_width,
                                self.cfg.display_height,
                            )
                        } else {
                            (s.emit_x, s.emit_y)
                        }
                    } else if s.has_emitted
                        && let Some(prev) = s.prev()
                    {
                        let rdx = i64::from(last.x) - i64::from(prev.x);
                        let rdy = i64::from(last.y) - i64::from(prev.y);
                        let cdx = i64::from(x) - i64::from(s.emit_x);
                        let cdy = i64::from(y) - i64::from(s.emit_y);
                        if cdx * rdx + cdy * rdy < 0 {
                            (s.emit_x, s.emit_y)
                        } else {
                            (x, y)
                        }
                    } else {
                        (x, y)
                    }
                } else {
                    (x, y)
                };

                s.active = false;
                s.moved = false;
                s.vx_q12 = 0;
                s.vy_q12 = 0;
                s.count = 0;
                s.emit_x = lift_x;
                s.emit_y = lift_y;
                s.dirty = false;
                emit_now = true;
            }
        }

        if emit_now {
            Some(self.encode_report())
        } else {
            None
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

    fn decode_slot0_xy(rep: &[u8]) -> (bool, u16, u16) {
        (
            rep[1] != 0,
            u16::from_le_bytes([rep[2], rep[3]]),
            u16::from_le_bytes([rep[4], rep[5]]),
        )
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
            .expect("immediate first-move report");
        assert_eq!(decode_slot0_xy(&r1), (true, 140, 200));

        // Feed 50 Hz samples (40ms, 60ms, 80ms) while ticking at 60 Hz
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

        // Lift at t=110ms -> immediate lift report
        let up = rs
            .feed(
                &[TouchContact {
                    slot: 0,
                    down: false,
                    x: 300,
                    y: 200,
                }],
                110_000,
            )
            .expect("immediate up report");
        let (down, x, _) = decode_slot0_xy(&up);
        assert!(!down);
        assert!(x >= prev_x);
    }
}
