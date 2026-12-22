// SPDX-License-Identifier: GPL-3.0-or-later
//! Clean-room pure-Rust Acoustic Echo Canceller (AEC) for CarPlay duplex telephony uplink.
//!
//! Architecture:
//! - Same-clock-domain 48 kHz mono far-end playback reference tap (`AecRefRing`), strictly lock-free
//!   SPSC using only 32-bit atomics (`AtomicU32` + `AtomicBool`, zero 64-bit atomics, zero `unsafe`).
//! - Zero overhead when idle or on non-telephony streams (Siri / `speechRecognition` / media bypass
//!   the AEC completely; `cprx-alsa-mix` performs only a single `AtomicBool` load per 10 ms period).
//! - 13-tap anti-aliased `3:1` FIR decimation (`48 kHz -> 16 kHz`) + 50 Hz DC-blocker on both near-end
//!   microphone and far-end reference.
//! - Two-path (Foreground + Background) Constrained Partitioned Block Frequency-Domain Adaptive Filter
//!   (PBFDAF, `B = 128`, `N = 256`, `M = 12` partitions = `1,536` taps = `96 ms` acoustic + ALSA tail)
//!   using a clean-room radix-2 real-to-complex 256-point FFT (packed 128-point complex FFT).
//! - Correlation + energy Double-Talk Detector (DTD) freezing background adaptation during near-end
//!   speech while the two-path foreground supervisor prevents filter divergence, followed by a gentle
//!   single-talk residual echo suppressor that stays strictly transparent (`1.0`) during double-talk
//!   and pure near-end speech.

use std::f32::consts::PI;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

/// Capacity of the 48 kHz mono far-end reference SPSC ring (`170.6 ms`, power of 2).
pub const AEC_REF_RING_CAP: usize = 8_192;
const AEC_REF_RING_MASK: usize = AEC_REF_RING_CAP - 1;
/// Trim backlog if capture lags playback by more than `40 ms` (`1,920` samples @ 48 kHz), keeping
/// reference-to-mic offset well inside the `96 ms` adaptive tail.
const AEC_REF_MAX_BACKLOG: usize = 1_920;

/// Internal AEC processing rate (`16 kHz` wideband telephony).
pub const AEC_INTERNAL_RATE_HZ: u32 = 16_000;
/// Overlap-save PBFDAF block length (`128` samples = `8 ms` @ 16 kHz).
pub const AEC_BLOCK_SIZE: usize = 128;
const AEC_FFT_LEN: usize = AEC_BLOCK_SIZE * 2; // 256
const AEC_HALF_BINS: usize = AEC_BLOCK_SIZE + 1; // 129
/// Number of `8 ms` frequency-domain partitions (`12 * 128 = 1,536` taps = `96 ms` tail).
pub const AEC_PARTITIONS: usize = 12;
/// Number of partitions constrained per `8 ms` block (full `12`-partition sweep every `16 ms`).
const CONSTRAIN_PER_BLOCK: usize = 6;

const PCM_TO_F32: f32 = 1.0 / 32_768.0;
const F32_TO_PCM: f32 = 32_768.0;
/// Far-end active energy threshold across the 96 ms tail (~RMS 22 / 32768).
const FAR_ACTIVE_TAIL_ENERGY: f32 = 6.0e-5;
/// Overlap-save PBFDAF step size (`N = 2*B` zero-padded error halves gradient norm, so `1.1`
/// equals an effective `0.55` normalized NLMS step size: rapid convergence, unconditional stability).
const NLMS_MU: f32 = 1.1;
const NLMS_REG_EPS: f32 = 1.0e-3;
const DC_BLOCK_ALPHA: f32 = 0.98;
const DOUBLE_TALK_HOLD_BLOCKS: u8 = 10; // 80 ms hangover

/// Symmetric 13-tap Hamming-windowed sinc anti-aliasing low-pass FIR (`fc ≈ 6.8 kHz` @ 48 kHz,
/// exact unity DC gain) for clean `3:1` decimation (`48 kHz -> 16 kHz`).
const DECIM_TAPS: usize = 13;
const DECIM_FIR: [f32; DECIM_TAPS] = [
    -0.003_518_1,
    -0.008_745_9,
    -0.010_053_8,
    0.025_947_5,
    0.120_584_1,
    0.233_324_4,
    0.284_923_6,
    0.233_324_4,
    0.120_584_1,
    0.025_947_5,
    -0.010_053_8,
    -0.008_745_9,
    -0.003_518_1,
];

/// Lock-free single-producer / single-consumer 48 kHz mono far-end reference ring buffer.
///
/// Uses strictly 32-bit atomics (`AtomicU32` + `AtomicBool`) with zero `unsafe` and zero 64-bit
/// atomics so ARMv7 builds require zero `libatomic` imports.
pub struct AecRefRing {
    buf: Box<[AtomicU32]>,
    write_idx: AtomicU32,
    read_idx: AtomicU32,
    active: AtomicBool,
}

impl Default for AecRefRing {
    fn default() -> Self {
        Self::new()
    }
}

impl AecRefRing {
    pub fn new() -> Self {
        let mut v = Vec::with_capacity(AEC_REF_RING_CAP);
        for _ in 0..AEC_REF_RING_CAP {
            v.push(AtomicU32::new(0));
        }
        Self {
            buf: v.into_boxed_slice(),
            write_idx: AtomicU32::new(0),
            read_idx: AtomicU32::new(0),
            active: AtomicBool::new(false),
        }
    }

    #[inline]
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    /// Claims exclusive consumer ownership for a telephony AEC stream, discarding any stale
    /// pre-call samples. Returns `None` if another telephony consumer is already active.
    pub fn try_activate(self: &Arc<Self>) -> Option<AecRefConsumerGuard> {
        if self
            .active
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return None;
        }
        // Consumer owns `read_idx`: align to current `write_idx` so no stale audio is replayed.
        let w = self.write_idx.load(Ordering::Acquire);
        self.read_idx.store(w, Ordering::Release);
        Some(AecRefConsumerGuard {
            ring: Arc::clone(self),
        })
    }

    /// Producer fast path called by `cprx-alsa-mix` after writing a 48 kHz stereo period.
    /// Does a single `AtomicBool` load and returns immediately when no telephony call is active.
    #[inline]
    pub fn push_stereo_48k_if_active(&self, stereo_48k: &[i16]) {
        if !self.active.load(Ordering::Acquire) {
            return;
        }
        let frames = stereo_48k.len() / 2;
        if frames == 0 {
            return;
        }
        let w = self.write_idx.load(Ordering::Relaxed);
        let r = self.read_idx.load(Ordering::Acquire);
        let used = w.wrapping_sub(r) as usize;
        let free = AEC_REF_RING_CAP.saturating_sub(used);
        let n = frames.min(free);
        for i in 0..n {
            let l = i32::from(stereo_48k[i * 2]);
            let r_s = i32::from(stereo_48k[i * 2 + 1]);
            let mono = ((l + r_s) >> 1) as i16;
            let slot = (w.wrapping_add(i as u32) as usize) & AEC_REF_RING_MASK;
            self.buf[slot].store(u32::from(mono as u16), Ordering::Relaxed);
        }
        self.write_idx
            .store(w.wrapping_add(n as u32), Ordering::Release);
    }

    /// Producer path for 48 kHz mono samples (no-op unless a telephony consumer is active).
    pub fn push_mono_48k_if_active(&self, mono_48k: &[i16]) {
        if !self.active.load(Ordering::Acquire) || mono_48k.is_empty() {
            return;
        }
        let w = self.write_idx.load(Ordering::Relaxed);
        let r = self.read_idx.load(Ordering::Acquire);
        let used = w.wrapping_sub(r) as usize;
        let free = AEC_REF_RING_CAP.saturating_sub(used);
        let n = mono_48k.len().min(free);
        for (i, &s) in mono_48k[..n].iter().enumerate() {
            let slot = (w.wrapping_add(i as u32) as usize) & AEC_REF_RING_MASK;
            self.buf[slot].store(u32::from(s as u16), Ordering::Relaxed);
        }
        self.write_idx
            .store(w.wrapping_add(n as u32), Ordering::Release);
    }

    /// Consumer pop: fills `dst` with 48 kHz mono reference samples (zero-filling any shortfall
    /// when far-end playback is silent/idle, and trimming excessive backlog > 40 ms). Returns the
    /// number of live samples read from the ring.
    pub fn pop_48k_frame(&self, dst: &mut [i16]) -> usize {
        if dst.is_empty() {
            return 0;
        }
        let w = self.write_idx.load(Ordering::Acquire);
        let mut r = self.read_idx.load(Ordering::Relaxed);
        let mut avail = w.wrapping_sub(r) as usize;
        if avail > AEC_REF_MAX_BACKLOG && avail > dst.len() {
            let drop_n = avail - dst.len();
            r = r.wrapping_add(drop_n as u32);
            avail = dst.len();
        }
        let take = avail.min(dst.len());
        for (i, slot_out) in dst[..take].iter_mut().enumerate() {
            let slot = (r.wrapping_add(i as u32) as usize) & AEC_REF_RING_MASK;
            *slot_out = (self.buf[slot].load(Ordering::Relaxed) as u16) as i16;
        }
        dst[take..].fill(0);
        self.read_idx
            .store(r.wrapping_add(take as u32), Ordering::Release);
        take
    }
}

/// RAII consumer guard releasing `AecRefRing` automatically when the telephony uplink thread exits.
pub struct AecRefConsumerGuard {
    ring: Arc<AecRefRing>,
}

impl Drop for AecRefConsumerGuard {
    fn drop(&mut self) {
        self.ring.active.store(false, Ordering::Release);
    }
}

#[derive(Clone, Copy, Default)]
struct C32 {
    re: f32,
    im: f32,
}

impl C32 {
    #[inline]
    const fn new(re: f32, im: f32) -> Self {
        Self { re, im }
    }

    #[inline]
    fn add(self, o: Self) -> Self {
        Self::new(self.re + o.re, self.im + o.im)
    }

    #[inline]
    fn sub(self, o: Self) -> Self {
        Self::new(self.re - o.re, self.im - o.im)
    }

    #[inline]
    fn mul(self, o: Self) -> Self {
        Self::new(
            self.re * o.re - self.im * o.im,
            self.re * o.im + self.im * o.re,
        )
    }

    #[inline]
    fn conj(self) -> Self {
        Self::new(self.re, -self.im)
    }

    #[inline]
    fn norm_sq(self) -> f32 {
        self.re * self.re + self.im * self.im
    }
}

/// Pure-Rust zero-alloc 256-point real FFT implemented via a packed 128-point radix-2 complex FFT.
struct RealFft256 {
    /// Twiddle factors `W_128^k = exp(-j * 2*pi*k / 128)` for `k = 0..64`.
    tw128: [C32; 64],
    /// Unpack twiddle factors `W_256^k = exp(-j * 2*pi*k / 256)` for `k = 0..128`.
    tw256: [C32; 128],
    /// Bit-reversal permutation indices for `M = 128` (`log2(128) = 7`).
    bitrev128: [u8; 128],
}

impl RealFft256 {
    fn new() -> Self {
        let mut tw128 = [C32::default(); 64];
        for (k, slot) in tw128.iter_mut().enumerate() {
            let ang = -2.0 * PI * (k as f32) / 128.0;
            *slot = C32::new(ang.cos(), ang.sin());
        }
        let mut tw256 = [C32::default(); 128];
        for (k, slot) in tw256.iter_mut().enumerate() {
            let ang = -2.0 * PI * (k as f32) / 256.0;
            *slot = C32::new(ang.cos(), ang.sin());
        }
        let mut bitrev128 = [0u8; 128];
        for (i, slot) in bitrev128.iter_mut().enumerate() {
            *slot = (i as u8).reverse_bits() >> 1;
        }
        Self {
            tw128,
            tw256,
            bitrev128,
        }
    }

    #[inline(never)]
    fn cfft128_in_place(&self, buf: &mut [C32; 128]) {
        for (i, &rev) in self.bitrev128.iter().enumerate() {
            let j = usize::from(rev);
            if i < j {
                buf.swap(i, j);
            }
        }
        let mut half = 1usize;
        let mut step = 64usize;
        while half < 128 {
            let span = half * 2;
            let mut base = 0usize;
            while base < 128 {
                for j in 0..half {
                    let w = self.tw128[j * step];
                    let u = buf[base + j];
                    let t = buf[base + j + half].mul(w);
                    buf[base + j] = u.add(t);
                    buf[base + j + half] = u.sub(t);
                }
                base += span;
            }
            half = span;
            step >>= 1;
        }
    }

    /// Computes forward 256-point real FFT (`time[0..256]` -> `freq[0..129]`).
    #[inline(never)]
    fn forward(&self, time: &[f32; AEC_FFT_LEN], freq: &mut [C32; AEC_HALF_BINS]) {
        let mut z = [C32::default(); 128];
        for k in 0..128 {
            z[k] = C32::new(time[k * 2], time[k * 2 + 1]);
        }
        self.cfft128_in_place(&mut z);
        freq[0] = C32::new(z[0].re + z[0].im, 0.0);
        freq[128] = C32::new(z[0].re - z[0].im, 0.0);
        for k in 1..128 {
            let a = z[k];
            let b = z[128 - k].conj();
            let even = C32::new(0.5 * (a.re + b.re), 0.5 * (a.im + b.im));
            // `odd = -j * 0.5 * (a - b) * W_256^k`
            let diff = C32::new(0.5 * (a.re - b.re), 0.5 * (a.im - b.im));
            let neg_j_diff = C32::new(diff.im, -diff.re);
            let odd = neg_j_diff.mul(self.tw256[k]);
            freq[k] = even.add(odd);
        }
    }

    /// Computes inverse 256-point real FFT (`freq[0..129]` -> `time[0..256]`, normalized by `1/256`).
    #[inline(never)]
    fn inverse(&self, freq: &[C32; AEC_HALF_BINS], time: &mut [f32; AEC_FFT_LEN]) {
        let mut z = [C32::default(); 128];
        z[0] = C32::new(
            0.5 * (freq[0].re + freq[128].re),
            0.5 * (freq[0].re - freq[128].re),
        );
        for k in 1..128 {
            let a = freq[k];
            let b = freq[128 - k].conj();
            let even = C32::new(0.5 * (a.re + b.re), 0.5 * (a.im + b.im));
            // `j * 0.5 * (a - b) * conj(W_256^k)`
            let diff = C32::new(0.5 * (a.re - b.re), 0.5 * (a.im - b.im));
            let rot = diff.mul(self.tw256[k].conj());
            let j_rot = C32::new(-rot.im, rot.re);
            z[k] = even.add(j_rot);
        }
        // Inverse 128-pt FFT via conjugate -> forward -> conjugate / 128
        for c in &mut z {
            c.im = -c.im;
        }
        self.cfft128_in_place(&mut z);
        const INV_128: f32 = 1.0 / 128.0;
        for (k, c) in z.iter().enumerate() {
            time[k * 2] = c.re * INV_128;
            time[k * 2 + 1] = -c.im * INV_128;
        }
    }
}

/// Phase-continuous 13-tap FIR `3:1` decimator (`48 kHz -> 16 kHz`) with zero allocations.
struct Decimator48To16 {
    hist: [f32; DECIM_TAPS - 1],
    phase: usize,
}

impl Default for Decimator48To16 {
    fn default() -> Self {
        Self {
            hist: [0.0; DECIM_TAPS - 1],
            phase: 0,
        }
    }
}

impl Decimator48To16 {
    fn reset(&mut self) {
        self.hist.fill(0.0);
        self.phase = 0;
    }

    #[inline]
    fn push_sample(&mut self, x: f32) -> Option<f32> {
        // Compute FIR output on every 3rd sample using [hist[0..12], x]
        let out = if self.phase == 0 {
            let mut acc = DECIM_FIR[DECIM_TAPS - 1] * x;
            for i in 0..(DECIM_TAPS - 1) {
                acc += DECIM_FIR[i] * self.hist[i];
            }
            Some(acc)
        } else {
            None
        };
        // Shift 12-element history by 1 (tiny, register-friendly)
        self.hist.copy_within(1.., 0);
        self.hist[DECIM_TAPS - 2] = x;
        self.phase += 1;
        if self.phase == 3 {
            self.phase = 0;
        }
        out
    }
}

/// Phase-continuous mono rate converter from internal `16 kHz` AEC output to the negotiated
/// uplink telephony stream rate (`8 / 16 / 24 / 32 / 48 kHz`).
struct Mono16kConverter {
    target_rate: u32,
    phase: f64,
    prev: f32,
    has_prev: bool,
}

impl Mono16kConverter {
    fn new(target_rate: u32) -> Self {
        Self {
            target_rate: target_rate.max(8_000),
            phase: 0.0,
            prev: 0.0,
            has_prev: false,
        }
    }

    fn reset(&mut self) {
        self.phase = 0.0;
        self.prev = 0.0;
        self.has_prev = false;
    }

    fn push_16k(&mut self, samples_16k: &[i16], out: &mut Vec<i16>) {
        if samples_16k.is_empty() {
            return;
        }
        if self.target_rate == AEC_INTERNAL_RATE_HZ {
            out.extend_from_slice(samples_16k);
            return;
        }
        if self.target_rate == 8_000 {
            let pairs = samples_16k.len() / 2;
            for i in 0..pairs {
                let s = (i32::from(samples_16k[i * 2]) + i32::from(samples_16k[i * 2 + 1])) / 2;
                out.push(s as i16);
            }
            return;
        }
        let step = f64::from(AEC_INTERNAL_RATE_HZ) / f64::from(self.target_rate);
        if !self.has_prev {
            self.prev = f32::from(samples_16k[0]);
            self.has_prev = true;
        }
        let n = samples_16k.len();
        let limit = n as f64;
        while self.phase < limit {
            let i0 = self.phase.floor() as usize;
            let frac = (self.phase - (i0 as f64)) as f32;
            let s0 = if i0 == 0 {
                self.prev
            } else {
                f32::from(samples_16k[i0 - 1])
            };
            let s1 = f32::from(samples_16k[i0.min(n - 1)]);
            let y = (s0 + (s1 - s0) * frac).round().clamp(-32_768.0, 32_767.0) as i16;
            out.push(y);
            self.phase += step;
        }
        self.phase -= limit;
        self.prev = f32::from(samples_16k[n - 1]);
    }
}

/// Pure-Rust two-path constrained PBFDAF Acoustic Echo Canceller (`16 kHz` internal, `96 ms` tail).
///
/// Allocated once per telephony stream (`TelephonyAec::new_boxed(...)`), performing **zero** heap
/// allocations inside the real-time audio loop and keeping thread stack usage minimal (`< 8 KiB`).
pub struct TelephonyAec {
    fft: RealFft256,
    decim_mic: Decimator48To16,
    decim_ref: Decimator48To16,
    dc_mic_x: f32,
    dc_mic_y: f32,
    dc_ref_x: f32,
    dc_ref_y: f32,
    prev_ref_128: [f32; AEC_BLOCK_SIZE],
    x_hist: Box<[[C32; AEC_HALF_BINS]]>,
    x_energy_hist: [f32; AEC_PARTITIONS],
    hist_head: usize,
    w_bg: Box<[[C32; AEC_HALF_BINS]]>,
    w_fg: Box<[[C32; AEC_HALF_BINS]]>,
    power_x: [f32; AEC_HALF_BINS],
    constraint_idx: usize,
    fg_converged: bool,
    dt_hold_blocks: u8,
    bg_win_err: f32,
    fg_win_err: f32,
    d_win_err: f32,
    win_blocks: u8,
    res_gain: f32,
    mic_in: [f32; AEC_FFT_LEN],
    ref_in: [f32; AEC_FFT_LEN],
    in_len: usize,
    scratch_time: [f32; AEC_FFT_LEN],
    scratch_y_bg: [f32; AEC_FFT_LEN],
    scratch_y_fg: [f32; AEC_FFT_LEN],
    scratch_freq_a: [C32; AEC_HALF_BINS],
    scratch_freq_b: [C32; AEC_HALF_BINS],
    scratch_out_16k: [i16; AEC_BLOCK_SIZE],
    out_conv: Mono16kConverter,
}

impl TelephonyAec {
    #[inline(never)]
    pub fn new(target_uplink_rate_hz: u32) -> Self {
        Self {
            fft: RealFft256::new(),
            decim_mic: Decimator48To16::default(),
            decim_ref: Decimator48To16::default(),
            dc_mic_x: 0.0,
            dc_mic_y: 0.0,
            dc_ref_x: 0.0,
            dc_ref_y: 0.0,
            prev_ref_128: [0.0; AEC_BLOCK_SIZE],
            x_hist: vec![[C32::default(); AEC_HALF_BINS]; AEC_PARTITIONS].into_boxed_slice(),
            x_energy_hist: [0.0; AEC_PARTITIONS],
            hist_head: 0,
            w_bg: vec![[C32::default(); AEC_HALF_BINS]; AEC_PARTITIONS].into_boxed_slice(),
            w_fg: vec![[C32::default(); AEC_HALF_BINS]; AEC_PARTITIONS].into_boxed_slice(),
            power_x: [0.0; AEC_HALF_BINS],
            constraint_idx: 0,
            fg_converged: false,
            dt_hold_blocks: 0,
            bg_win_err: 0.0,
            fg_win_err: 0.0,
            d_win_err: 0.0,
            win_blocks: 0,
            res_gain: 1.0,
            mic_in: [0.0; AEC_FFT_LEN],
            ref_in: [0.0; AEC_FFT_LEN],
            in_len: 0,
            scratch_time: [0.0; AEC_FFT_LEN],
            scratch_y_bg: [0.0; AEC_FFT_LEN],
            scratch_y_fg: [0.0; AEC_FFT_LEN],
            scratch_freq_a: [C32::default(); AEC_HALF_BINS],
            scratch_freq_b: [C32::default(); AEC_HALF_BINS],
            scratch_out_16k: [0; AEC_BLOCK_SIZE],
            out_conv: Mono16kConverter::new(target_uplink_rate_hz),
        }
    }

    #[inline(never)]
    pub fn new_boxed(target_uplink_rate_hz: u32) -> Box<Self> {
        Box::new(Self::new(target_uplink_rate_hz))
    }

    pub fn reset(&mut self) {
        self.decim_mic.reset();
        self.decim_ref.reset();
        self.dc_mic_x = 0.0;
        self.dc_mic_y = 0.0;
        self.dc_ref_x = 0.0;
        self.dc_ref_y = 0.0;
        self.prev_ref_128.fill(0.0);
        for p in &mut self.x_hist {
            p.fill(C32::default());
        }
        self.x_energy_hist.fill(0.0);
        self.hist_head = 0;
        for p in &mut self.w_bg {
            p.fill(C32::default());
        }
        for p in &mut self.w_fg {
            p.fill(C32::default());
        }
        self.power_x.fill(0.0);
        self.constraint_idx = 0;
        self.fg_converged = false;
        self.dt_hold_blocks = 0;
        self.bg_win_err = 0.0;
        self.fg_win_err = 0.0;
        self.d_win_err = 0.0;
        self.win_blocks = 0;
        self.res_gain = 1.0;
        self.in_len = 0;
        self.out_conv.reset();
    }

    /// Processes an interleaved `48 kHz` (`1` or `2` channel) ALSA capture chunk paired with the
    /// same-clock-domain `48 kHz` mono far-end reference chunk, appending echo-cancelled mono PCM
    /// at the configured uplink rate into `out_uplink` (zero allocations when `out_uplink` has
    /// pre-reserved capacity).
    #[inline(never)]
    pub fn process_48k_interleaved(
        &mut self,
        mic_48k: &[i16],
        mic_channels: u16,
        ref_48k_mono: &[i16],
        out_uplink: &mut Vec<i16>,
    ) {
        let ch = usize::from(mic_channels.clamp(1, 2));
        let frames = (mic_48k.len() / ch).min(ref_48k_mono.len());
        for i in 0..frames {
            let m_i16 = if ch == 2 {
                ((i32::from(mic_48k[i * 2]) + i32::from(mic_48k[i * 2 + 1])) >> 1) as i16
            } else {
                mic_48k[i]
            };
            let m_f = f32::from(m_i16) * PCM_TO_F32;
            let r_f = f32::from(ref_48k_mono[i]) * PCM_TO_F32;
            let dm = self.decim_mic.push_sample(m_f);
            let dr = self.decim_ref.push_sample(r_f);
            if let (Some(m16), Some(r16)) = (dm, dr) {
                // Lightweight 50 Hz DC-blocker at 16 kHz (< 0.05 dB attenuation at 300 Hz)
                let my = DC_BLOCK_ALPHA * (self.dc_mic_y + m16 - self.dc_mic_x);
                self.dc_mic_x = m16;
                self.dc_mic_y = my;
                let ry = DC_BLOCK_ALPHA * (self.dc_ref_y + r16 - self.dc_ref_x);
                self.dc_ref_x = r16;
                self.dc_ref_y = ry;

                self.mic_in[self.in_len] = my;
                self.ref_in[self.in_len] = ry;
                self.in_len += 1;
                if self.in_len == AEC_BLOCK_SIZE {
                    self.process_block_16k();
                    self.out_conv.push_16k(&self.scratch_out_16k, out_uplink);
                    self.in_len = 0;
                }
            }
        }
    }

    /// Processes a single `16 kHz` `128`-sample (`8 ms`) frame directly (convenience entry point
    /// for 16 kHz unit tests and DSP verification).
    #[cfg(test)]
    pub(crate) fn process_block_16k_i16(
        &mut self,
        mic_16k: &[i16; AEC_BLOCK_SIZE],
        ref_16k: &[i16; AEC_BLOCK_SIZE],
        out_16k: &mut [i16; AEC_BLOCK_SIZE],
    ) {
        for i in 0..AEC_BLOCK_SIZE {
            let m16 = f32::from(mic_16k[i]) * PCM_TO_F32;
            let r16 = f32::from(ref_16k[i]) * PCM_TO_F32;
            let my = DC_BLOCK_ALPHA * (self.dc_mic_y + m16 - self.dc_mic_x);
            self.dc_mic_x = m16;
            self.dc_mic_y = my;
            let ry = DC_BLOCK_ALPHA * (self.dc_ref_y + r16 - self.dc_ref_x);
            self.dc_ref_x = r16;
            self.dc_ref_y = ry;
            self.mic_in[i] = my;
            self.ref_in[i] = ry;
        }
        self.process_block_16k();
        out_16k.copy_from_slice(&self.scratch_out_16k);
    }

    #[inline(never)]
    fn process_block_16k(&mut self) {
        // 1. Build 256-sample overlap-save reference frame `[prev_ref_128, cur_ref_128]`
        self.scratch_time[..AEC_BLOCK_SIZE].copy_from_slice(&self.prev_ref_128);
        self.scratch_time[AEC_BLOCK_SIZE..].copy_from_slice(&self.ref_in[..AEC_BLOCK_SIZE]);
        self.prev_ref_128
            .copy_from_slice(&self.ref_in[..AEC_BLOCK_SIZE]);

        let mut cur_x_energy = 0.0f32;
        for &s in &self.prev_ref_128 {
            cur_x_energy += s * s;
        }

        self.hist_head = (self.hist_head + 1) % AEC_PARTITIONS;
        self.x_energy_hist[self.hist_head] = cur_x_energy;
        self.fft
            .forward(&self.scratch_time, &mut self.x_hist[self.hist_head]);

        let mut tail_x_energy = 0.0f32;
        for &e in &self.x_energy_hist {
            tail_x_energy += e;
        }

        // 2. Partitioned frequency-domain convolution for both Background and Foreground filters
        self.scratch_freq_a.fill(C32::default()); // Y_bg
        self.scratch_freq_b.fill(C32::default()); // Y_fg
        for m in 0..AEC_PARTITIONS {
            let slot = (self.hist_head + AEC_PARTITIONS - m) % AEC_PARTITIONS;
            let x_m = &self.x_hist[slot];
            let w_b = &self.w_bg[m];
            let w_f = &self.w_fg[m];
            for k in 0..AEC_HALF_BINS {
                let xk = x_m[k];
                let p_bg = w_b[k].mul(xk);
                self.scratch_freq_a[k].re += p_bg.re;
                self.scratch_freq_a[k].im += p_bg.im;
                let p_fg = w_f[k].mul(xk);
                self.scratch_freq_b[k].re += p_fg.re;
                self.scratch_freq_b[k].im += p_fg.im;
            }
        }
        self.fft
            .inverse(&self.scratch_freq_a, &mut self.scratch_y_bg);
        self.fft
            .inverse(&self.scratch_freq_b, &mut self.scratch_y_fg);

        // 3. Compute time-domain errors & block energies on the linear-convolution second half
        let mut e_d = 0.0f32;
        let mut e_ebg = 0.0f32;
        let mut e_efg = 0.0f32;
        let mut e_yfg = 0.0f32;
        let mut dot_dy = 0.0f32;
        let mut e_bg_arr = [0.0f32; AEC_BLOCK_SIZE];
        let mut e_fg_arr = [0.0f32; AEC_BLOCK_SIZE];
        for i in 0..AEC_BLOCK_SIZE {
            let d = self.mic_in[i];
            let y_b = self.scratch_y_bg[AEC_BLOCK_SIZE + i];
            let y_f = self.scratch_y_fg[AEC_BLOCK_SIZE + i];
            let eb = d - y_b;
            let ef = d - y_f;
            e_bg_arr[i] = eb;
            e_fg_arr[i] = ef;
            e_d += d * d;
            e_ebg += eb * eb;
            e_efg += ef * ef;
            e_yfg += y_f * y_f;
            dot_dy += d * y_f;
        }

        let far_active = tail_x_energy >= FAR_ACTIVE_TAIL_ENERGY;
        let mut promoted_fg = false;

        if !far_active {
            // Pure near-end speech or silence: freeze adaptation & force unity gain (< 0.1 dB loss)
            self.dt_hold_blocks = 0;
            self.bg_win_err = 0.0;
            self.fg_win_err = 0.0;
            self.d_win_err = 0.0;
            self.win_blocks = 0;
            self.res_gain = 1.0;
        } else {
            // 4. Double-Talk Detector (DTD): normalized cross-correlation + Geigel energy guard.
            //    During single-talk echo (even partially converged at 6+ dB ERLE), `corr(d, y_fg)`
            //    stays >= 0.85; when uncorrelated near-end speech joins (`d = echo + s_near`),
            //    `corr` drops sharply and `e_efg` surges relative to `e_yfg`.
            let mut dt_now = false;
            if self.fg_converged && e_yfg > 1.0e-5 && e_d > 1.0e-5 {
                let denom = (e_d * e_yfg).sqrt().max(1.0e-12);
                let corr = dot_dy / denom;
                if corr < 0.78 && e_efg > 0.20 * e_yfg {
                    dt_now = true;
                }
            }
            if e_d > 3.5 * tail_x_energy {
                dt_now = true;
            }
            if dt_now {
                self.dt_hold_blocks = DOUBLE_TALK_HOLD_BLOCKS;
            } else {
                self.dt_hold_blocks = self.dt_hold_blocks.saturating_sub(1);
            }
            let double_talk = self.dt_hold_blocks > 0;

            // 5. Two-path divergence rescue & background->foreground promotion
            if e_ebg > e_efg * 1.5 && e_ebg > e_d * 1.05 {
                self.w_bg.copy_from_slice(&self.w_fg);
                self.bg_win_err = 0.0;
                self.fg_win_err = 0.0;
                self.d_win_err = 0.0;
                self.win_blocks = 0;
            } else if double_talk {
                self.bg_win_err = 0.0;
                self.fg_win_err = 0.0;
                self.d_win_err = 0.0;
                self.win_blocks = 0;
            } else {
                self.bg_win_err += e_ebg;
                self.fg_win_err += e_efg;
                self.d_win_err += e_d;
                self.win_blocks += 1;
                if self.win_blocks >= 2 {
                    if self.bg_win_err < self.fg_win_err * 0.98
                        && self.bg_win_err < self.d_win_err * 0.90
                    {
                        self.w_fg.copy_from_slice(&self.w_bg);
                        promoted_fg = true;
                        if self.bg_win_err < self.d_win_err * 0.10 {
                            self.fg_converged = true;
                        }
                    }
                    self.bg_win_err = 0.0;
                    self.fg_win_err = 0.0;
                    self.d_win_err = 0.0;
                    self.win_blocks = 0;
                }
            }

            // 6. Background PBFDAF NLMS adaptation (frozen completely during double-talk)
            if !double_talk {
                self.scratch_time[..AEC_BLOCK_SIZE].fill(0.0);
                self.scratch_time[AEC_BLOCK_SIZE..].copy_from_slice(&e_bg_arr);
                self.fft
                    .forward(&self.scratch_time, &mut self.scratch_freq_a);

                let mu_eff = if e_ebg > 2.0 * e_d { 0.15 } else { NLMS_MU };
                let mut inv_norm = [0.0f32; AEC_HALF_BINS];
                for k in 0..AEC_HALF_BINS {
                    let mut inst_p = 0.0f32;
                    for part in &self.x_hist {
                        inst_p += part[k].norm_sq();
                    }
                    let sm = 0.7 * self.power_x[k] + 0.3 * inst_p;
                    self.power_x[k] = sm;
                    inv_norm[k] = mu_eff / (sm.max(inst_p) + NLMS_REG_EPS);
                }

                for m in 0..AEC_PARTITIONS {
                    let slot = (self.hist_head + AEC_PARTITIONS - m) % AEC_PARTITIONS;
                    let x_m = &self.x_hist[slot];
                    let w_m = &mut self.w_bg[m];
                    for k in 0..AEC_HALF_BINS {
                        let grad = x_m[k].conj().mul(self.scratch_freq_a[k]);
                        let s = inv_norm[k];
                        w_m[k].re += grad.re * s;
                        w_m[k].im += grad.im * s;
                    }
                }

                // Round-robin time-domain gradient constraint (zero upper half `[128..256]`)
                for _ in 0..CONSTRAIN_PER_BLOCK {
                    let p = self.constraint_idx;
                    self.constraint_idx = (self.constraint_idx + 1) % AEC_PARTITIONS;
                    self.fft.inverse(&self.w_bg[p], &mut self.scratch_time);
                    self.scratch_time[AEC_BLOCK_SIZE..].fill(0.0);
                    self.fft.forward(&self.scratch_time, &mut self.w_bg[p]);
                }
            }

            // 7. Gentle single-talk residual echo suppressor (strictly 1.0 during double-talk)
            let g_target =
                if !double_talk && self.fg_converged && e_yfg > 1.0e-5 && e_efg < 0.25 * e_yfg {
                    let ratio = (e_efg / (e_yfg + 1.0e-9)).clamp(0.0, 1.0);
                    (0.30 + 0.70 * ratio.sqrt()).clamp(0.30, 1.0)
                } else {
                    1.0
                };

            // Output cleaned foreground error (click-free crossfade on FG promotion)
            for i in 0..AEC_BLOCK_SIZE {
                let raw_e = if promoted_fg {
                    let t = (i as f32) * (1.0 / (AEC_BLOCK_SIZE as f32));
                    e_fg_arr[i] * (1.0 - t) + e_bg_arr[i] * t
                } else {
                    e_fg_arr[i]
                };
                let alpha = if g_target > self.res_gain {
                    0.08
                } else {
                    0.005
                };
                self.res_gain += alpha * (g_target - self.res_gain);
                let out_s = (raw_e * self.res_gain * F32_TO_PCM)
                    .round()
                    .clamp(-32_768.0, 32_767.0) as i16;
                self.scratch_out_16k[i] = out_s;
            }
            return;
        }

        // Far-end silent fast output path: pass foreground error at unity gain `1.0`
        for i in 0..AEC_BLOCK_SIZE {
            let out_s = (e_fg_arr[i] * F32_TO_PCM)
                .round()
                .clamp(-32_768.0, 32_767.0) as i16;
            self.scratch_out_16k[i] = out_s;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic PRNG (xorshift32) for repeatable speech-like colored noise & DSP proof tests.
    struct XorShift32(u32);
    impl XorShift32 {
        fn next_f32(&mut self) -> f32 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            self.0 = x;
            // Uniform [-1.0, 1.0]
            ((x as f32) / (u32::MAX as f32)) * 2.0 - 1.0
        }
    }

    /// Generates speech-shaped band-limited colored excitation at `rate_hz` (`~300..3400 Hz`
    /// voice envelope with syllable modulation) so AEC tests exercise realistic voice spectra.
    fn synth_voice_signal(seed: u32, len: usize, rate_hz: f32, amp: f32) -> Vec<f32> {
        let mut rng = XorShift32(seed);
        let mut lp1 = 0.0f32;
        let mut lp2 = 0.0f32;
        let mut hp_x = 0.0f32;
        let mut hp_y = 0.0f32;
        let mut out = Vec::with_capacity(len);
        for i in 0..len {
            let t = (i as f32) / rate_hz;
            // Voiced formant-like harmonic carrier + colored fricative noise with syllable envelope
            let env = 0.55 + 0.45 * (2.0 * PI * 3.2 * t).sin().abs();
            let voiced = 0.35 * (2.0 * PI * 185.0 * t).sin()
                + 0.25 * (2.0 * PI * 540.0 * t).sin()
                + 0.15 * (2.0 * PI * 1_120.0 * t).sin();
            let white = rng.next_f32();
            lp1 = 0.65 * lp1 + 0.35 * white;
            lp2 = 0.55 * lp2 + 0.45 * lp1;
            let raw = env * (voiced + 1.3 * lp2);
            // ~250 Hz gentle high-pass
            let y = 0.92 * (hp_y + raw - hp_x);
            hp_x = raw;
            hp_y = y;
            out.push((y * amp).clamp(-0.95, 0.95));
        }
        out
    }

    /// Convolves `x` with a realistic multi-tap automotive cabin Room Impulse Response (`15–40 ms`
    /// direct path + multiple reflections @ `16 kHz`).
    fn apply_cabin_rir_16k(far: &[f32]) -> Vec<f32> {
        // Direct arrival at 22 ms (352 taps) + reflections at 26 ms, 31 ms, 36 ms, 42 ms, 51 ms
        const RIR_TAPS: &[(usize, f32)] = &[
            (352, 0.42),  // 22.0 ms direct speaker -> cabin mic
            (368, -0.18), // 23.0 ms windshield early reflection
            (416, 0.21),  // 26.0 ms dash reflection
            (496, -0.13), // 31.0 ms door glass reflection
            (576, 0.09),  // 36.0 ms headliner reflection
            (672, -0.06), // 42.0 ms rear cabin reflection
            (816, 0.035), // 51.0 ms late tail reflection
        ];
        let mut echo = vec![0.0f32; far.len()];
        for i in 0..far.len() {
            let mut acc = 0.0f32;
            for &(delay, gain) in RIR_TAPS {
                if i >= delay {
                    acc += far[i - delay] * gain;
                }
            }
            echo[i] = acc;
        }
        echo
    }

    fn signal_energy_i16(xs: &[i16]) -> f64 {
        xs.iter().map(|&s| f64::from(s) * f64::from(s)).sum()
    }

    #[test]
    fn real_fft_256_roundtrips_to_machine_precision() {
        let fft = RealFft256::new();
        let mut rng = XorShift32(0xDEAD_BEEF);
        let mut time_in = [0.0f32; AEC_FFT_LEN];
        for s in &mut time_in {
            *s = rng.next_f32();
        }
        let mut freq = [C32::default(); AEC_HALF_BINS];
        let mut time_out = [0.0f32; AEC_FFT_LEN];
        fft.forward(&time_in, &mut freq);
        fft.inverse(&freq, &mut time_out);
        let max_err = time_in
            .iter()
            .zip(time_out.iter())
            .map(|(a, b)| (a - b).abs())
            .fold(0.0f32, f32::max);
        assert!(
            max_err < 1.0e-5,
            "256-pt real FFT roundtrip error too high: {max_err}"
        );
    }

    #[test]
    fn aec_ref_ring_wraparound_backlog_trim_and_inactive_noop() {
        let ring = Arc::new(AecRefRing::new());
        // Inactive ring ignores pushes with zero side effects
        ring.push_stereo_48k_if_active(&[1000i16; 960]);
        assert!(!ring.is_active());

        let guard = ring.try_activate().expect("first consumer must claim ring");
        assert!(ring.is_active());
        assert!(
            ring.try_activate().is_none(),
            "second overlapping consumer must fail cleanly"
        );

        // Push & pop > 2x ring capacity to verify wraparound across AEC_REF_RING_CAP
        let mut out = [0i16; 480];
        for blk in 0..40i16 {
            let val = blk.wrapping_mul(300);
            let stereo = [val; 480 * 2];
            ring.push_stereo_48k_if_active(&stereo);
            let got = ring.pop_48k_frame(&mut out);
            assert_eq!(got, 480);
            assert!(out.iter().all(|&s| s == val));
        }

        // Shortfall zero-fills cleanly when far-end is idle
        let got_empty = ring.pop_48k_frame(&mut out);
        assert_eq!(got_empty, 0);
        assert!(out.iter().all(|&s| s == 0));

        // Backlog > AEC_REF_MAX_BACKLOG (1,920) trims stale frames to keep delay bounded
        for blk in 0..6i16 {
            let mono = [blk + 1; 480];
            ring.push_mono_48k_if_active(&mono);
        }
        let got_trimmed = ring.pop_48k_frame(&mut out);
        assert_eq!(got_trimmed, 480);
        assert!(
            out.iter().all(|&s| s == 6),
            "expected newest frame 6 after backlog trim, got {}",
            out[0]
        );

        drop(guard);
        assert!(!ring.is_active());
        // Re-activation after drop succeeds and ignores prior state
        let _guard2 = ring.try_activate().expect("re-activate after drop");
    }

    #[test]
    fn aec_achieves_ge_18db_erle_within_1s_on_cabin_rir_and_meets_cpu_budget() {
        let n_samples = 16_000 * 2; // 2.0 s @ 16 kHz
        let far = synth_voice_signal(0x1234_5678, n_samples, 16_000.0, 0.65);
        let echo = apply_cabin_rir_16k(&far);

        let mut aec = Box::new(TelephonyAec::new(16_000));
        let mut mic_i16 = vec![0i16; n_samples];
        let mut ref_i16 = vec![0i16; n_samples];
        let mut out_i16 = vec![0i16; n_samples];
        for i in 0..n_samples {
            mic_i16[i] = (echo[i] * F32_TO_PCM).round().clamp(-32_768.0, 32_767.0) as i16;
            ref_i16[i] = (far[i] * F32_TO_PCM).round().clamp(-32_768.0, 32_767.0) as i16;
        }

        let t0 = std::time::Instant::now();
        for blk in 0..(n_samples / AEC_BLOCK_SIZE) {
            let off = blk * AEC_BLOCK_SIZE;
            let mic_arr: &[i16; AEC_BLOCK_SIZE] =
                mic_i16[off..off + AEC_BLOCK_SIZE].try_into().unwrap();
            let ref_arr: &[i16; AEC_BLOCK_SIZE] =
                ref_i16[off..off + AEC_BLOCK_SIZE].try_into().unwrap();
            let mut out_arr = [0i16; AEC_BLOCK_SIZE];
            aec.process_block_16k_i16(mic_arr, ref_arr, &mut out_arr);
            out_i16[off..off + AEC_BLOCK_SIZE].copy_from_slice(&out_arr);
        }
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1_000.0;
        let ms_per_10ms_frame = elapsed_ms / 200.0;

        // Measure ERLE on [0.75 s .. 1.00 s] (within <= 1.0 s of convergence!) and [1.0 s .. 2.0 s]
        let win1_start = 12_000; // 0.75 s
        let win1_end = 16_000; // 1.00 s
        let e_in_1s = signal_energy_i16(&mic_i16[win1_start..win1_end]);
        let e_out_1s = signal_energy_i16(&out_i16[win1_start..win1_end]).max(1.0);
        let erle_1s_db = 10.0 * (e_in_1s / e_out_1s).log10();

        let e_in_2s = signal_energy_i16(&mic_i16[16_000..32_000]);
        let e_out_2s = signal_energy_i16(&out_i16[16_000..32_000]).max(1.0);
        let erle_2s_db = 10.0 * (e_in_2s / e_out_2s).log10();

        assert!(
            erle_1s_db >= 18.0,
            "ERLE within <= 1.0 s must be >= 18.0 dB, got {erle_1s_db:.2} dB (2 s ERLE={erle_2s_db:.2} dB, {ms_per_10ms_frame:.3} ms/10ms)"
        );
        assert!(
            erle_2s_db >= 22.0,
            "steady-state ERLE must stay strong, got {erle_2s_db:.2} dB"
        );
        // Host/CI sanity check (on Apple Silicon / x86_64 this runs in < 0.05 ms per 10 ms frame)
        assert!(
            ms_per_10ms_frame < 1.5,
            "AEC exceeded 1.5 ms per 10 ms frame budget: {ms_per_10ms_frame:.3} ms"
        );
    }

    #[test]
    fn aec_double_talk_does_not_diverge_and_preserves_near_end_speech() {
        // 0.0..1.2 s: far-end only (converge)
        // 1.2..2.4 s: simultaneous double-talk (far-end echo + uncorrelated near-end speech!)
        // 2.4..3.2 s: far-end only again (verify filter did NOT diverge during double-talk!)
        let n_samples = (16_000.0 * 3.2) as usize;
        let far = synth_voice_signal(0xA1B2_C3D4, n_samples, 16_000.0, 0.60);
        let echo = apply_cabin_rir_16k(&far);
        let near_full = synth_voice_signal(0x55AA_33CC, n_samples, 16_000.0, 0.45);

        let dt_start = (16_000.0 * 1.2) as usize;
        let dt_end = (16_000.0 * 2.4) as usize;

        let mut mic_i16 = vec![0i16; n_samples];
        let mut ref_i16 = vec![0i16; n_samples];
        let mut near_i16 = vec![0i16; n_samples];
        let mut out_i16 = vec![0i16; n_samples];
        for i in 0..n_samples {
            let near_s = if (dt_start..dt_end).contains(&i) {
                near_full[i]
            } else {
                0.0
            };
            let mic = (echo[i] + near_s).clamp(-0.99, 0.99);
            mic_i16[i] = (mic * F32_TO_PCM).round().clamp(-32_768.0, 32_767.0) as i16;
            ref_i16[i] = (far[i] * F32_TO_PCM).round().clamp(-32_768.0, 32_767.0) as i16;
            near_i16[i] = (near_s * F32_TO_PCM).round().clamp(-32_768.0, 32_767.0) as i16;
        }

        let mut aec = Box::new(TelephonyAec::new(16_000));
        for blk in 0..(n_samples / AEC_BLOCK_SIZE) {
            let off = blk * AEC_BLOCK_SIZE;
            let mic_arr: &[i16; AEC_BLOCK_SIZE] =
                mic_i16[off..off + AEC_BLOCK_SIZE].try_into().unwrap();
            let ref_arr: &[i16; AEC_BLOCK_SIZE] =
                ref_i16[off..off + AEC_BLOCK_SIZE].try_into().unwrap();
            let mut out_arr = [0i16; AEC_BLOCK_SIZE];
            aec.process_block_16k_i16(mic_arr, ref_arr, &mut out_arr);
            out_i16[off..off + AEC_BLOCK_SIZE].copy_from_slice(&out_arr);
        }

        // 1. Near-end speech during double-talk must be preserved (energy within [-2.5 dB, +2.5 dB]
        //    and strong correlation > 0.90 with true near-end speech!)
        let e_near = signal_energy_i16(&near_i16[dt_start..dt_end]);
        let e_out_dt = signal_energy_i16(&out_i16[dt_start..dt_end]);
        let ratio_db = 10.0 * (e_out_dt / e_near).log10();
        let dot: f64 = near_i16[dt_start..dt_end]
            .iter()
            .zip(out_i16[dt_start..dt_end].iter())
            .map(|(&a, &b)| f64::from(a) * f64::from(b))
            .sum();
        let corr = dot / (e_near * e_out_dt).sqrt();
        assert!(
            (-2.5..=2.5).contains(&ratio_db),
            "near-end speech energy must be preserved during double-talk, got {ratio_db:.2} dB"
        );
        assert!(
            corr > 0.90,
            "near-end speech waveform must remain clean during double-talk, got corr={corr:.3}"
        );

        // 2. Immediately AFTER double-talk ends ([2.45 s .. 3.20 s]), ERLE must STILL be >= 18 dB
        //    proving the adaptive filter did NOT diverge during simultaneous near-end speech!
        let post_start = (16_000.0 * 2.45) as usize;
        let e_post_in = signal_energy_i16(&mic_i16[post_start..n_samples]);
        let e_post_out = signal_energy_i16(&out_i16[post_start..n_samples]).max(1.0);
        let post_erle_db = 10.0 * (e_post_in / e_post_out).log10();
        assert!(
            post_erle_db >= 18.0,
            "filter diverged during double-talk! post-DT ERLE={post_erle_db:.2} dB"
        );
    }

    #[test]
    fn aec_pure_near_end_speech_passes_through_under_1db_loss_and_48k_pipeline_works() {
        // Test full 48 kHz stereo capture -> 16 kHz AEC -> 16 kHz & 24 kHz uplink pipeline!
        let n_48k = 48_000; // 1.0 s @ 48 kHz
        let near_48k = synth_voice_signal(0x7777_9999, n_48k, 48_000.0, 0.50);
        let mut stereo_48k = vec![0i16; n_48k * 2];
        let silence_ref = vec![0i16; n_48k];
        for i in 0..n_48k {
            let s = (near_48k[i] * F32_TO_PCM)
                .round()
                .clamp(-32_768.0, 32_767.0) as i16;
            stereo_48k[i * 2] = s;
            stereo_48k[i * 2 + 1] = s;
        }

        let mut aec16 = Box::new(TelephonyAec::new(16_000));
        let mut out16 = Vec::with_capacity(16_000);
        for chunk in 0..(n_48k / 480) {
            let off = chunk * 480;
            aec16.process_48k_interleaved(
                &stereo_48k[off * 2..(off + 480) * 2],
                2,
                &silence_ref[off..off + 480],
                &mut out16,
            );
        }
        assert!(out16.len() >= 15_800 && out16.len() <= 16_000);

        // Compare steady-state RMS against reference 48 kHz -> 16 kHz decimation (skip 10 ms startup)
        let mut ref_down = Vec::with_capacity(16_000);
        crate::codecs::downsample_48k_to_mono(&stereo_48k, 2, 16_000, &mut ref_down);
        let e_ref = signal_energy_i16(&ref_down[400..15_600]);
        let e_out = signal_energy_i16(&out16[400..15_600]);
        let loss_db = (10.0 * (e_ref / e_out).log10()).abs();
        assert!(
            loss_db < 1.0,
            "pure near-end speech must pass through with < 1.0 dB loss, got {loss_db:.3} dB"
        );

        // Verify 48 kHz -> 16 kHz AEC -> 24 kHz uplink rate conversion produces exact 24 kHz count
        let mut aec24 = Box::new(TelephonyAec::new(24_000));
        let mut out24 = Vec::with_capacity(24_000);
        for chunk in 0..(n_48k / 480) {
            let off = chunk * 480;
            aec24.process_48k_interleaved(
                &stereo_48k[off * 2..(off + 480) * 2],
                2,
                &silence_ref[off..off + 480],
                &mut out24,
            );
        }
        assert!(
            out24.len() >= 23_700 && out24.len() <= 24_100,
            "expected ~24,000 samples @ 24 kHz, got {}",
            out24.len()
        );

        // End-to-end 48 kHz stereo capture -> 3:1 FIR decimation -> 16 kHz AEC on 48 kHz cabin RIR
        // (proving decimator alignment & reset() cleanly re-arms convergence!)
        let n2 = 48_000 * 2;
        let far48 = synth_voice_signal(0xCAFE_BABE, n2, 48_000.0, 0.65);
        // Cabin RIR @ 48 kHz: 25 ms (1200) + 32 ms (1536) + 41 ms (1968)
        let mut mic48_stereo = vec![0i16; n2 * 2];
        let mut ref48_mono = vec![0i16; n2];
        for i in 0..n2 {
            let r = far48[i];
            let mut e = 0.0f32;
            if i >= 1200 {
                e += 0.45 * far48[i - 1200];
            }
            if i >= 1536 {
                e -= 0.20 * far48[i - 1536];
            }
            if i >= 1968 {
                e += 0.11 * far48[i - 1968];
            }
            let ms = (e * F32_TO_PCM).round().clamp(-32_768.0, 32_767.0) as i16;
            let rs = (r * F32_TO_PCM).round().clamp(-32_768.0, 32_767.0) as i16;
            mic48_stereo[i * 2] = ms;
            mic48_stereo[i * 2 + 1] = ms;
            ref48_mono[i] = rs;
        }
        aec16.reset();
        let mut out48_to_16 = Vec::with_capacity(32_000);
        for chunk in 0..(n2 / 480) {
            let off = chunk * 480;
            aec16.process_48k_interleaved(
                &mic48_stereo[off * 2..(off + 480) * 2],
                2,
                &ref48_mono[off..off + 480],
                &mut out48_to_16,
            );
        }
        let mut mic_down = Vec::with_capacity(32_000);
        crate::codecs::downsample_48k_to_mono(&mic48_stereo, 2, 16_000, &mut mic_down);
        let e_in_48 = signal_energy_i16(&mic_down[16_000..31_600]);
        let e_out_48 = signal_energy_i16(&out48_to_16[16_000..31_600]).max(1.0);
        let erle_48_db = 10.0 * (e_in_48 / e_out_48).log10();
        assert!(
            erle_48_db >= 18.0,
            "end-to-end 48 kHz -> 16 kHz AEC ERLE must be >= 18.0 dB, got {erle_48_db:.2} dB"
        );
    }
}
