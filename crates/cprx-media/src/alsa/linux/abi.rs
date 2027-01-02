// SPDX-License-Identifier: GPL-3.0-or-later
//! Linux `<sound/asound.h>` C-ABI structs, ioctl numbers, and HW-parameter negotiation.

use super::super::fallback_period_bounds;
use std::ffi::c_void;
use std::io;
use std::mem::{size_of, zeroed};
use std::os::unix::io::RawFd;

const SNDRV_PCM_ACCESS_RW_INTERLEAVED: u32 = 3;
const SNDRV_PCM_FORMAT_S16_LE: u32 = 2;
const SNDRV_PCM_SUBFORMAT_STD: u32 = 0;

// Mask indices (0..3)
const HW_PARAM_ACCESS: usize = 0;
const HW_PARAM_FORMAT: usize = 1;
const HW_PARAM_SUBFORMAT: usize = 2;

// Interval indices relative to FIRST_INTERVAL (8)
const HW_PARAM_FIRST_INTERVAL: usize = 8;
const HW_PARAM_SAMPLE_BITS: usize = 8 - HW_PARAM_FIRST_INTERVAL;
const HW_PARAM_FRAME_BITS: usize = 9 - HW_PARAM_FIRST_INTERVAL;
pub(super) const HW_PARAM_CHANNELS: usize = 10 - HW_PARAM_FIRST_INTERVAL;
pub(super) const HW_PARAM_RATE: usize = 11 - HW_PARAM_FIRST_INTERVAL;
pub(super) const HW_PARAM_PERIOD_SIZE: usize = 13 - HW_PARAM_FIRST_INTERVAL;
pub(super) const HW_PARAM_PERIODS: usize = 15 - HW_PARAM_FIRST_INTERVAL;
pub(super) const HW_PARAM_BUFFER_SIZE: usize = 17 - HW_PARAM_FIRST_INTERVAL;

const INTERVAL_INTEGER: u32 = 1 << 2;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SndMask {
    pub bits: [u32; 8],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SndInterval {
    pub min: u32,
    pub max: u32,
    pub flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SndPcmHwParams {
    pub flags: u32,
    pub masks: [SndMask; 3],
    pub mres: [SndMask; 5],
    pub intervals: [SndInterval; 12],
    pub ires: [SndInterval; 9],
    pub rmask: u32,
    pub cmask: u32,
    pub info: u32,
    pub msbits: u32,
    pub rate_num: u32,
    pub rate_den: u32,
    pub fifo_size: libc::c_ulong,
    pub reserved: [u8; 64],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SndPcmSwParams {
    pub tstamp_mode: i32,
    pub period_step: u32,
    pub sleep_min: u32,
    pub avail_min: libc::c_ulong,
    pub xfer_align: libc::c_ulong,
    pub start_threshold: libc::c_ulong,
    pub stop_threshold: libc::c_ulong,
    pub silence_threshold: libc::c_ulong,
    pub silence_size: libc::c_ulong,
    pub boundary: libc::c_ulong,
    pub proto: u32,
    pub tstamp_type: u32,
    pub reserved: [u8; 56],
}

#[repr(C)]
pub struct SndXferi {
    pub result: libc::c_long,
    pub buf: *mut c_void,
    pub frames: libc::c_ulong,
}

const fn ioc(dir: u32, ty: u8, nr: u8, sz: usize) -> libc::c_ulong {
    ((dir << 30) | ((sz as u32) << 16) | ((ty as u32) << 8) | (nr as u32)) as libc::c_ulong
}

const IOC_NONE: u32 = 0;
const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

pub(super) const SNDRV_PCM_IOCTL_HW_REFINE: libc::c_ulong = ioc(
    IOC_READ | IOC_WRITE,
    b'A',
    0x10,
    size_of::<SndPcmHwParams>(),
);
pub(super) const SNDRV_PCM_IOCTL_HW_PARAMS: libc::c_ulong = ioc(
    IOC_READ | IOC_WRITE,
    b'A',
    0x11,
    size_of::<SndPcmHwParams>(),
);
pub(super) const SNDRV_PCM_IOCTL_SW_PARAMS: libc::c_ulong = ioc(
    IOC_READ | IOC_WRITE,
    b'A',
    0x13,
    size_of::<SndPcmSwParams>(),
);
pub(super) const SNDRV_PCM_IOCTL_DELAY: libc::c_ulong =
    ioc(IOC_READ, b'A', 0x21, size_of::<libc::c_long>());
pub(super) const SNDRV_PCM_IOCTL_PREPARE: libc::c_ulong = ioc(IOC_NONE, b'A', 0x40, 0);
pub(super) const SNDRV_PCM_IOCTL_DROP: libc::c_ulong = ioc(IOC_NONE, b'A', 0x43, 0);
pub(super) const SNDRV_PCM_IOCTL_WRITEI_FRAMES: libc::c_ulong =
    ioc(IOC_WRITE, b'A', 0x50, size_of::<SndXferi>());
pub(super) const SNDRV_PCM_IOCTL_READI_FRAMES: libc::c_ulong =
    ioc(IOC_READ, b'A', 0x51, size_of::<SndXferi>());

// Compile-time `<sound/asound.h>` ABI invariants (verified on every host and ARMv7 cross-build).
const _: () = {
    assert!(size_of::<SndMask>() == 32);
    assert!(size_of::<SndInterval>() == 12);
    #[cfg(target_pointer_width = "32")]
    {
        assert!(size_of::<SndPcmHwParams>() == 604);
        assert!(size_of::<SndPcmSwParams>() == 104);
        assert!(size_of::<SndXferi>() == 12);
        assert!(SNDRV_PCM_IOCTL_HW_REFINE == 0xc25c4110);
        assert!(SNDRV_PCM_IOCTL_HW_PARAMS == 0xc25c4111);
        assert!(SNDRV_PCM_IOCTL_SW_PARAMS == 0xc0684113);
        assert!(SNDRV_PCM_IOCTL_DELAY == 0x80044121);
        assert!(SNDRV_PCM_IOCTL_PREPARE == 0x00004140);
        assert!(SNDRV_PCM_IOCTL_DROP == 0x00004143);
        assert!(SNDRV_PCM_IOCTL_WRITEI_FRAMES == 0x400c4150);
        assert!(SNDRV_PCM_IOCTL_READI_FRAMES == 0x800c4151);
    }
    #[cfg(target_pointer_width = "64")]
    {
        assert!(size_of::<SndPcmHwParams>() == 608);
        assert!(size_of::<SndPcmSwParams>() == 136);
        assert!(size_of::<SndXferi>() == 24);
    }
};

fn init_hw_params_any() -> SndPcmHwParams {
    // SAFETY: `SndPcmHwParams` is a `#[repr(C)]` plain-old-data kernel ABI struct of integers
    // and byte arrays where all-zero bits are a valid representation.
    let mut p: SndPcmHwParams = unsafe { zeroed() };
    for m in &mut p.masks {
        m.bits = [0xFFFF_FFFF; 8];
    }
    for iv in &mut p.intervals {
        iv.min = 0;
        iv.max = u32::MAX;
        iv.flags = 0;
    }
    p.rmask = u32::MAX;
    p
}

fn set_mask_single(p: &mut SndPcmHwParams, idx: usize, val: u32) {
    p.masks[idx].bits = [0; 8];
    let word = (val / 32) as usize;
    let bit = val % 32;
    if word < 8 {
        p.masks[idx].bits[word] = 1u32 << bit;
    }
}

pub(super) fn set_interval_exact(p: &mut SndPcmHwParams, idx: usize, val: u32) {
    p.intervals[idx] = SndInterval {
        min: val,
        max: val,
        flags: INTERVAL_INTEGER,
    };
}

pub(super) fn set_interval_range(p: &mut SndPcmHwParams, idx: usize, min: u32, max: u32) {
    p.intervals[idx] = SndInterval {
        min,
        max,
        flags: INTERVAL_INTEGER,
    };
}

pub(super) fn calc_boundary(buffer_size: usize) -> usize {
    let limit = usize::MAX / 2;
    let mut b = buffer_size.max(1);
    while b <= limit / 2 {
        b *= 2;
    }
    b
}

fn ioctl_hw_params(fd: RawFd, req: libc::c_ulong, hw: &mut SndPcmHwParams) -> io::Result<()> {
    // SAFETY: `fd` is an open ALSA PCM character device and `hw` points to a valid initialized
    // `SndPcmHwParams` struct matching `<sound/asound.h>`.
    if unsafe { libc::ioctl(fd, req as _, hw) == 0 } {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub(super) fn negotiate_hw_params(
    fd: RawFd,
    target_rate: u32,
    ch: u16,
    period_frames: u32,
    periods: u32,
) -> Result<SndPcmHwParams, (&'static str, io::Error, io::Error)> {
    let refine = |hw: &mut SndPcmHwParams| ioctl_hw_params(fd, SNDRV_PCM_IOCTL_HW_REFINE, hw);
    let apply_params = |hw: &mut SndPcmHwParams| ioctl_hw_params(fd, SNDRV_PCM_IOCTL_HW_PARAMS, hw);
    let mut base_hw = init_hw_params_any();
    set_mask_single(
        &mut base_hw,
        HW_PARAM_ACCESS,
        SNDRV_PCM_ACCESS_RW_INTERLEAVED,
    );
    set_mask_single(&mut base_hw, HW_PARAM_FORMAT, SNDRV_PCM_FORMAT_S16_LE);
    set_mask_single(&mut base_hw, HW_PARAM_SUBFORMAT, SNDRV_PCM_SUBFORMAT_STD);
    set_interval_exact(&mut base_hw, HW_PARAM_SAMPLE_BITS, 16);
    set_interval_exact(&mut base_hw, HW_PARAM_FRAME_BITS, 16 * u32::from(ch));
    set_interval_exact(&mut base_hw, HW_PARAM_CHANNELS, u32::from(ch));
    set_interval_exact(&mut base_hw, HW_PARAM_RATE, target_rate);

    // Stage 1: Try exact low-latency target (e.g. 480 frames × 4 periods = 1920 frames)
    let target_buf = period_frames.saturating_mul(periods);
    let mut hw_exact = base_hw;
    set_interval_exact(&mut hw_exact, HW_PARAM_PERIOD_SIZE, period_frames);
    set_interval_exact(&mut hw_exact, HW_PARAM_BUFFER_SIZE, target_buf);
    hw_exact.rmask = u32::MAX;

    let exact_err = match apply_params(&mut hw_exact) {
        Ok(()) => return Ok(hw_exact),
        Err(e) => e,
    };

    // Stage 2: Bounded low-latency HW_REFINE (`[240..=1024]` × `[2..=8]`), letting the
    // kernel's `snd_pcm_hw_params_choose()` select driver-valid `(period_size, periods)`
    // rather than forcing an unverified exact `period_frames` value!
    let (p_min, p_max) = fallback_period_bounds(period_frames);
    let mut hw_bounded = base_hw;
    set_interval_range(&mut hw_bounded, HW_PARAM_PERIOD_SIZE, p_min, p_max);
    set_interval_range(&mut hw_bounded, HW_PARAM_PERIODS, 2, 8);
    hw_bounded.rmask = u32::MAX;

    if refine(&mut hw_bounded).is_ok() {
        // 2a: Target-guided narrowing with intermediate HW_REFINE between PERIOD_SIZE and
        // PERIODS so driver step/power-of-2/max-buffer rules are always respected.
        let mut hw_guided = hw_bounded;
        let p_lo = hw_guided.intervals[HW_PARAM_PERIOD_SIZE].min;
        let p_hi = hw_guided.intervals[HW_PARAM_PERIOD_SIZE].max;
        if period_frames > p_lo && period_frames <= p_hi {
            let mut cand_p = hw_guided;
            set_interval_range(&mut cand_p, HW_PARAM_PERIOD_SIZE, period_frames, p_hi);
            cand_p.rmask = u32::MAX;
            if refine(&mut cand_p).is_ok() {
                hw_guided = cand_p;
            }
        }
        let n_lo = hw_guided.intervals[HW_PARAM_PERIODS].min;
        let n_hi = hw_guided.intervals[HW_PARAM_PERIODS].max;
        if periods > n_lo && periods <= n_hi {
            let mut cand_n = hw_guided;
            set_interval_range(&mut cand_n, HW_PARAM_PERIODS, periods, n_hi);
            cand_n.rmask = u32::MAX;
            if refine(&mut cand_n).is_ok() {
                hw_guided = cand_n;
            }
        }
        hw_guided.rmask = u32::MAX;
        if apply_params(&mut hw_guided).is_ok() {
            return Ok(hw_guided);
        }

        // 2b: Apply the un-narrowed bounded range directly and let HW_PARAMS choose.
        let mut hw_fb = hw_bounded;
        hw_fb.rmask = u32::MAX;
        if apply_params(&mut hw_fb).is_ok() {
            return Ok(hw_fb);
        }
    }

    // Stage 3: Unconstrained period/periods fallback (format/rate/channels only) in case
    // hardware requires periods outside `[240..=1024]` or `[2..=8]`.
    let mut hw_open = base_hw;
    hw_open.rmask = u32::MAX;
    if let Err(ref_err) = refine(&mut hw_open) {
        return Err(("HW_REFINE", exact_err, ref_err));
    }
    hw_open.rmask = u32::MAX;
    match apply_params(&mut hw_open) {
        Ok(()) => Ok(hw_open),
        Err(fb_err) => Err(("HW_PARAMS_fallback", exact_err, fb_err)),
    }
}
