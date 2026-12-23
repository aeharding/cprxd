// SPDX-License-Identifier: GPL-3.0-or-later
//! Zero-dependency direct Linux kernel ALSA PCM ioctl driver (`/dev/snd/pcmC<card>D<dev>{p,c}`).
//!
//! Bypasses `libasound.so` and `/usr/share/alsa/alsa.conf` completely so `cprxd` runs natively
//! inside minimal initramfs environments with zero shared-library bloat. Struct layouts and
//! ioctl numbers are exact matches to Linux `<sound/asound.h>` (verified against 32-bit
//! `arm-linux-gnueabihf` GCC headers: `hw_params=604 B`, `sw_params=104 B`, `xferi=12 B`).

use std::io;

/// Parses `"hw:0,0"`, `"plughw:1,2"`, `"default"`, etc. into `(card, device)`.
pub fn parse_alsa_card_dev(spec: &str) -> (u32, u32) {
    let s = spec.trim();
    if let Some(rest) = s
        .strip_prefix("hw:")
        .or_else(|| s.strip_prefix("plughw:"))
        .or_else(|| s.strip_prefix("front:"))
    {
        let mut parts = rest.split(',');
        let card = parts
            .next()
            .and_then(|p| p.parse::<u32>().ok())
            .unwrap_or(0);
        let dev = parts
            .next()
            .and_then(|p| p.parse::<u32>().ok())
            .unwrap_or(0);
        return (card, dev);
    }
    (0, 0)
}

/// Computes bounded low-latency fallback `PERIOD_SIZE` limits `(min_frames, max_frames)` around
/// `period_frames` (e.g. `480 -> (240, 1024)` = `5..21.3 ms @ 48 kHz`).
pub const fn fallback_period_bounds(period_frames: u32) -> (u32, u32) {
    let min_p = if period_frames / 2 > 128 {
        period_frames / 2
    } else {
        128
    };
    let doubled = period_frames.saturating_mul(2);
    let max_p = if doubled > 1024 { doubled } else { 1024 };
    (min_p, max_p)
}

/// Wraps an ALSA OS error with its exact failing stage (`open`, `HW_PARAMS_exact`, `HW_REFINE`,
/// `HW_PARAMS_fallback`, `SW_PARAMS`, `PREPARE`) and PCM device path while preserving `ErrorKind`.
pub fn alsa_stage_error(stage: &str, path: &str, err: io::Error) -> io::Error {
    io::Error::new(err.kind(), format!("ALSA stage={stage} path={path}: {err}"))
}

/// Wraps a fallback ALSA negotiation error (`HW_REFINE` or `HW_PARAMS_fallback`) while preserving
/// both the `HW_PARAMS_exact` failure reason and the terminal fallback error's `ErrorKind`.
pub fn alsa_fallback_stage_error(
    stage: &str,
    path: &str,
    exact_err: &io::Error,
    err: io::Error,
) -> io::Error {
    io::Error::new(
        err.kind(),
        format!("ALSA stage={stage} path={path} (HW_PARAMS_exact={exact_err}): {err}"),
    )
}

/// Default ALSA playback period size (`10 ms @ 48 kHz`) preserving crisp Nav/Voice attack.
pub const ALSA_PLAYBACK_PERIOD_FRAMES: u32 = 480;
/// Default ALSA playback period count (`6 × 10 ms = 60 ms` DMA buffer, `20 ms` `start_threshold`)
/// protecting continuous playback against scheduling spikes without raising prompt latency.
pub const ALSA_PLAYBACK_PERIODS: u32 = 6;

/// Resolved Linux ALSA PCM stream parameters emitted once per playback open (`ALSA_PLAYBACK_OPEN`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlsaStreamInfo {
    pub device: String,
    pub rate_hz: u32,
    pub channels: u16,
    pub period_frames: usize,
    pub buffer_frames: usize,
}

/// Abstract 48 kHz S16_LE stereo audio output sink (real Linux ALSA or deterministic test mock).
pub trait StereoPlaybackSink: Send {
    fn ensure_open(&mut self) -> io::Result<()>;
    fn is_open(&self) -> bool;
    fn write_frames(&mut self, interleaved_lr: &[i16]) -> io::Result<usize>;
    fn delay_frames(&self) -> Option<isize>;
    fn drop_and_prepare(&mut self);
    fn close(&mut self);
    /// Returns resolved stream parameters when currently open (for `ALSA_PLAYBACK_OPEN`).
    fn stream_info(&self) -> Option<AlsaStreamInfo> {
        None
    }
    /// Returns and resets the number of ALSA XRUN (`EPIPE`/`ESTRPIPE`) recoveries since the
    /// previous call.
    fn take_xrun_count(&mut self) -> u32 {
        0
    }
}

#[cfg(target_os = "linux")]
pub mod linux {
    use super::*;
    use std::ffi::c_void;
    use std::fs::{File, OpenOptions};
    use std::mem::{size_of, zeroed};
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::AsRawFd;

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
    const HW_PARAM_CHANNELS: usize = 10 - HW_PARAM_FIRST_INTERVAL;
    const HW_PARAM_RATE: usize = 11 - HW_PARAM_FIRST_INTERVAL;
    const HW_PARAM_PERIOD_SIZE: usize = 13 - HW_PARAM_FIRST_INTERVAL;
    const HW_PARAM_PERIODS: usize = 15 - HW_PARAM_FIRST_INTERVAL;
    const HW_PARAM_BUFFER_SIZE: usize = 17 - HW_PARAM_FIRST_INTERVAL;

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

    const SNDRV_PCM_IOCTL_HW_REFINE: libc::c_ulong = ioc(
        IOC_READ | IOC_WRITE,
        b'A',
        0x10,
        size_of::<SndPcmHwParams>(),
    );
    const SNDRV_PCM_IOCTL_HW_PARAMS: libc::c_ulong = ioc(
        IOC_READ | IOC_WRITE,
        b'A',
        0x11,
        size_of::<SndPcmHwParams>(),
    );
    const SNDRV_PCM_IOCTL_SW_PARAMS: libc::c_ulong = ioc(
        IOC_READ | IOC_WRITE,
        b'A',
        0x13,
        size_of::<SndPcmSwParams>(),
    );
    const SNDRV_PCM_IOCTL_DELAY: libc::c_ulong =
        ioc(IOC_READ, b'A', 0x21, size_of::<libc::c_long>());
    const SNDRV_PCM_IOCTL_PREPARE: libc::c_ulong = ioc(IOC_NONE, b'A', 0x40, 0);
    const SNDRV_PCM_IOCTL_DROP: libc::c_ulong = ioc(IOC_NONE, b'A', 0x43, 0);
    const SNDRV_PCM_IOCTL_WRITEI_FRAMES: libc::c_ulong =
        ioc(IOC_WRITE, b'A', 0x50, size_of::<SndXferi>());
    const SNDRV_PCM_IOCTL_READI_FRAMES: libc::c_ulong =
        ioc(IOC_READ, b'A', 0x51, size_of::<SndXferi>());

    fn init_hw_params_any() -> SndPcmHwParams {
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

    fn set_interval_exact(p: &mut SndPcmHwParams, idx: usize, val: u32) {
        p.intervals[idx] = SndInterval {
            min: val,
            max: val,
            flags: INTERVAL_INTEGER,
        };
    }

    fn set_interval_range(p: &mut SndPcmHwParams, idx: usize, min: u32, max: u32) {
        p.intervals[idx] = SndInterval {
            min,
            max,
            flags: INTERVAL_INTEGER,
        };
    }

    fn calc_boundary(buffer_size: usize) -> usize {
        let limit = usize::MAX / 2;
        let mut b = buffer_size.max(1);
        while b <= limit / 2 {
            b *= 2;
        }
        b
    }

    pub(crate) fn negotiate_hw_params_with<FRefine, FParams>(
        target_rate: u32,
        ch: u16,
        period_frames: u32,
        periods: u32,
        mut refine: FRefine,
        mut apply_params: FParams,
    ) -> Result<SndPcmHwParams, (&'static str, io::Error, io::Error)>
    where
        FRefine: FnMut(&mut SndPcmHwParams) -> io::Result<()>,
        FParams: FnMut(&mut SndPcmHwParams) -> io::Result<()>,
    {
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

    /// Direct kernel ALSA PCM stream (playback or capture).
    pub struct KernelAlsaPcm {
        file: File,
        pub rate: u32,
        pub channels: u16,
        pub period_frames: usize,
        pub buffer_frames: usize,
        xrun_recoveries: u32,
    }

    impl KernelAlsaPcm {
        pub fn open_playback(
            card: u32,
            dev: u32,
            target_rate: u32,
            target_channels: u16,
            period_frames: u32,
            periods: u32,
        ) -> io::Result<Self> {
            let path = format!("/dev/snd/pcmC{card}D{dev}p");
            Self::open_path(
                &path,
                true,
                target_rate,
                target_channels,
                period_frames,
                periods,
            )
        }

        pub fn open_capture(
            card: u32,
            dev: u32,
            target_rate: u32,
            target_channels: u16,
            period_frames: u32,
            periods: u32,
        ) -> io::Result<Self> {
            let path = format!("/dev/snd/pcmC{card}D{dev}c");
            Self::open_path(
                &path,
                false,
                target_rate,
                target_channels,
                period_frames,
                periods,
            )
        }

        fn open_path(
            path: &str,
            is_playback: bool,
            target_rate: u32,
            target_channels: u16,
            period_frames: u32,
            periods: u32,
        ) -> io::Result<Self> {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_CLOEXEC)
                .open(path)
                .map_err(|e| alsa_stage_error("open", path, e))?;
            let fd = file.as_raw_fd();

            // Attempt preferred channels first; for capture fall back to 1 ch if 2 fails
            let chan_candidates: &[u16] = if is_playback {
                &[target_channels]
            } else if target_channels == 2 {
                &[2, 1]
            } else {
                &[target_channels, 2]
            };

            let mut last_err = io::Error::other(format!(
                "ALSA stage=HW_PARAMS_fallback path={path}: no channel candidates"
            ));
            let mut chosen: Option<SndPcmHwParams> = None;

            for &ch in chan_candidates {
                match negotiate_hw_params_with(
                    target_rate,
                    ch,
                    period_frames,
                    periods,
                    |hw| {
                        if unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_HW_REFINE as _, hw) == 0 } {
                            Ok(())
                        } else {
                            Err(io::Error::last_os_error())
                        }
                    },
                    |hw| {
                        if unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_HW_PARAMS as _, hw) == 0 } {
                            Ok(())
                        } else {
                            Err(io::Error::last_os_error())
                        }
                    },
                ) {
                    Ok(hw) => {
                        chosen = Some(hw);
                        break;
                    }
                    Err((stage, exact_err, err)) => {
                        last_err = alsa_fallback_stage_error(stage, path, &exact_err, err);
                    }
                }
            }

            let hw = chosen.ok_or(last_err)?;
            let actual_rate = hw.intervals[HW_PARAM_RATE].min.max(8000);
            let actual_ch = hw.intervals[HW_PARAM_CHANNELS].min.clamp(1, 2) as u16;
            let actual_period = hw.intervals[HW_PARAM_PERIOD_SIZE].min.max(64) as usize;
            let actual_buf = hw.intervals[HW_PARAM_BUFFER_SIZE]
                .min
                .max(actual_period as u32) as usize;

            let mut sw: SndPcmSwParams = unsafe { zeroed() };
            sw.tstamp_mode = 0;
            sw.period_step = 1;
            sw.sleep_min = 0;
            sw.avail_min = actual_period as libc::c_ulong;
            sw.xfer_align = 1;
            sw.start_threshold = if is_playback {
                (actual_period * 2).min(actual_buf) as libc::c_ulong
            } else {
                1
            };
            sw.stop_threshold = actual_buf as libc::c_ulong;
            sw.silence_threshold = 0;
            sw.silence_size = 0;
            sw.boundary = calc_boundary(actual_buf) as libc::c_ulong;

            if unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_SW_PARAMS as _, &mut sw) < 0 } {
                return Err(alsa_stage_error(
                    "SW_PARAMS",
                    path,
                    io::Error::last_os_error(),
                ));
            }
            if unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_PREPARE as _) < 0 } {
                return Err(alsa_stage_error(
                    "PREPARE",
                    path,
                    io::Error::last_os_error(),
                ));
            }

            Ok(Self {
                file,
                rate: actual_rate,
                channels: actual_ch,
                period_frames: actual_period,
                buffer_frames: actual_buf,
                xrun_recoveries: 0,
            })
        }

        pub fn take_xrun_recoveries(&mut self) -> u32 {
            std::mem::take(&mut self.xrun_recoveries)
        }

        pub fn prepare(&self) -> io::Result<()> {
            if unsafe { libc::ioctl(self.file.as_raw_fd(), SNDRV_PCM_IOCTL_PREPARE as _) < 0 } {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        }

        pub fn drop_stream(&self) {
            unsafe {
                let _ = libc::ioctl(self.file.as_raw_fd(), SNDRV_PCM_IOCTL_DROP as _);
            }
        }

        pub fn delay_frames(&self) -> Option<isize> {
            let mut delay: libc::c_long = 0;
            let rc = unsafe {
                libc::ioctl(
                    self.file.as_raw_fd(),
                    SNDRV_PCM_IOCTL_DELAY as _,
                    &mut delay,
                )
            };
            if rc == 0 { Some(delay as isize) } else { None }
        }

        /// Writes interleaved `S16_LE` frames to ALSA playback, auto-recovering XRUN (`EPIPE`).
        pub fn write_interleaved(&mut self, samples: &[i16]) -> io::Result<usize> {
            const MAX_XRUN_RETRIES: u32 = 3;
            let ch = usize::from(self.channels);
            if ch == 0 || samples.len() < ch {
                return Ok(0);
            }
            let total_frames = samples.len() / ch;
            let mut written_frames = 0usize;
            let mut xrun_retries = 0u32;

            while written_frames < total_frames {
                let ptr = unsafe { samples.as_ptr().add(written_frames * ch) as *mut c_void };
                let rem = total_frames - written_frames;
                let mut xfer = SndXferi {
                    result: 0,
                    buf: ptr,
                    frames: rem as libc::c_ulong,
                };
                let rc = unsafe {
                    libc::ioctl(
                        self.file.as_raw_fd(),
                        SNDRV_PCM_IOCTL_WRITEI_FRAMES as _,
                        &mut xfer,
                    )
                };
                if rc == 0 {
                    if xfer.result > 0 {
                        written_frames += xfer.result as usize;
                        xrun_retries = 0;
                        continue;
                    }
                    if xfer.result < 0 {
                        #[allow(clippy::useless_conversion)]
                        let code = i32::try_from(xfer.result.saturating_neg()).unwrap_or(libc::EIO);
                        return Err(io::Error::from_raw_os_error(code));
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "ALSA writei transferred 0 frames",
                    ));
                }
                let err = io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::EINTR) => continue,
                    Some(libc::EPIPE) | Some(libc::ESTRPIPE) => {
                        self.xrun_recoveries = self.xrun_recoveries.saturating_add(1);
                        xrun_retries += 1;
                        if xrun_retries > MAX_XRUN_RETRIES {
                            return Err(err);
                        }
                        self.prepare()?;
                        continue;
                    }
                    _ => return Err(err),
                }
            }
            Ok(written_frames)
        }

        /// Reads interleaved `S16_LE` frames from ALSA capture, auto-recovering overrun (`EPIPE`).
        pub fn read_interleaved(&mut self, samples: &mut [i16]) -> io::Result<usize> {
            const MAX_XRUN_RETRIES: u32 = 3;
            let ch = usize::from(self.channels);
            if ch == 0 || samples.len() < ch {
                return Ok(0);
            }
            let total_frames = samples.len() / ch;
            let mut read_frames = 0usize;
            let mut xrun_retries = 0u32;

            while read_frames < total_frames {
                let ptr = unsafe { samples.as_mut_ptr().add(read_frames * ch) as *mut c_void };
                let rem = total_frames - read_frames;
                let mut xfer = SndXferi {
                    result: 0,
                    buf: ptr,
                    frames: rem as libc::c_ulong,
                };
                let rc = unsafe {
                    libc::ioctl(
                        self.file.as_raw_fd(),
                        SNDRV_PCM_IOCTL_READI_FRAMES as _,
                        &mut xfer,
                    )
                };
                if rc == 0 {
                    if xfer.result > 0 {
                        read_frames += xfer.result as usize;
                        xrun_retries = 0;
                        continue;
                    }
                    if xfer.result < 0 {
                        #[allow(clippy::useless_conversion)]
                        let code = i32::try_from(xfer.result.saturating_neg()).unwrap_or(libc::EIO);
                        return Err(io::Error::from_raw_os_error(code));
                    }
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "ALSA readi transferred 0 frames",
                    ));
                }
                let err = io::Error::last_os_error();
                match err.raw_os_error() {
                    Some(libc::EINTR) => continue,
                    Some(libc::EPIPE) | Some(libc::ESTRPIPE) => {
                        self.xrun_recoveries = self.xrun_recoveries.saturating_add(1);
                        xrun_retries += 1;
                        if xrun_retries > MAX_XRUN_RETRIES {
                            return Err(err);
                        }
                        self.prepare()?;
                        continue;
                    }
                    _ => return Err(err),
                }
            }
            Ok(read_frames)
        }
    }

    /// Lazy-opening 48 kHz S16_LE stereo ALSA playback sink (`hw:0,0` default).
    pub struct LazyAlsaPlayback {
        card: u32,
        dev: u32,
        pcm: Option<KernelAlsaPcm>,
        pending_xruns: u32,
    }

    impl LazyAlsaPlayback {
        pub fn new(alsa_dev: &str) -> Self {
            let (card, dev) = parse_alsa_card_dev(alsa_dev);
            Self {
                card,
                dev,
                pcm: None,
                pending_xruns: 0,
            }
        }
    }

    impl StereoPlaybackSink for LazyAlsaPlayback {
        fn ensure_open(&mut self) -> io::Result<()> {
            if self.pcm.is_none() {
                // 48 kHz stereo, 10 ms period (480 frames), 6 periods (60 ms DMA ring, 20 ms start_threshold)
                let p = KernelAlsaPcm::open_playback(
                    self.card,
                    self.dev,
                    48_000,
                    2,
                    ALSA_PLAYBACK_PERIOD_FRAMES,
                    ALSA_PLAYBACK_PERIODS,
                )?;
                self.pcm = Some(p);
            }
            Ok(())
        }

        fn is_open(&self) -> bool {
            self.pcm.is_some()
        }

        fn write_frames(&mut self, interleaved_lr: &[i16]) -> io::Result<usize> {
            self.ensure_open()?;
            match self.pcm.as_mut() {
                Some(p) => p.write_interleaved(interleaved_lr),
                None => Ok(0),
            }
        }

        fn delay_frames(&self) -> Option<isize> {
            self.pcm.as_ref().and_then(KernelAlsaPcm::delay_frames)
        }

        fn drop_and_prepare(&mut self) {
            if let Some(ref p) = self.pcm {
                p.drop_stream();
                if p.prepare().is_err() {
                    // Force clean reopen on next write_frames instead of keeping a wedged PCM fd.
                    self.pcm = None;
                }
            }
        }

        fn close(&mut self) {
            if let Some(mut p) = self.pcm.take() {
                self.pending_xruns = self.pending_xruns.saturating_add(p.take_xrun_recoveries());
                p.drop_stream();
            }
        }

        fn stream_info(&self) -> Option<AlsaStreamInfo> {
            self.pcm.as_ref().map(|p| AlsaStreamInfo {
                device: format!("hw:{},{}", self.card, self.dev),
                rate_hz: p.rate,
                channels: p.channels,
                period_frames: p.period_frames,
                buffer_frames: p.buffer_frames,
            })
        }

        fn take_xrun_count(&mut self) -> u32 {
            let live = self
                .pcm
                .as_mut()
                .map_or(0, KernelAlsaPcm::take_xrun_recoveries);
            std::mem::take(&mut self.pending_xruns).saturating_add(live)
        }
    }

    #[cfg(test)]
    mod abi_tests {
        use super::*;

        #[test]
        fn kernel_alsa_struct_sizes_match_platform_abi() {
            assert_eq!(size_of::<SndMask>(), 32);
            assert_eq!(size_of::<SndInterval>(), 12);
            #[cfg(target_pointer_width = "32")]
            {
                assert_eq!(size_of::<SndPcmHwParams>(), 604);
                assert_eq!(size_of::<SndPcmSwParams>(), 104);
                assert_eq!(size_of::<SndXferi>(), 12);
                assert_eq!(SNDRV_PCM_IOCTL_HW_REFINE, 0xc25c4110);
                assert_eq!(SNDRV_PCM_IOCTL_HW_PARAMS, 0xc25c4111);
                assert_eq!(SNDRV_PCM_IOCTL_SW_PARAMS, 0xc0684113);
                assert_eq!(SNDRV_PCM_IOCTL_DELAY, 0x80044121);
                assert_eq!(SNDRV_PCM_IOCTL_PREPARE, 0x00004140);
                assert_eq!(SNDRV_PCM_IOCTL_DROP, 0x00004143);
                assert_eq!(SNDRV_PCM_IOCTL_WRITEI_FRAMES, 0x400c4150);
                assert_eq!(SNDRV_PCM_IOCTL_READI_FRAMES, 0x800c4151);
            }
            #[cfg(target_pointer_width = "64")]
            {
                assert_eq!(size_of::<SndPcmHwParams>(), 608);
                assert_eq!(size_of::<SndPcmSwParams>(), 136);
                assert_eq!(size_of::<SndXferi>(), 24);
            }
            assert_eq!(parse_alsa_card_dev("hw:0,0"), (0, 0));
            assert_eq!(parse_alsa_card_dev("plughw:1,2"), (1, 2));
            assert_eq!(parse_alsa_card_dev("default"), (0, 0));
        }

        /// Deterministic mock Linux ALSA `hw_refine` / `hw_params` driver enforcing a discrete
        /// set of valid period sizes, `[min_periods..=max_periods]`, and `max_buffer_frames`.
        struct MockAlsaDriver {
            valid_periods: Vec<u32>,
            min_n: u32,
            max_n: u32,
            max_buf: u32,
            fail_final_params: bool,
            refine_calls: std::cell::Cell<u32>,
            params_calls: std::cell::Cell<u32>,
        }

        impl MockAlsaDriver {
            fn refine(&self, hw: &mut SndPcmHwParams) -> io::Result<()> {
                // Kernel ABI invariant: caller MUST set rmask = u32::MAX before every HW_REFINE.
                assert_eq!(hw.rmask, u32::MAX, "rmask must be reset before HW_REFINE");
                self.refine_calls.set(self.refine_calls.get() + 1);
                let req_p = hw.intervals[HW_PARAM_PERIOD_SIZE];
                let req_n = hw.intervals[HW_PARAM_PERIODS];
                let req_b = hw.intervals[HW_PARAM_BUFFER_SIZE];

                let mut valid_pairs = Vec::new();
                for &p in &self.valid_periods {
                    if p < req_p.min || p > req_p.max {
                        continue;
                    }
                    for n in self.min_n..=self.max_n {
                        if n < req_n.min || n > req_n.max {
                            continue;
                        }
                        let b = p.saturating_mul(n);
                        if b > self.max_buf || b < req_b.min || b > req_b.max {
                            continue;
                        }
                        valid_pairs.push((p, n, b));
                    }
                }
                if valid_pairs.is_empty() {
                    return Err(io::Error::from_raw_os_error(libc::EINVAL));
                }
                let p_min = valid_pairs.iter().map(|t| t.0).min().unwrap();
                let p_max = valid_pairs.iter().map(|t| t.0).max().unwrap();
                let n_min = valid_pairs.iter().map(|t| t.1).min().unwrap();
                let n_max = valid_pairs.iter().map(|t| t.1).max().unwrap();
                let b_min = valid_pairs.iter().map(|t| t.2).min().unwrap();
                let b_max = valid_pairs.iter().map(|t| t.2).max().unwrap();
                set_interval_range(hw, HW_PARAM_PERIOD_SIZE, p_min, p_max);
                set_interval_range(hw, HW_PARAM_PERIODS, n_min, n_max);
                set_interval_range(hw, HW_PARAM_BUFFER_SIZE, b_min, b_max);
                // Real Linux `snd_pcm_hw_refine()` clears rmask to 0 on return!
                hw.rmask = 0;
                Ok(())
            }

            fn apply_params(&self, hw: &mut SndPcmHwParams) -> io::Result<()> {
                assert_eq!(hw.rmask, u32::MAX, "rmask must be reset before HW_PARAMS");
                self.params_calls.set(self.params_calls.get() + 1);
                if self.fail_final_params {
                    return Err(io::Error::from_raw_os_error(libc::EBUSY));
                }
                // Refine first, then choose smallest driver-valid `(p, n)` inside refined range.
                let req_p = hw.intervals[HW_PARAM_PERIOD_SIZE];
                let req_n = hw.intervals[HW_PARAM_PERIODS];
                let req_b = hw.intervals[HW_PARAM_BUFFER_SIZE];
                for &p in &self.valid_periods {
                    if p < req_p.min || p > req_p.max {
                        continue;
                    }
                    for n in self.min_n..=self.max_n {
                        if n < req_n.min || n > req_n.max {
                            continue;
                        }
                        let b = p.saturating_mul(n);
                        if b <= self.max_buf && b >= req_b.min && b <= req_b.max {
                            set_interval_exact(hw, HW_PARAM_PERIOD_SIZE, p);
                            set_interval_exact(hw, HW_PARAM_PERIODS, n);
                            set_interval_exact(hw, HW_PARAM_BUFFER_SIZE, b);
                            hw.rmask = 0;
                            return Ok(());
                        }
                    }
                }
                Err(io::Error::from_raw_os_error(libc::EINVAL))
            }
        }

        #[test]
        fn negotiate_hw_params_prefers_exact_when_supported() {
            let drv = MockAlsaDriver {
                valid_periods: vec![240, 480, 960],
                min_n: 2,
                max_n: 8,
                max_buf: 8192,
                fail_final_params: false,
                refine_calls: std::cell::Cell::new(0),
                params_calls: std::cell::Cell::new(0),
            };
            let hw = negotiate_hw_params_with(
                48_000,
                2,
                480,
                4,
                |h| drv.refine(h),
                |h| drv.apply_params(h),
            )
            .expect("exact 480x4 should succeed immediately");
            assert_eq!(hw.intervals[HW_PARAM_PERIOD_SIZE].min, 480);
            assert_eq!(hw.intervals[HW_PARAM_BUFFER_SIZE].min, 1920);
            assert_eq!(drv.refine_calls.get(), 0);
            assert_eq!(drv.params_calls.get(), 1);
        }

        #[test]
        fn negotiate_hw_params_power_of_two_driver_picks_512x4_via_intermediate_refine() {
            // Simulates DMA engine rejecting non-power-of-2 480 (old fallback re-clamped to 480 and failed!)
            let drv = MockAlsaDriver {
                valid_periods: vec![256, 512, 1024],
                min_n: 2,
                max_n: 8,
                max_buf: 8192,
                fail_final_params: false,
                refine_calls: std::cell::Cell::new(0),
                params_calls: std::cell::Cell::new(0),
            };
            let hw = negotiate_hw_params_with(
                48_000,
                2,
                480,
                4,
                |h| drv.refine(h),
                |h| drv.apply_params(h),
            )
            .expect("power-of-2 fallback must succeed without re-clamping to 480");
            assert_eq!(hw.intervals[HW_PARAM_PERIOD_SIZE].min, 512);
            assert_eq!(hw.intervals[HW_PARAM_PERIODS].min, 4);
            assert_eq!(hw.intervals[HW_PARAM_BUFFER_SIZE].min, 2048);
            assert!(
                drv.refine_calls.get() >= 2,
                "must run intermediate HW_REFINE"
            );
        }

        #[test]
        fn negotiate_hw_params_respects_tight_buffer_and_large_period_fallbacks() {
            // Tight buffer (`max_buf=1536`) allows 512x2=1024, NOT 512x4=2048
            let tight = MockAlsaDriver {
                valid_periods: vec![256, 512, 1024],
                min_n: 2,
                max_n: 8,
                max_buf: 1536,
                fail_final_params: false,
                refine_calls: std::cell::Cell::new(0),
                params_calls: std::cell::Cell::new(0),
            };
            let hw_tight = negotiate_hw_params_with(
                48_000,
                2,
                480,
                4,
                |h| tight.refine(h),
                |h| tight.apply_params(h),
            )
            .expect("tight-buffer driver must succeed with 512x2");
            assert_eq!(hw_tight.intervals[HW_PARAM_PERIOD_SIZE].min, 512);
            assert_eq!(hw_tight.intervals[HW_PARAM_PERIODS].min, 2);
            assert_eq!(hw_tight.intervals[HW_PARAM_BUFFER_SIZE].min, 1024);

            // Large-period-only driver (`period=2048`, outside bounded `[240..=1024]`) falls back to Stage 3
            let large = MockAlsaDriver {
                valid_periods: vec![2048],
                min_n: 2,
                max_n: 4,
                max_buf: 8192,
                fail_final_params: false,
                refine_calls: std::cell::Cell::new(0),
                params_calls: std::cell::Cell::new(0),
            };
            let hw_large = negotiate_hw_params_with(
                48_000,
                2,
                480,
                4,
                |h| large.refine(h),
                |h| large.apply_params(h),
            )
            .expect("unconstrained fallback must handle period=2048");
            assert_eq!(hw_large.intervals[HW_PARAM_PERIOD_SIZE].min, 2048);
            assert_eq!(hw_large.intervals[HW_PARAM_BUFFER_SIZE].min, 4096);
        }

        #[test]
        fn negotiate_hw_params_returns_exact_failing_stage_on_error() {
            let no_valid = MockAlsaDriver {
                valid_periods: vec![],
                min_n: 2,
                max_n: 4,
                max_buf: 4096,
                fail_final_params: false,
                refine_calls: std::cell::Cell::new(0),
                params_calls: std::cell::Cell::new(0),
            };
            let (stage, exact_err, ref_err) = negotiate_hw_params_with(
                48_000,
                2,
                480,
                4,
                |h| no_valid.refine(h),
                |h| no_valid.apply_params(h),
            )
            .err()
            .expect("empty valid_periods must fail at HW_REFINE");
            assert_eq!(stage, "HW_REFINE");
            let formatted =
                alsa_fallback_stage_error(stage, "/dev/snd/pcmC0D0p", &exact_err, ref_err);
            let msg = formatted.to_string();
            assert!(msg.contains("stage=HW_REFINE"), "got: {msg}");
            assert!(msg.contains("HW_PARAMS_exact="), "got: {msg}");

            let params_busy = MockAlsaDriver {
                valid_periods: vec![512],
                min_n: 2,
                max_n: 4,
                max_buf: 4096,
                fail_final_params: true,
                refine_calls: std::cell::Cell::new(0),
                params_calls: std::cell::Cell::new(0),
            };
            let (stage2, exact_err2, fb_err) = negotiate_hw_params_with(
                48_000,
                2,
                480,
                4,
                |h| params_busy.refine(h),
                |h| params_busy.apply_params(h),
            )
            .err()
            .expect("failing HW_PARAMS must fail at HW_PARAMS_fallback");
            assert_eq!(stage2, "HW_PARAMS_fallback");
            let formatted2 =
                alsa_fallback_stage_error(stage2, "/dev/snd/pcmC0D0p", &exact_err2, fb_err);
            assert!(formatted2.to_string().contains("stage=HW_PARAMS_fallback"));
            assert!(formatted2.to_string().contains("HW_PARAMS_exact="));
        }

        #[test]
        fn playback_defaults_negotiate_60ms_six_period_ring_with_graceful_fallback() {
            assert_eq!(ALSA_PLAYBACK_PERIOD_FRAMES, 480);
            assert_eq!(ALSA_PLAYBACK_PERIODS, 6);

            let standard = MockAlsaDriver {
                valid_periods: vec![240, 480, 960],
                min_n: 2,
                max_n: 8,
                max_buf: 8_192,
                fail_final_params: false,
                refine_calls: std::cell::Cell::new(0),
                params_calls: std::cell::Cell::new(0),
            };
            let hw = negotiate_hw_params_with(
                48_000,
                2,
                ALSA_PLAYBACK_PERIOD_FRAMES,
                ALSA_PLAYBACK_PERIODS,
                |h| standard.refine(h),
                |h| standard.apply_params(h),
            )
            .expect("6x480 (60 ms) exact playback target must succeed on standard driver");
            assert_eq!(hw.intervals[HW_PARAM_PERIOD_SIZE].min, 480);
            assert_eq!(hw.intervals[HW_PARAM_BUFFER_SIZE].min, 2_880);

            // Driver capped at 4 periods (max_buf = 2048) cleanly falls back via Stage 2.
            let tight = MockAlsaDriver {
                valid_periods: vec![256, 480, 512],
                min_n: 2,
                max_n: 4,
                max_buf: 2_048,
                fail_final_params: false,
                refine_calls: std::cell::Cell::new(0),
                params_calls: std::cell::Cell::new(0),
            };
            let hw_fb = negotiate_hw_params_with(
                48_000,
                2,
                ALSA_PLAYBACK_PERIOD_FRAMES,
                ALSA_PLAYBACK_PERIODS,
                |h| tight.refine(h),
                |h| tight.apply_params(h),
            )
            .expect("6-period target must gracefully fall back on 4-period-capped driver");
            assert!(hw_fb.intervals[HW_PARAM_BUFFER_SIZE].min <= 2_048);
        }
    }
}

#[cfg(test)]
mod common_tests {
    use super::*;

    #[test]
    fn fallback_period_bounds_and_stage_errors_preserve_kind_and_context() {
        assert_eq!(fallback_period_bounds(480), (240, 1024));
        assert_eq!(fallback_period_bounds(128), (128, 1024));
        assert_eq!(fallback_period_bounds(768), (384, 1536));

        for stage in ["open", "HW_PARAMS_exact", "SW_PARAMS", "PREPARE"] {
            let err = alsa_stage_error(
                stage,
                "/dev/snd/pcmC0D0p",
                io::Error::new(io::ErrorKind::PermissionDenied, "denied"),
            );
            assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
            let s = err.to_string();
            assert!(s.contains(&format!("stage={stage}")), "got: {s}");
            assert!(s.contains("path=/dev/snd/pcmC0D0p"), "got: {s}");
        }

        let exact = io::Error::new(io::ErrorKind::InvalidInput, "bad exact");
        let fb = alsa_fallback_stage_error(
            "HW_PARAMS_fallback",
            "/dev/snd/pcmC0D0p",
            &exact,
            io::Error::new(io::ErrorKind::ResourceBusy, "busy"),
        );
        assert_eq!(fb.kind(), io::ErrorKind::ResourceBusy);
        let msg = fb.to_string();
        assert!(msg.contains("stage=HW_PARAMS_fallback"), "got: {msg}");
        assert!(msg.contains("HW_PARAMS_exact=bad exact"), "got: {msg}");
    }
}
