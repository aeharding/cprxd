// SPDX-License-Identifier: GPL-3.0-or-later
//! Direct Linux ALSA PCM playback/capture handle and lazy playback sink.

use super::super::{
    ALSA_PLAYBACK_PERIOD_FRAMES, ALSA_PLAYBACK_PERIODS, AlsaStreamInfo, StereoPlaybackSink,
    alsa_fallback_stage_error, alsa_stage_error, parse_alsa_card_dev,
};
use super::abi::{
    HW_PARAM_BUFFER_SIZE, HW_PARAM_CHANNELS, HW_PARAM_PERIOD_SIZE, HW_PARAM_RATE,
    SNDRV_PCM_IOCTL_DELAY, SNDRV_PCM_IOCTL_DROP, SNDRV_PCM_IOCTL_PREPARE,
    SNDRV_PCM_IOCTL_READI_FRAMES, SNDRV_PCM_IOCTL_SW_PARAMS, SNDRV_PCM_IOCTL_WRITEI_FRAMES,
    SndPcmHwParams, SndPcmSwParams, SndXferi, calc_boundary, negotiate_hw_params,
};
use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io;
use std::mem::zeroed;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::io::AsRawFd;

#[inline]
fn neg_clong_to_errno(result: libc::c_long) -> i32 {
    let magnitude = i128::from(result).saturating_neg();
    i32::try_from(magnitude).unwrap_or(libc::EIO)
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
            match negotiate_hw_params(fd, target_rate, ch, period_frames, periods) {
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

        // SAFETY: `SndPcmSwParams` is a `#[repr(C)]` plain-old-data kernel ABI struct where
        // all-zero bits are valid before populating active fields.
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

        // SAFETY: `fd` is an open ALSA PCM device and `&mut sw` matches `SNDRV_PCM_IOCTL_SW_PARAMS`.
        if unsafe { libc::ioctl(fd, SNDRV_PCM_IOCTL_SW_PARAMS as _, &mut sw) < 0 } {
            return Err(alsa_stage_error(
                "SW_PARAMS",
                path,
                io::Error::last_os_error(),
            ));
        }
        // SAFETY: `fd` is an open ALSA PCM device and `SNDRV_PCM_IOCTL_PREPARE` takes no payload.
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
        // SAFETY: `self.file` holds an open ALSA PCM fd and `PREPARE` takes no pointer argument.
        if unsafe { libc::ioctl(self.file.as_raw_fd(), SNDRV_PCM_IOCTL_PREPARE as _) < 0 } {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    pub fn drop_stream(&self) {
        // SAFETY: `self.file` holds an open ALSA PCM fd and `DROP` takes no pointer argument.
        unsafe {
            let _ = libc::ioctl(self.file.as_raw_fd(), SNDRV_PCM_IOCTL_DROP as _);
        }
    }

    pub fn delay_frames(&self) -> Option<isize> {
        let mut delay: libc::c_long = 0;
        // SAFETY: `self.file` holds an open ALSA PCM fd and `&mut delay` is a valid `c_long` out-param.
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
            // SAFETY: `written_frames < total_frames` guarantees `written_frames * ch < samples.len()`,
            // and `rem * ch` samples remain readable from `ptr` for the duration of the ioctl.
            let ptr = unsafe { samples.as_ptr().add(written_frames * ch) as *mut c_void };
            let rem = total_frames - written_frames;
            let mut xfer = SndXferi {
                result: 0,
                buf: ptr,
                frames: rem as libc::c_ulong,
            };
            // SAFETY: `self.file` is an open ALSA playback PCM fd, `xfer` matches `<sound/asound.h>`,
            // and `WRITEI_FRAMES` only reads `rem` frames (`rem * ch` `i16`s) from `xfer.buf`.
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
                    return Err(io::Error::from_raw_os_error(neg_clong_to_errno(
                        xfer.result,
                    )));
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
            // SAFETY: `read_frames < total_frames` guarantees `read_frames * ch < samples.len()`,
            // and `rem * ch` mutable `i16` elements remain writable from `ptr` for the ioctl.
            let ptr = unsafe { samples.as_mut_ptr().add(read_frames * ch) as *mut c_void };
            let rem = total_frames - read_frames;
            let mut xfer = SndXferi {
                result: 0,
                buf: ptr,
                frames: rem as libc::c_ulong,
            };
            // SAFETY: `self.file` is an open ALSA capture PCM fd, `xfer` matches `<sound/asound.h>`,
            // and `READI_FRAMES` writes at most `rem` frames (`rem * ch` `i16`s) into `xfer.buf`.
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
                    return Err(io::Error::from_raw_os_error(neg_clong_to_errno(
                        xfer.result,
                    )));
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
