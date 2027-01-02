// SPDX-License-Identifier: GPL-3.0-or-later
//! Linux `/dev/i2c-*` `I2C_RDWR` ioctl transport and optional sysfs GPIO wake pulse for MFi 2.0C.

use crate::{CachedMfi, MfiBus, MfiError};
use std::fs::OpenOptions;
use std::io;
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::thread;
use std::time::Duration;

const I2C_RDWR: libc::c_ulong = 0x0707;
const I2C_M_RD: u16 = 0x0001;

const MAX_NACK_RETRIES: usize = 150;
const NACK_RETRY_SLEEP: Duration = Duration::from_millis(1);
const SELECT_TO_READ_DELAY: Duration = Duration::from_micros(500);
const READ_RESELECT_AFTER_NACKS: usize = 4;
const MAX_REG_SLEEP_BUDGET: Duration = Duration::from_millis(600);
const MAX_OPEN_INIT_ATTEMPTS: usize = 3;
const OPEN_RETRY_BACKOFFS: [Duration; 2] = [Duration::from_millis(50), Duration::from_millis(150)];

#[repr(C)]
struct I2cMsg {
    addr: u16,
    flags: u16,
    len: u16,
    buf: *mut u8,
}

#[repr(C)]
struct I2cRdwr {
    msgs: *mut I2cMsg,
    nmsgs: u32,
}

fn is_bus_busy_err(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::ResourceBusy
    ) || matches!(
        err.raw_os_error(),
        Some(code) if code == libc::EAGAIN || code == libc::EBUSY || code == libc::ETIMEDOUT
    )
}

fn retry_delay_for_err(err: &io::Error, busy_streak: &mut usize) -> Duration {
    if is_bus_busy_err(err) {
        *busy_streak = busy_streak.saturating_add(1);
        match *busy_streak {
            1..=2 => Duration::from_millis(2),
            3..=6 => Duration::from_millis(5),
            _ => Duration::from_millis(10),
        }
    } else {
        *busy_streak = 0;
        NACK_RETRY_SLEEP
    }
}

struct RetryBudget {
    attempts: usize,
    busy_streak: usize,
    slept: Duration,
}

impl RetryBudget {
    fn new() -> Self {
        Self {
            attempts: 0,
            busy_streak: 0,
            slept: Duration::ZERO,
        }
    }

    fn wait_after_error(&mut self, err: &io::Error) -> bool {
        let delay = retry_delay_for_err(err, &mut self.busy_streak);
        let remaining = MAX_REG_SLEEP_BUDGET.saturating_sub(self.slept);
        if self.attempts >= MAX_NACK_RETRIES || remaining.is_zero() {
            return false;
        }
        let sleep_for = delay.min(remaining);
        thread::sleep(sleep_for);
        self.slept = self.slept.saturating_add(sleep_for);
        true
    }
}

pub struct LinuxMfiI2c {
    file: std::fs::File,
    addr: u16,
}

impl LinuxMfiI2c {
    fn xfer_one(&self, flags: u16, buf: &mut [u8]) -> io::Result<()> {
        let mut msg = I2cMsg {
            addr: self.addr,
            flags,
            len: buf.len() as u16,
            buf: buf.as_mut_ptr(),
        };
        let mut rdwr = I2cRdwr {
            msgs: &mut msg,
            nmsgs: 1,
        };
        // SAFETY: `self.file` is an open Linux i2c-dev fd, `&mut rdwr` points to a valid
        // `i2c_rdwr_ioctl_data` whose single `i2c_msg` references the live `buf` slice of `len` bytes.
        let rc = unsafe { libc::ioctl(self.file.as_raw_fd(), I2C_RDWR as _, &mut rdwr) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    /// Pulses a board-configured Linux sysfs GPIO reset/wake line: LOW 30 ms -> HIGH 35 ms.
    pub fn wake_gpio_pulse(gpio: u32) -> Result<(), MfiError> {
        let base = format!("/sys/class/gpio/gpio{gpio}");
        if !Path::new(&base).exists()
            && let Err(e) = std::fs::write("/sys/class/gpio/export", format!("{gpio}\n"))
            && !matches!(e.raw_os_error(), Some(libc::EBUSY | libc::EEXIST))
        {
            return Err(MfiError::Io(format!("export gpio{gpio}: {e}")));
        }
        std::fs::write(format!("{base}/direction"), "out\n")
            .map_err(|e| MfiError::Io(format!("gpio{gpio} direction: {e}")))?;
        std::fs::write(format!("{base}/value"), "0\n")
            .map_err(|e| MfiError::Io(format!("gpio{gpio} value=0: {e}")))?;
        thread::sleep(Duration::from_millis(30));
        std::fs::write(format!("{base}/value"), "1\n")
            .map_err(|e| MfiError::Io(format!("gpio{gpio} value=1: {e}")))?;
        thread::sleep(Duration::from_millis(35));
        Ok(())
    }

    pub fn open(dev: &str, addr: u16) -> Result<Self, MfiError> {
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(dev)
            .map_err(|e| MfiError::Io(format!("open {dev}: {e}")))?;
        Ok(Self { file, addr })
    }

    /// Opens MFi 2.0C, optionally pulsing a board-configured reset GPIO first, and returns a
    /// boot-once in-RAM cached provider. Retries up to 3 times with a fresh wake pulse on
    /// transient boot/bus failures (zero extra delay when try #1 wins).
    pub fn open_cached(
        dev: &str,
        addr: u16,
        wake_gpio: Option<u32>,
    ) -> Result<CachedMfi<Self>, MfiError> {
        let mut last_err = MfiError::Io("MFi initialization failed".into());
        for attempt in 0..MAX_OPEN_INIT_ATTEMPTS {
            if attempt > 0 {
                let backoff = OPEN_RETRY_BACKOFFS
                    .get(attempt - 1)
                    .copied()
                    .unwrap_or(Duration::from_millis(150));
                thread::sleep(backoff);
            }
            if let Some(gpio) = wake_gpio
                && let Err(e) = Self::wake_gpio_pulse(gpio)
            {
                last_err = e;
                continue;
            }
            match Self::open(dev, addr).and_then(CachedMfi::init) {
                Ok(mfi) => return Ok(mfi),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }
}

impl MfiBus for LinuxMfiI2c {
    fn write_reg(&mut self, reg: u8, data: &[u8]) -> Result<(), MfiError> {
        let mut payload = Vec::with_capacity(1 + data.len());
        payload.push(reg);
        payload.extend_from_slice(data);

        let mut budget = RetryBudget::new();
        let last_err;
        loop {
            budget.attempts += 1;
            match self.xfer_one(0, &mut payload) {
                Ok(()) => return Ok(()),
                Err(e) => {
                    if !budget.wait_after_error(&e) {
                        last_err = e;
                        break;
                    }
                }
            }
        }

        Err(MfiError::Io(format!(
            "write reg 0x{reg:02x} failed after {} attempts ({} ms): {last_err}",
            budget.attempts,
            budget.slept.as_millis()
        )))
    }

    fn read_reg(&mut self, reg: u8, buf: &mut [u8]) -> Result<(), MfiError> {
        let mut need_select = true;
        let mut read_nacks_since_select: usize = 0;
        let mut budget = RetryBudget::new();
        let mut last_stage;
        let last_err;

        loop {
            budget.attempts += 1;
            if need_select {
                last_stage = "select";
                let mut reg_b = [reg];
                match self.xfer_one(0, &mut reg_b) {
                    Ok(()) => {
                        need_select = false;
                        read_nacks_since_select = 0;
                        // MFi 2.0C needs ~500 us turnaround after register select to ACK on try #1.
                        thread::sleep(SELECT_TO_READ_DELAY);
                    }
                    Err(e) => {
                        if !budget.wait_after_error(&e) {
                            last_err = e;
                            break;
                        }
                        continue;
                    }
                }
            }

            last_stage = "read";
            match self.xfer_one(I2C_M_RD, buf) {
                Ok(()) => return Ok(()),
                Err(e) => {
                    if is_bus_busy_err(&e) {
                        // On EAGAIN/EBUSY/ETIMEDOUT, re-select `reg` before retrying I2C_M_RD so
                        // CP 2.0C's register pointer is never stale.
                        need_select = true;
                    } else {
                        read_nacks_since_select += 1;
                        if read_nacks_since_select >= READ_RESELECT_AFTER_NACKS {
                            need_select = true;
                        }
                    }
                    if !budget.wait_after_error(&e) {
                        last_err = e;
                        break;
                    }
                }
            }
        }

        Err(MfiError::Io(format!(
            "{last_stage} reg 0x{reg:02x} failed after {} attempts ({} ms): {last_err}",
            budget.attempts,
            budget.slept.as_millis()
        )))
    }
}
