// SPDX-License-Identifier: GPL-3.0-or-later
//! Always-on monotonic `LIFE` lifecycle logging and column-0 `BOOT_STAGE` markers
//! (`docs/GREENLIGHT_IPC_ABI.md` §8).

use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};

static VERBOSE: AtomicBool = AtomicBool::new(false);

pub fn set_verbose(enabled: bool) {
    VERBOSE.store(enabled, Ordering::Relaxed);
}

pub fn is_verbose() -> bool {
    VERBOSE.load(Ordering::Relaxed)
}

/// Returns current `CLOCK_MONOTONIC` uptime in nanoseconds.
pub fn mono_ns() -> u64 {
    #[cfg(unix)]
    unsafe {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        if libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) == 0 && ts.tv_sec >= 0 {
            return (ts.tv_sec as u64)
                .saturating_mul(1_000_000_000)
                .saturating_add(ts.tv_nsec.max(0) as u64);
        }
    }
    0
}

pub fn mono_us() -> u64 {
    mono_ns() / 1_000
}

pub fn mono_ms() -> u64 {
    mono_ns() / 1_000_000
}

/// Emits an always-on `[<mono_s:9.3>s LIFE  cprxd]` event line to stderr.
pub fn log_life(event: &str, detail: &str) {
    let us = mono_us();
    let secs = us / 1_000_000;
    let ms = (us % 1_000_000) / 1_000;
    let mut err = std::io::stderr().lock();
    if detail.is_empty() {
        let _ = writeln!(err, "[{secs:5}.{ms:03}s LIFE  cprxd] {event}");
    } else {
        let _ = writeln!(err, "[{secs:5}.{ms:03}s LIFE  cprxd] {event}: {detail}");
    }
}

/// Emits a verbose diagnostic line to stderr (suppressed when `GL_VERBOSE=0`).
pub fn log_info(msg: &str) {
    if !is_verbose() {
        return;
    }
    let us = mono_us();
    let secs = us / 1_000_000;
    let ms = (us % 1_000_000) / 1_000;
    let mut err = std::io::stderr().lock();
    let _ = writeln!(err, "[{secs:5}.{ms:03}s INFO  cprxd] {msg}");
}

/// Emits an error line to stderr (always visible).
pub fn log_error(msg: &str) {
    let us = mono_us();
    let secs = us / 1_000_000;
    let ms = (us % 1_000_000) / 1_000;
    let mut err = std::io::stderr().lock();
    let _ = writeln!(err, "[{secs:5}.{ms:03}s ERROR cprxd] {msg}");
}

/// Emits an unprefixed column-0 `BOOT_STAGE` marker for waterfall boot profiling.
pub fn emit_boot_stage(stage: &str, detail: Option<&str>) {
    let ts_us = mono_us();
    let mut err = std::io::stderr().lock();
    match detail {
        Some(d) if !d.is_empty() => {
            let _ = writeln!(err, "BOOT_STAGE stage={stage} ts_us={ts_us} detail={d}");
        }
        _ => {
            let _ = writeln!(err, "BOOT_STAGE stage={stage} ts_us={ts_us}");
        }
    }
}

#[macro_export]
macro_rules! cprx_life {
    ($event:expr) => {
        $crate::log::log_life($event, "")
    };
    ($event:expr, $($arg:tt)*) => {
        $crate::log::log_life($event, &format!($($arg)*))
    };
}

#[macro_export]
macro_rules! cprx_info {
    ($($arg:tt)*) => {
        if $crate::log::is_verbose() {
            $crate::log::log_info(&format!($($arg)*));
        }
    };
}

#[macro_export]
macro_rules! cprx_err {
    ($($arg:tt)*) => {
        $crate::log::log_error(&format!($($arg)*))
    };
}
