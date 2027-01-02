// SPDX-License-Identifier: GPL-3.0-or-later
//! Monotonic clock helpers (`CLOCK_MONOTONIC`).

/// Returns current `CLOCK_MONOTONIC` uptime in nanoseconds.
#[inline]
pub fn mono_ns() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `&mut ts` is a valid writable `libc::timespec` pointer for POSIX `clock_gettime`.
    let rc = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if rc == 0 && ts.tv_sec >= 0 {
        return (ts.tv_sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec.max(0) as u64);
    }
    0
}

/// Returns current `CLOCK_MONOTONIC` uptime in microseconds.
#[inline]
pub fn mono_us() -> u64 {
    mono_ns() / 1_000
}

/// Returns current `CLOCK_MONOTONIC` uptime in milliseconds.
#[inline]
pub fn mono_ms() -> u64 {
    mono_ns() / 1_000_000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn monotonic_clock_is_non_decreasing() {
        let a = mono_ns();
        let b = mono_ns();
        assert!(b >= a);
        assert!(mono_us() <= mono_ns() / 1_000 + 1_000);
        assert!(mono_ms() <= mono_us() / 1_000 + 10);
    }
}
