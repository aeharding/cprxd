// SPDX-License-Identifier: GPL-3.0-or-later
//! Always-on monotonic `LIFE` lifecycle logging, column-0 `BOOT_STAGE` markers, and bounded
//! ~64 KiB in-memory ring flight recorder (`docs/IPC_V1.md` §8).

use std::collections::VecDeque;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock};

pub const FLIGHT_RECORDER_MAX_BYTES: usize = 64 * 1024;
pub const FLIGHT_LINE_MAX_BYTES: usize = 1024;
/// Guarantees serialized `DiagDump` NDJSON line stays safely below `MAX_IPC_LINE_BYTES` (16 KiB)
/// even with JSON string escaping overhead.
pub const DIAG_EVENT_MAX_PAYLOAD_BYTES: usize = 10 * 1024;

static VERBOSE: AtomicBool = AtomicBool::new(false);
static ERR_COUNT: AtomicU32 = AtomicU32::new(0);
static COEX_WATCHDOG_COUNT: AtomicU32 = AtomicU32::new(0);
static SESSIONS_CONNECTED_COUNT: AtomicU32 = AtomicU32::new(0);

#[derive(Default)]
pub struct FlightRing {
    lines: VecDeque<String>,
    total_bytes: usize,
    max_bytes: usize,
}

impl FlightRing {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            lines: VecDeque::new(),
            total_bytes: 0,
            max_bytes: max_bytes.max(128),
        }
    }

    pub fn push(&mut self, mut line: String) {
        if line.len() > FLIGHT_LINE_MAX_BYTES {
            let mut end = FLIGHT_LINE_MAX_BYTES;
            while end > 0 && !line.is_char_boundary(end) {
                end -= 1;
            }
            line.truncate(end);
        }
        let line_len = line.len();
        while self.total_bytes.saturating_add(line_len) > self.max_bytes
            && let Some(old) = self.lines.pop_front()
        {
            self.total_bytes = self.total_bytes.saturating_sub(old.len());
        }
        self.total_bytes = self.total_bytes.saturating_add(line_len);
        self.lines.push_back(line);
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    pub fn all_lines(&self) -> Vec<String> {
        self.lines.iter().cloned().collect()
    }

    /// Returns `(tail_lines, truncated)` bounded to `max_payload_bytes` (newest lines preserved).
    pub fn tail_bounded(&self, max_payload_bytes: usize) -> (Vec<String>, bool) {
        let mut acc = 0usize;
        let mut rev = Vec::new();
        for line in self.lines.iter().rev() {
            // Budget raw length + per-line JSON quote/comma overhead (~4 bytes)
            let cost = line.len().saturating_add(4);
            if acc.saturating_add(cost) > max_payload_bytes && !rev.is_empty() {
                rev.reverse();
                return (rev, true);
            }
            acc = acc.saturating_add(cost);
            rev.push(line.clone());
        }
        rev.reverse();
        (rev, false)
    }
}

fn flight_ring() -> &'static Mutex<FlightRing> {
    static RING: OnceLock<Mutex<FlightRing>> = OnceLock::new();
    RING.get_or_init(|| Mutex::new(FlightRing::new(FLIGHT_RECORDER_MAX_BYTES)))
}

fn record_ring_line(line: String) {
    if let Ok(mut g) = flight_ring().lock() {
        g.push(line);
    }
}

pub fn set_verbose(enabled: bool) {
    VERBOSE.store(enabled, Ordering::Relaxed);
}

pub fn is_verbose() -> bool {
    VERBOSE.load(Ordering::Relaxed)
}

pub fn inc_coex_watchdog() {
    COEX_WATCHDOG_COUNT.fetch_add(1, Ordering::Relaxed);
}

pub fn inc_sessions_connected() {
    SESSIONS_CONNECTED_COUNT.fetch_add(1, Ordering::Relaxed);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiagSnapshot {
    pub uptime_ms: u64,
    pub errors: u32,
    pub audio_trims: u32,
    pub alsa_xruns: u32,
    pub coex_watchdogs: u32,
    pub sessions_connected: u32,
    pub ring_bytes: u32,
    pub truncated: bool,
    pub lines: Vec<String>,
}

/// Captures a bounded flight-recorder snapshot suitable for `ContinuityEvent::DiagDump`.
pub fn snapshot_diag(live_audio_trims: u32, live_alsa_xruns: u32) -> DiagSnapshot {
    let (ring_bytes, lines, truncated) = match flight_ring().lock() {
        Ok(g) => {
            let (tail, trunc) = g.tail_bounded(DIAG_EVENT_MAX_PAYLOAD_BYTES);
            (g.total_bytes() as u32, tail, trunc)
        }
        Err(p) => {
            let g = p.into_inner();
            let (tail, trunc) = g.tail_bounded(DIAG_EVENT_MAX_PAYLOAD_BYTES);
            (g.total_bytes() as u32, tail, trunc)
        }
    };
    DiagSnapshot {
        uptime_ms: mono_ms(),
        errors: ERR_COUNT.load(Ordering::Relaxed),
        audio_trims: live_audio_trims,
        alsa_xruns: live_alsa_xruns,
        coex_watchdogs: COEX_WATCHDOG_COUNT.load(Ordering::Relaxed),
        sessions_connected: SESSIONS_CONNECTED_COUNT.load(Ordering::Relaxed),
        ring_bytes,
        truncated,
        lines,
    }
}

/// Dumps the full bounded ~64 KiB flight recorder ring + counters to stderr (never holds
/// the ring mutex while performing I/O).
pub fn dump_flight_recorder_to_stderr(live_audio_trims: u32, live_alsa_xruns: u32) {
    let (ring_bytes, lines) = match flight_ring().lock() {
        Ok(g) => (g.total_bytes(), g.all_lines()),
        Err(p) => {
            let g = p.into_inner();
            (g.total_bytes(), g.all_lines())
        }
    };
    let uptime_ms = mono_ms();
    let errors = ERR_COUNT.load(Ordering::Relaxed);
    let trims = live_audio_trims;
    let xruns = live_alsa_xruns;
    let watchdogs = COEX_WATCHDOG_COUNT.load(Ordering::Relaxed);
    let sessions = SESSIONS_CONNECTED_COUNT.load(Ordering::Relaxed);

    let mut err = std::io::stderr().lock();
    let _ = writeln!(
        err,
        "=== CPRXD FLIGHT RECORDER DUMP uptime_ms={uptime_ms} ring_bytes={ring_bytes} lines={} errors={errors} audio_trims={trims} alsa_xruns={xruns} coex_watchdogs={watchdogs} sessions={sessions} ===",
        lines.len()
    );
    for line in &lines {
        let _ = writeln!(err, "  {line}");
    }
    let _ = writeln!(err, "=== END CPRXD FLIGHT RECORDER DUMP ===");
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

/// Emits an always-on `[<mono_s:9.3>s LIFE  cprxd]` event line to stderr and records it in
/// the bounded 64 KiB flight recorder ring.
pub fn log_life(event: &str, detail: &str) {
    let us = mono_us();
    let secs = us / 1_000_000;
    let ms = (us % 1_000_000) / 1_000;
    let formatted = if detail.is_empty() {
        format!("[{secs:5}.{ms:03}s LIFE  cprxd] {event}")
    } else {
        format!("[{secs:5}.{ms:03}s LIFE  cprxd] {event}: {detail}")
    };
    {
        let mut err = std::io::stderr().lock();
        let _ = writeln!(err, "{formatted}");
    }
    record_ring_line(formatted);
}

/// Emits a verbose diagnostic line to stderr (suppressed when `CPRX_VERBOSE=0`).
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

/// Emits an error line to stderr (always visible), increments `ERR_COUNT`, and records it in
/// the bounded 64 KiB flight recorder ring.
pub fn log_error(msg: &str) {
    ERR_COUNT.fetch_add(1, Ordering::Relaxed);
    let us = mono_us();
    let secs = us / 1_000_000;
    let ms = (us % 1_000_000) / 1_000;
    let formatted = format!("[{secs:5}.{ms:03}s ERROR cprxd] {msg}");
    {
        let mut err = std::io::stderr().lock();
        let _ = writeln!(err, "{formatted}");
    }
    record_ring_line(formatted);
}

/// Emits an unprefixed column-0 `BOOT_STAGE` marker for waterfall boot profiling and records
/// it in the bounded 64 KiB flight recorder ring.
pub fn emit_boot_stage(stage: &str, detail: Option<&str>) {
    let ts_us = mono_us();
    let formatted = match detail {
        Some(d) if !d.is_empty() => format!("BOOT_STAGE stage={stage} ts_us={ts_us} detail={d}"),
        _ => format!("BOOT_STAGE stage={stage} ts_us={ts_us}"),
    };
    {
        let mut err = std::io::stderr().lock();
        let _ = writeln!(err, "{formatted}");
    }
    record_ring_line(formatted);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flight_ring_enforces_64kib_cap_and_evicts_oldest_fifo() {
        let mut ring = FlightRing::new(FLIGHT_RECORDER_MAX_BYTES);
        for i in 0..1000u32 {
            ring.push(format!(
                "BOOT_STAGE stage=test_{i:04} ts_us={} detail=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                i * 1000
            ));
            assert!(
                ring.total_bytes() <= FLIGHT_RECORDER_MAX_BYTES,
                "ring exceeded 64 KiB cap: {}",
                ring.total_bytes()
            );
        }
        let all = ring.all_lines();
        assert!(!all.is_empty());
        assert!(all.last().unwrap().contains("stage=test_0999"));
        assert!(!all.first().unwrap().contains("stage=test_0000"));

        let (tail, truncated) = ring.tail_bounded(DIAG_EVENT_MAX_PAYLOAD_BYTES);
        assert!(truncated);
        assert!(tail.last().unwrap().contains("stage=test_0999"));
        let raw_bytes: usize = tail.iter().map(|s| s.len() + 4).sum();
        assert!(raw_bytes <= DIAG_EVENT_MAX_PAYLOAD_BYTES);
    }
}
