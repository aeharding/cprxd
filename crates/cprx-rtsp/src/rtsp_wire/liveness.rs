// SPDX-License-Identifier: GPL-3.0-or-later
//! Session termination latch (`SessionStopSignal`), multi-channel liveness tracker
//! (`SessionLiveness`), and IPv4-mapped IPv6 address normalization.

pub use cprx_os::socket::normalize_ip;
use cprx_os::wake::WakeNotifier;
use std::os::unix::io::RawFd;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::{Duration, Instant};

/// First-writer-wins session termination reason shared across RTSP, Reverse Event, TimeSync,
/// and external IPC disconnect threads (strictly 8-bit atomic — zero 64-bit atomics on ARMv7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StopReason {
    None = 0,
    IpcDisconnect = 1,
    SessionReplaced = 2,
    TimesyncTimeout = 3,
    EventAcceptTimeout = 4,
    EventAcceptError = 5,
    EventWriteError = 6,
    EventReadTimeout = 7,
    EventReadError = 8,
    EventEof = 9,
    DaemonShutdown = 10,
}

impl StopReason {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::IpcDisconnect,
            2 => Self::SessionReplaced,
            3 => Self::TimesyncTimeout,
            4 => Self::EventAcceptTimeout,
            5 => Self::EventAcceptError,
            6 => Self::EventWriteError,
            7 => Self::EventReadTimeout,
            8 => Self::EventReadError,
            9 => Self::EventEof,
            10 => Self::DaemonShutdown,
            _ => Self::None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "stopped",
            Self::IpcDisconnect => "ipc_disconnect",
            Self::SessionReplaced => "session_replaced",
            Self::TimesyncTimeout => "timesync_timeout",
            Self::EventAcceptTimeout => "event_accept_timeout",
            Self::EventAcceptError => "event_accept_error",
            Self::EventWriteError => "event_write_error",
            Self::EventReadTimeout => "event_read_timeout",
            Self::EventReadError => "event_read_error",
            Self::EventEof => "event_eof",
            Self::DaemonShutdown => "daemon_shutdown",
        }
    }
}

/// Lock-free stop flag + first-writer-wins root-cause latch + immediate `poll(2)` wake handle
/// (`eventfd` on Linux, self-pipe on other Unix) for a single RTSP session.
pub struct SessionStopSignal {
    stopped: AtomicBool,
    reason: AtomicU8,
    woken: AtomicBool,
    wake: Option<WakeNotifier>,
}

impl Default for SessionStopSignal {
    fn default() -> Self {
        Self::new()
    }
}

impl SessionStopSignal {
    pub fn new() -> Self {
        Self {
            stopped: AtomicBool::new(false),
            reason: AtomicU8::new(StopReason::None as u8),
            woken: AtomicBool::new(false),
            wake: WakeNotifier::new().ok(),
        }
    }

    pub fn trigger(&self, reason: StopReason) {
        if reason != StopReason::None {
            let _ = self.reason.compare_exchange(
                StopReason::None as u8,
                reason as u8,
                Ordering::SeqCst,
                Ordering::SeqCst,
            );
        }
        self.stopped.store(true, Ordering::SeqCst);
        if !self.woken.swap(true, Ordering::AcqRel)
            && let Some(ref wake) = self.wake
        {
            wake.signal();
        }
    }

    pub fn wake_fd(&self) -> Option<RawFd> {
        self.wake.as_ref().map(WakeNotifier::read_raw_fd)
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Relaxed)
    }

    pub fn reason(&self) -> StopReason {
        StopReason::from_u8(self.reason.load(Ordering::Acquire))
    }
}

struct SessionLivenessInner {
    started_at: Instant,
    last_rtsp: Instant,
    last_keepalive: Option<Instant>,
    last_timesync: Option<Instant>,
    last_screen: Option<Instant>,
    last_event: Option<Instant>,
    rtsp_rx: u32,
    keepalive_rx: u32,
    timesync_rx: u32,
    last_ts_rtt_us: Option<u32>,
    win_ts_rtt_sum_us: u64,
    win_ts_rtt_max_us: u32,
    win_ts_rtt_count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionLivenessSnapshot {
    pub uptime_ms: u64,
    pub rtsp_idle_ms: u64,
    pub kplv_idle_ms: Option<u64>,
    pub ts_idle_ms: Option<u64>,
    pub screen_idle_ms: Option<u64>,
    pub event_idle_ms: Option<u64>,
    pub rtsp_rx: u32,
    pub keepalive_rx: u32,
    pub timesync_rx: u32,
    pub ts_rtt_us: Option<u32>,
}

/// Multi-channel liveness tracker shared across RTSP Control, `keepAlivePort` UDP (`carplay-kplv`),
/// RTCP TimeSync UDP, Screen Video TCP, and Reverse Event TCP.
pub struct SessionLiveness {
    inner: Mutex<SessionLivenessInner>,
}

impl SessionLiveness {
    pub fn new(now: Instant) -> Self {
        Self {
            inner: Mutex::new(SessionLivenessInner {
                started_at: now,
                last_rtsp: now,
                last_keepalive: None,
                last_timesync: None,
                last_screen: None,
                last_event: None,
                rtsp_rx: 0,
                keepalive_rx: 0,
                timesync_rx: 0,
                last_ts_rtt_us: None,
                win_ts_rtt_sum_us: 0,
                win_ts_rtt_max_us: 0,
                win_ts_rtt_count: 0,
            }),
        }
    }

    pub fn record_rtsp(&self, now: Instant) {
        if let Ok(mut g) = self.inner.lock() {
            g.last_rtsp = now;
            g.rtsp_rx = g.rtsp_rx.saturating_add(1);
        }
    }

    pub fn record_keepalive(&self, now: Instant) {
        if let Ok(mut g) = self.inner.lock() {
            g.last_keepalive = Some(now);
            g.keepalive_rx = g.keepalive_rx.saturating_add(1);
        }
    }

    pub fn record_timesync(&self, now: Instant) {
        if let Ok(mut g) = self.inner.lock() {
            g.last_timesync = Some(now);
            g.timesync_rx = g.timesync_rx.saturating_add(1);
        }
    }

    /// Records a measured RTCP TimeSync round-trip time sample (in microseconds) for
    /// `SCREEN_CADENCE` and `SESSION_LIVENESS` latency telemetry.
    pub fn record_timesync_rtt_us(&self, rtt_us: u32) {
        if let Ok(mut g) = self.inner.lock() {
            g.last_ts_rtt_us = Some(rtt_us);
            g.win_ts_rtt_sum_us = g.win_ts_rtt_sum_us.saturating_add(u64::from(rtt_us));
            g.win_ts_rtt_max_us = g.win_ts_rtt_max_us.max(rtt_us);
            g.win_ts_rtt_count = g.win_ts_rtt_count.saturating_add(1);
        }
    }

    /// Drains the accumulated TimeSync RTT window as `(avg_us, max_us)` and resets the window.
    pub fn take_timesync_rtt_window(&self) -> Option<(u32, u32)> {
        let mut g = self.inner.lock().ok()?;
        if g.win_ts_rtt_count == 0 {
            return None;
        }
        let avg =
            (g.win_ts_rtt_sum_us / u64::from(g.win_ts_rtt_count)).min(u64::from(u32::MAX)) as u32;
        let max = g.win_ts_rtt_max_us;
        g.win_ts_rtt_sum_us = 0;
        g.win_ts_rtt_max_us = 0;
        g.win_ts_rtt_count = 0;
        Some((avg, max))
    }

    pub fn record_screen(&self, now: Instant) {
        if let Ok(mut g) = self.inner.lock() {
            g.last_screen = Some(now);
        }
    }

    pub fn record_event_ack(&self, now: Instant) {
        if let Ok(mut g) = self.inner.lock() {
            g.last_event = Some(now);
        }
    }

    /// Elapsed time since the most recent inbound RTSP Control request alone.
    pub fn rtsp_idle(&self, now: Instant) -> Duration {
        self.inner
            .lock()
            .map(|g| now.saturating_duration_since(g.last_rtsp))
            .unwrap_or(Duration::ZERO)
    }

    /// Elapsed time since the most recent activity on ANY live session channel
    /// (RTSP Control, `keepAlivePort`, TimeSync, Screen TCP, or Event TCP ACK).
    pub fn idle_since_any(&self, now: Instant) -> Duration {
        let Ok(g) = self.inner.lock() else {
            return Duration::ZERO;
        };
        let mut latest = g.last_rtsp;
        for opt in [
            g.last_keepalive,
            g.last_timesync,
            g.last_screen,
            g.last_event,
        ] {
            if let Some(t) = opt
                && t > latest
            {
                latest = t;
            }
        }
        now.saturating_duration_since(latest)
    }

    /// Returns `true` if any non-TimeSync channel (RTSP Control, `keepAlivePort`, Screen TCP,
    /// or Reverse Event ACK) observed peer activity within `max_age`.
    pub fn is_other_channel_fresh(&self, now: Instant, max_age: Duration) -> bool {
        let Ok(g) = self.inner.lock() else {
            return false;
        };
        if now.saturating_duration_since(g.last_rtsp) < max_age {
            return true;
        }
        for opt in [g.last_keepalive, g.last_screen, g.last_event] {
            if let Some(t) = opt
                && now.saturating_duration_since(t) < max_age
            {
                return true;
            }
        }
        false
    }

    pub fn snapshot(&self, now: Instant) -> SessionLivenessSnapshot {
        let g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let ms = |t: Instant| now.saturating_duration_since(t).as_millis() as u64;
        SessionLivenessSnapshot {
            uptime_ms: ms(g.started_at),
            rtsp_idle_ms: ms(g.last_rtsp),
            kplv_idle_ms: g.last_keepalive.map(ms),
            ts_idle_ms: g.last_timesync.map(ms),
            screen_idle_ms: g.last_screen.map(ms),
            event_idle_ms: g.last_event.map(ms),
            rtsp_rx: g.rtsp_rx,
            keepalive_rx: g.keepalive_rx,
            timesync_rx: g.timesync_rx,
            ts_rtt_us: g.last_ts_rtt_us,
        }
    }
}
