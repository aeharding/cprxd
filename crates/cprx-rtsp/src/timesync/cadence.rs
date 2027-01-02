// SPDX-License-Identifier: GPL-3.0-or-later
//! Adaptive RTCP TimeSync probe cadence, lock-free radio keep-awake boost handle, and liveness
//! watchdog state machines.

use cprx_os::wake::WakeNotifier;
use std::os::unix::io::RawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};

pub(super) const TIMESYNC_STALL_WARN_MS: u64 = 12_000;
pub(super) const TIMESYNC_TIMEOUT_MS: u64 = 30_000;
pub(super) const TIMESYNC_OTHER_CHANNEL_FRESH_MS: u64 = 25_000;

const TIMESYNC_STARTUP_WINDOW_MS: u32 = 4_000;
const TIMESYNC_LOCK_BURST_PROBES: u8 = 5;
const TIMESYNC_LOCK_BURST_MS: u32 = 40;
const TIMESYNC_BOOST_DURATION_MS: u32 = 3_000;
const TIMESYNC_SPEECH_MS: u32 = 120;
const TIMESYNC_STALLED_MS: u32 = 2_000;

pub const TIMESYNC_DEFAULT_STARTUP_MS: u32 = 80;
pub const TIMESYNC_DEFAULT_BOOST_MS: u32 = 80;
pub const TIMESYNC_DEFAULT_ACTIVE_SCREEN_MS: u32 = 120;
pub const TIMESYNC_DEFAULT_STEADY_MS: u32 = 500;
/// Backoff floor when 1 consecutive outbound `0xD2` TimeSync probe is still unacknowledged.
pub(super) const TIMESYNC_UNACKED_BACKOFF_1_MS: u32 = 250;
/// Backoff floor when `>= 2` consecutive outbound `0xD2` TimeSync probes are unacknowledged,
/// preventing `AC_VO` probes from piling up in AP power-save queues during 2–4 s peer pauses.
pub(super) const TIMESYNC_UNACKED_BACKOFF_MAX_MS: u32 = 500;

/// Adaptive RTCP TimeSync cadence configuration keeping wireless peer STAs awake across
/// session bring-up, active Controller screen ownership, interactive touch/knob input,
/// and duplex voice/speech transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeSyncConfig {
    pub startup_interval_ms: u32,
    pub boost_interval_ms: u32,
    pub active_screen_interval_ms: u32,
    pub steady_interval_ms: u32,
}

impl Default for TimeSyncConfig {
    fn default() -> Self {
        Self {
            startup_interval_ms: TIMESYNC_DEFAULT_STARTUP_MS,
            boost_interval_ms: TIMESYNC_DEFAULT_BOOST_MS,
            active_screen_interval_ms: TIMESYNC_DEFAULT_ACTIVE_SCREEN_MS,
            steady_interval_ms: TIMESYNC_DEFAULT_STEADY_MS,
        }
    }
}

impl TimeSyncConfig {
    pub const fn sanitized(self) -> Self {
        Self {
            startup_interval_ms: clamp_u32(self.startup_interval_ms, 40, 1_000),
            boost_interval_ms: clamp_u32(self.boost_interval_ms, 40, 1_000),
            active_screen_interval_ms: clamp_u32(self.active_screen_interval_ms, 40, 1_000),
            steady_interval_ms: clamp_u32(self.steady_interval_ms, 100, 2_000),
        }
    }

    pub const fn boost_duration(self) -> Duration {
        Duration::from_millis(TIMESYNC_BOOST_DURATION_MS as u64)
    }

    pub fn format_summary(self) -> String {
        let c = self.sanitized();
        format!(
            "burst={}x{}ms startup={}ms/{}ms boost={}ms/{}ms screen={}ms speech={}ms steady={}ms stalled={}ms",
            TIMESYNC_LOCK_BURST_PROBES,
            TIMESYNC_LOCK_BURST_MS,
            c.startup_interval_ms,
            TIMESYNC_STARTUP_WINDOW_MS,
            c.boost_interval_ms,
            TIMESYNC_BOOST_DURATION_MS,
            c.active_screen_interval_ms,
            TIMESYNC_SPEECH_MS,
            c.steady_interval_ms,
            TIMESYNC_STALLED_MS,
        )
    }
}

/// Active wireless radio keep-awake demand sampled from [`TimeSyncBoostHandle`] on each tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeSyncKeepAwake {
    /// Neither screen nor speech is active and no temporary boost is armed (`steady_interval_ms`).
    Idle,
    /// `MainScreen` is actively owned by the Controller (`active_screen_interval_ms`).
    ActiveScreen,
    /// Duplex speech or telephony is active (`speech_interval_ms`).
    Speech,
    /// Both `MainScreen` and duplex speech are active (`min(active_screen, speech)`).
    ActiveScreenAndSpeech,
    /// Bounded high-frequency burst (screen open, touch/knob input, speech start; `boost_interval_ms`).
    Boosted,
}

#[inline]
const fn clamp_u32(v: u32, lo: u32, hi: u32) -> u32 {
    if v < lo {
        lo
    } else if v > hi {
        hi
    } else {
        v
    }
}

struct TimeSyncBoostInner {
    epoch: Instant,
    /// Monotonic boost expiry in ms since `epoch` (`0` = inactive; strictly 32-bit atomic for ARMv7).
    boost_until_ms: AtomicU32,
    screen_active: AtomicBool,
    speech_active: AtomicBool,
    wake: Option<WakeNotifier>,
}

/// Lock-free handle shared between RTSP `SETUP`/`MODES_CHANGED`, HID input, and `cprx-timesync`
/// to trigger bounded radio keep-awake bursts, active-screen pacing, and duplex speech pacing
/// (strictly 32-bit + bool atomics).
#[derive(Clone)]
pub struct TimeSyncBoostHandle {
    inner: Arc<TimeSyncBoostInner>,
}

impl TimeSyncBoostHandle {
    pub fn new() -> Self {
        Self::new_at(Instant::now())
    }

    pub fn new_at(epoch: Instant) -> Self {
        Self {
            inner: Arc::new(TimeSyncBoostInner {
                epoch,
                boost_until_ms: AtomicU32::new(0),
                screen_active: AtomicBool::new(false),
                speech_active: AtomicBool::new(false),
                wake: WakeNotifier::new().ok(),
            }),
        }
    }

    pub fn boost_for(&self, dur: Duration) {
        self.boost_for_at(Instant::now(), dur);
    }

    pub fn boost_for_at(&self, now: Instant, dur: Duration) {
        if dur.is_zero() {
            return;
        }
        let now_ms = now
            .saturating_duration_since(self.inner.epoch)
            .as_millis()
            .min(u128::from(u32::MAX)) as u32;
        let add_ms = dur.as_millis().min(u128::from(u32::MAX)) as u32;
        let target_ms = now_ms.saturating_add(add_ms.max(1)).max(1);
        let prev = self
            .inner
            .boost_until_ms
            .fetch_max(target_ms, Ordering::AcqRel);
        if prev <= now_ms.saturating_add(1)
            && let Some(ref wake) = self.inner.wake
        {
            wake.signal();
        }
    }

    pub fn is_boosted(&self, now: Instant) -> bool {
        let until_ms = self.inner.boost_until_ms.load(Ordering::Acquire);
        if until_ms == 0 {
            return false;
        }
        let now_ms = now
            .saturating_duration_since(self.inner.epoch)
            .as_millis()
            .min(u128::from(u32::MAX)) as u32;
        until_ms > now_ms
    }

    pub fn set_screen_active(&self, active: bool) {
        let prev = self.inner.screen_active.swap(active, Ordering::AcqRel);
        if !prev
            && active
            && let Some(ref wake) = self.inner.wake
        {
            wake.signal();
        }
    }

    pub fn is_screen_active(&self) -> bool {
        self.inner.screen_active.load(Ordering::Acquire)
    }

    pub fn set_speech_active(&self, active: bool) {
        let prev = self.inner.speech_active.swap(active, Ordering::AcqRel);
        if !prev
            && active
            && let Some(ref wake) = self.inner.wake
        {
            wake.signal();
        }
    }

    pub fn is_speech_active(&self) -> bool {
        self.inner.speech_active.load(Ordering::Acquire)
    }

    pub(super) fn wake_fd(&self) -> Option<RawFd> {
        self.inner.wake.as_ref().map(WakeNotifier::read_raw_fd)
    }

    pub(super) fn drain_wake(&self) {
        if let Some(ref wake) = self.inner.wake {
            wake.drain();
        }
    }

    /// Samples the effective keep-awake state at `now` for [`TimeSyncCadence`].
    pub fn keep_awake(&self, now: Instant) -> TimeSyncKeepAwake {
        if self.is_boosted(now) {
            return TimeSyncKeepAwake::Boosted;
        }
        match (self.is_screen_active(), self.is_speech_active()) {
            (true, true) => TimeSyncKeepAwake::ActiveScreenAndSpeech,
            (true, false) => TimeSyncKeepAwake::ActiveScreen,
            (false, true) => TimeSyncKeepAwake::Speech,
            (false, false) => TimeSyncKeepAwake::Idle,
        }
    }

    pub fn clear(&self) {
        self.inner.boost_until_ms.store(0, Ordering::Release);
        self.inner.screen_active.store(false, Ordering::Release);
        self.inner.speech_active.store(false, Ordering::Release);
    }
}

impl Default for TimeSyncBoostHandle {
    fn default() -> Self {
        Self::new()
    }
}

/// Deterministic RTCP TimeSync probe cadence state machine.
///
/// Tracks consecutive unacknowledged outbound `0xD2` probes (`unacked_probes`) so fast
/// `burst`/`startup`/`boost`/`speech` cadences back off cleanly (`250 ms` on 1 unacked, `500 ms`
/// on `>= 2` unacked) while a wireless peer is briefly in power-save or off-channel scan, and
/// resume full cadence immediately once a valid `0xD3` reply resets `unacked_probes` to `0`.
#[derive(Debug, Clone)]
pub struct TimeSyncCadence {
    cfg: TimeSyncConfig,
    started_at: Instant,
    probes_sent: u32,
    unacked_probes: u32,
    last_probe_at: Option<Instant>,
}

impl TimeSyncCadence {
    pub fn new(cfg: TimeSyncConfig, started_at: Instant) -> Self {
        Self {
            cfg: cfg.sanitized(),
            started_at,
            probes_sent: 0,
            unacked_probes: 0,
            last_probe_at: None,
        }
    }

    #[cfg(test)]
    pub(super) fn unacked_probes(&self) -> u32 {
        self.unacked_probes
    }

    fn in_startup(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.started_at)
            < Duration::from_millis(u64::from(TIMESYNC_STARTUP_WINDOW_MS))
    }

    pub fn current_interval(
        &self,
        now: Instant,
        keep_awake: TimeSyncKeepAwake,
        stalled: bool,
    ) -> Duration {
        if stalled {
            return Duration::from_millis(u64::from(TIMESYNC_STALLED_MS));
        }
        let base_ms = if self.probes_sent < u32::from(TIMESYNC_LOCK_BURST_PROBES) {
            TIMESYNC_LOCK_BURST_MS
        } else if self.in_startup(now) {
            if keep_awake == TimeSyncKeepAwake::Boosted {
                self.cfg.startup_interval_ms.min(self.cfg.boost_interval_ms)
            } else {
                self.cfg.startup_interval_ms
            }
        } else {
            match keep_awake {
                TimeSyncKeepAwake::Boosted => self.cfg.boost_interval_ms,
                TimeSyncKeepAwake::ActiveScreenAndSpeech => {
                    self.cfg.active_screen_interval_ms.min(TIMESYNC_SPEECH_MS)
                }
                TimeSyncKeepAwake::ActiveScreen => self.cfg.active_screen_interval_ms,
                TimeSyncKeepAwake::Speech => TIMESYNC_SPEECH_MS,
                TimeSyncKeepAwake::Idle => self.cfg.steady_interval_ms,
            }
        };
        let eff_ms = match self.unacked_probes {
            0 => base_ms,
            1 => base_ms.max(TIMESYNC_UNACKED_BACKOFF_1_MS),
            _ => base_ms.max(TIMESYNC_UNACKED_BACKOFF_MAX_MS),
        };
        Duration::from_millis(u64::from(eff_ms))
    }

    /// Returns `true` when the next `0xD2` TimeSync probe should be transmitted immediately
    /// (reacting immediately if a boost or valid reply shortens the active interval mid-wait).
    pub fn is_probe_due(&self, now: Instant, keep_awake: TimeSyncKeepAwake, stalled: bool) -> bool {
        self.next_probe_delay(now, keep_awake, stalled).is_zero()
    }

    /// Remaining duration until the next outbound `0xD2` TimeSync probe is due (`Duration::ZERO`
    /// when a probe is immediately due).
    pub fn next_probe_delay(
        &self,
        now: Instant,
        keep_awake: TimeSyncKeepAwake,
        stalled: bool,
    ) -> Duration {
        let Some(last) = self.last_probe_at else {
            return Duration::ZERO;
        };
        self.current_interval(now, keep_awake, stalled)
            .saturating_sub(now.saturating_duration_since(last))
    }

    pub fn on_probe_sent(&mut self, now: Instant) {
        self.probes_sent = self.probes_sent.saturating_add(1);
        self.unacked_probes = self.unacked_probes.saturating_add(1);
        self.last_probe_at = Some(now);
    }

    /// Resets the consecutive unacknowledged probe counter on receipt of a valid `0xD3` reply so
    /// active `burst`/`startup`/`boost`/`screen`/`speech` pacing resumes immediately.
    pub fn on_reply_received(&mut self) {
        self.unacked_probes = 0;
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeSyncAction {
    Healthy,
    StalledNow,
    RecoveredNow,
    Timeout,
}

/// Deterministic RTCP TimeSync liveness state machine.
/// Transient UDP TimeSync packet loss on 2.4 GHz combo radios emits a diagnostic stall notice
/// and relaxes probe cadence without tearing down the session while RTSP Control, `keepAlivePort`,
/// Screen TCP, or Reverse Event channels remain active.
#[derive(Debug, Clone)]
pub struct TimeSyncWatchdog {
    last_rx: Instant,
    stalled: bool,
}

impl TimeSyncWatchdog {
    pub fn new(now: Instant) -> Self {
        Self {
            last_rx: now,
            stalled: false,
        }
    }

    pub fn is_stalled(&self) -> bool {
        self.stalled
    }

    pub fn on_rx(&mut self, now: Instant) -> TimeSyncAction {
        self.last_rx = now;
        if self.stalled {
            self.stalled = false;
            TimeSyncAction::RecoveredNow
        } else {
            TimeSyncAction::Healthy
        }
    }

    pub fn poll(&mut self, now: Instant, other_channel_fresh: bool) -> TimeSyncAction {
        let silent = now.saturating_duration_since(self.last_rx);
        if !other_channel_fresh && silent >= Duration::from_millis(TIMESYNC_TIMEOUT_MS) {
            return TimeSyncAction::Timeout;
        }
        if !self.stalled && silent >= Duration::from_millis(TIMESYNC_STALL_WARN_MS) {
            self.stalled = true;
            return TimeSyncAction::StalledNow;
        }
        TimeSyncAction::Healthy
    }
}
