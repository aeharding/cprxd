// SPDX-License-Identifier: GPL-3.0-or-later
//! Apple RTCP TimeSync / NTP UDP client & responder (`docs/WIRE_SPEC.md` §12 & Vector 8).

use crate::rtsp_wire::{
    SessionLiveness, SessionStopSignal, StopReason, normalize_ip, set_socket_qos,
};
use std::io;
use std::net::{IpAddr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::os::unix::io::FromRawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

pub const PT_TIMESYNC_REQ: u8 = 0xD2;
pub const PT_TIMESYNC_RESP: u8 = 0xD3;
pub const TIMESYNC_PKT_LEN: usize = 32;
pub const TIMESYNC_STALL_WARN_MS: u64 = 12_000;
pub const TIMESYNC_TIMEOUT_MS: u64 = 30_000;
pub const TIMESYNC_OTHER_CHANNEL_FRESH_MS: u64 = 25_000;

pub const TIMESYNC_DEFAULT_STARTUP_WINDOW_MS: u32 = 4_000;
pub const TIMESYNC_DEFAULT_LOCK_BURST_PROBES: u8 = 5;
pub const TIMESYNC_DEFAULT_LOCK_BURST_MS: u32 = 40;
pub const TIMESYNC_DEFAULT_STARTUP_MS: u32 = 80;
pub const TIMESYNC_DEFAULT_BOOST_MS: u32 = 80;
pub const TIMESYNC_DEFAULT_BOOST_DURATION_MS: u32 = 3_000;
pub const TIMESYNC_DEFAULT_SPEECH_MS: u32 = 120;
pub const TIMESYNC_DEFAULT_STEADY_MS: u32 = 500;
pub const TIMESYNC_DEFAULT_STALLED_MS: u32 = 2_000;

/// Adaptive RTCP TimeSync cadence configuration keeping wireless peer STAs awake across
/// session bring-up, Screen stream open/reopen, and duplex voice/speech transitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeSyncConfig {
    pub startup_window_ms: u32,
    pub lock_burst_probes: u8,
    pub lock_burst_interval_ms: u32,
    pub startup_interval_ms: u32,
    pub boost_interval_ms: u32,
    pub boost_duration_ms: u32,
    pub speech_interval_ms: u32,
    pub steady_interval_ms: u32,
    pub stalled_interval_ms: u32,
}

impl Default for TimeSyncConfig {
    fn default() -> Self {
        Self {
            startup_window_ms: TIMESYNC_DEFAULT_STARTUP_WINDOW_MS,
            lock_burst_probes: TIMESYNC_DEFAULT_LOCK_BURST_PROBES,
            lock_burst_interval_ms: TIMESYNC_DEFAULT_LOCK_BURST_MS,
            startup_interval_ms: TIMESYNC_DEFAULT_STARTUP_MS,
            boost_interval_ms: TIMESYNC_DEFAULT_BOOST_MS,
            boost_duration_ms: TIMESYNC_DEFAULT_BOOST_DURATION_MS,
            speech_interval_ms: TIMESYNC_DEFAULT_SPEECH_MS,
            steady_interval_ms: TIMESYNC_DEFAULT_STEADY_MS,
            stalled_interval_ms: TIMESYNC_DEFAULT_STALLED_MS,
        }
    }
}

impl TimeSyncConfig {
    pub const fn sanitized(self) -> Self {
        Self {
            startup_window_ms: clamp_u32(self.startup_window_ms, 0, 15_000),
            lock_burst_probes: if self.lock_burst_probes > 10 {
                10
            } else {
                self.lock_burst_probes
            },
            lock_burst_interval_ms: clamp_u32(self.lock_burst_interval_ms, 20, 250),
            startup_interval_ms: clamp_u32(self.startup_interval_ms, 40, 1_000),
            boost_interval_ms: clamp_u32(self.boost_interval_ms, 40, 1_000),
            boost_duration_ms: clamp_u32(self.boost_duration_ms, 250, 15_000),
            speech_interval_ms: clamp_u32(self.speech_interval_ms, 40, 1_000),
            steady_interval_ms: clamp_u32(self.steady_interval_ms, 100, 2_000),
            stalled_interval_ms: clamp_u32(self.stalled_interval_ms, 500, 5_000),
        }
    }

    pub const fn boost_duration(self) -> Duration {
        Duration::from_millis(self.boost_duration_ms as u64)
    }

    pub fn format_summary(self) -> String {
        let c = self.sanitized();
        format!(
            "burst={}x{}ms startup={}ms/{}ms boost={}ms/{}ms speech={}ms steady={}ms stalled={}ms",
            c.lock_burst_probes,
            c.lock_burst_interval_ms,
            c.startup_interval_ms,
            c.startup_window_ms,
            c.boost_interval_ms,
            c.boost_duration_ms,
            c.speech_interval_ms,
            c.steady_interval_ms,
            c.stalled_interval_ms,
        )
    }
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
    speech_active: AtomicBool,
}

/// Lock-free handle shared between RTSP `SETUP`/`MODES_CHANGED` and `cprx-timesync` to trigger
/// bounded radio keep-awake bursts and duplex speech pacing (strictly 32-bit + bool atomics).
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
                speech_active: AtomicBool::new(false),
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
        self.inner
            .boost_until_ms
            .fetch_max(target_ms, Ordering::AcqRel);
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

    pub fn set_speech_active(&self, active: bool) {
        self.inner.speech_active.store(active, Ordering::Release);
    }

    pub fn is_speech_active(&self) -> bool {
        self.inner.speech_active.load(Ordering::Acquire)
    }

    pub fn clear(&self) {
        self.inner.boost_until_ms.store(0, Ordering::Release);
        self.inner.speech_active.store(false, Ordering::Release);
    }
}

impl Default for TimeSyncBoostHandle {
    fn default() -> Self {
        Self::new()
    }
}

/// Deterministic RTCP TimeSync probe cadence state machine.
#[derive(Debug, Clone)]
pub struct TimeSyncCadence {
    cfg: TimeSyncConfig,
    started_at: Instant,
    probes_sent: u32,
    last_probe_at: Option<Instant>,
}

impl TimeSyncCadence {
    pub fn new(cfg: TimeSyncConfig, started_at: Instant) -> Self {
        Self {
            cfg: cfg.sanitized(),
            started_at,
            probes_sent: 0,
            last_probe_at: None,
        }
    }

    fn in_startup(&self, now: Instant) -> bool {
        now.saturating_duration_since(self.started_at)
            < Duration::from_millis(u64::from(self.cfg.startup_window_ms))
    }

    pub fn current_interval(
        &self,
        now: Instant,
        boosted: bool,
        speech_active: bool,
        stalled: bool,
    ) -> Duration {
        if stalled {
            return Duration::from_millis(u64::from(self.cfg.stalled_interval_ms));
        }
        if self.probes_sent < u32::from(self.cfg.lock_burst_probes) {
            return Duration::from_millis(u64::from(self.cfg.lock_burst_interval_ms));
        }
        let in_startup = self.in_startup(now);
        let ms = if in_startup && boosted {
            self.cfg.startup_interval_ms.min(self.cfg.boost_interval_ms)
        } else if in_startup {
            self.cfg.startup_interval_ms
        } else if boosted {
            self.cfg.boost_interval_ms
        } else if speech_active {
            self.cfg.speech_interval_ms
        } else {
            self.cfg.steady_interval_ms
        };
        Duration::from_millis(u64::from(ms))
    }

    /// Returns `true` when the next `0xD2` TimeSync probe should be transmitted immediately
    /// (reacting immediately if a boost shortens the active interval mid-wait).
    pub fn is_probe_due(
        &self,
        now: Instant,
        boosted: bool,
        speech_active: bool,
        stalled: bool,
    ) -> bool {
        match self.last_probe_at {
            None => true,
            Some(last) => {
                now.saturating_duration_since(last)
                    >= self.current_interval(now, boosted, speech_active, stalled)
            }
        }
    }

    pub fn on_probe_sent(&mut self, now: Instant) {
        self.probes_sent = self.probes_sent.saturating_add(1);
        self.last_probe_at = Some(now);
    }

    /// Socket `recv_from` timeout sized so fast burst/startup/boost/speech schedules (`40–120 ms`)
    /// are never overshot (`25 ms` active vs `50 ms` steady/stalled).
    pub fn recv_timeout(
        &self,
        now: Instant,
        boosted: bool,
        speech_active: bool,
        stalled: bool,
    ) -> Duration {
        if !stalled
            && (self.probes_sent < u32::from(self.cfg.lock_burst_probes)
                || self.in_startup(now)
                || boosted
                || speech_active)
        {
            Duration::from_millis(25)
        } else {
            Duration::from_millis(50)
        }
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

    pub fn probe_interval(&self) -> Duration {
        if self.stalled {
            Duration::from_millis(2_000)
        } else {
            Duration::from_millis(1_000)
        }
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

/// Converts monotonic nanoseconds into 32.32 fixed-point NTP format.
#[inline]
pub fn mono_ns_to_ntp(ns: u64) -> u64 {
    let secs = ns / 1_000_000_000;
    let rem_ns = ns % 1_000_000_000;
    let frac = ((rem_ns as u128) << 32) / 1_000_000_000u128;
    (secs << 32) | (frac as u64)
}

#[inline]
pub fn ntp_to_ns(ntp: u64) -> u64 {
    let secs = ntp >> 32;
    let frac = ntp & 0xFFFF_FFFF;
    let rem_ns = ((frac as u128) * 1_000_000_000u128) >> 32;
    secs.saturating_mul(1_000_000_000)
        .saturating_add(rem_ns as u64)
}

pub fn now_mono_ns() -> u64 {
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

pub fn encode_timesync_request(t1_ntp: u64) -> [u8; TIMESYNC_PKT_LEN] {
    let mut pkt = [0u8; TIMESYNC_PKT_LEN];
    pkt[0] = 0x80;
    pkt[1] = PT_TIMESYNC_REQ;
    pkt[2] = 0x00;
    pkt[3] = 0x07;
    // RFC 5905 / Apple RTCP TimeSync `0xD2`: client transmit timestamp `t1` lives in bytes
    // `24..32` (`ntp_xmit`); `8..16` (`ntp_orig`) and `16..24` (`ntp_recv`) are zero in requests.
    pkt[24..32].copy_from_slice(&t1_ntp.to_be_bytes());
    pkt
}

pub fn encode_timesync_response(t1_ntp: u64, t2_ntp: u64, t3_ntp: u64) -> [u8; TIMESYNC_PKT_LEN] {
    let mut pkt = [0u8; TIMESYNC_PKT_LEN];
    pkt[0] = 0x80;
    pkt[1] = PT_TIMESYNC_RESP;
    pkt[2] = 0x00;
    pkt[3] = 0x07;
    pkt[8..16].copy_from_slice(&t1_ntp.to_be_bytes());
    pkt[16..24].copy_from_slice(&t2_ntp.to_be_bytes());
    pkt[24..32].copy_from_slice(&t3_ntp.to_be_bytes());
    pkt
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeSyncSample {
    pub rtt_ns: i64,
    pub offset_ns: i64,
}

pub fn parse_timesync_response(pkt: &[u8], t4_ntp: u64) -> Option<TimeSyncSample> {
    if pkt.len() < TIMESYNC_PKT_LEN || pkt[1] != PT_TIMESYNC_RESP {
        return None;
    }
    let t1_raw = u64::from_be_bytes(pkt[8..16].try_into().ok()?);
    if t1_raw == 0 {
        return None;
    }
    let t1 = i128::from(ntp_to_ns(t1_raw));
    let t2 = i128::from(ntp_to_ns(u64::from_be_bytes(pkt[16..24].try_into().ok()?)));
    let t3 = i128::from(ntp_to_ns(u64::from_be_bytes(pkt[24..32].try_into().ok()?)));
    let t4 = i128::from(ntp_to_ns(t4_ntp));
    let rtt_ns = i64::try_from((t4 - t1) - (t3 - t2)).ok()?;
    let offset_ns = i64::try_from(((t2 - t1) + (t3 - t4)) / 2).ok()?;
    Some(TimeSyncSample { rtt_ns, offset_ns })
}

fn bind_dual_stack_udp() -> io::Result<UdpSocket> {
    #[cfg(target_os = "linux")]
    let fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    #[cfg(not(target_os = "linux"))]
    let fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    #[cfg(not(target_os = "linux"))]
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFD);
        if flags >= 0 {
            libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC);
        }
    }
    let zero: libc::c_int = 0;
    unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_V6ONLY,
            &zero as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    // Tag RTCP TimeSync UDP packets with WMM AC_VO (DSCP CS6 = 0xC0) so NTP probes are never
    // starved behind H.264 video bursts on half-duplex 2.4 GHz Wi-Fi.
    set_socket_qos(fd, 0xC0);
    let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
    addr.sin6_port = 0;
    if unsafe {
        libc::bind(
            fd,
            &addr as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
        )
    } < 0
    {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err);
    }
    Ok(unsafe { UdpSocket::from_raw_fd(fd) })
}

/// Spawns the RTCP TimeSync UDP loop with default adaptive cadence and returns `timingPort`.
pub fn spawn_timesync<FLog>(
    peer_ip: IpAddr,
    peer_scope_id: u32,
    peer_timing_port: u16,
    stop: Arc<SessionStopSignal>,
    liveness: Arc<SessionLiveness>,
    on_log: FLog,
) -> io::Result<u16>
where
    FLog: Fn(&str) + Send + 'static,
{
    spawn_timesync_with_config(
        peer_ip,
        peer_scope_id,
        peer_timing_port,
        stop,
        liveness,
        TimeSyncConfig::default(),
        TimeSyncBoostHandle::new(),
        on_log,
    )
}

/// Spawns the RTCP TimeSync UDP loop with adaptive radio keep-awake cadence and returns `timingPort`.
#[allow(clippy::too_many_arguments)]
pub fn spawn_timesync_with_config<FLog>(
    peer_ip: IpAddr,
    peer_scope_id: u32,
    peer_timing_port: u16,
    stop: Arc<SessionStopSignal>,
    liveness: Arc<SessionLiveness>,
    cfg: TimeSyncConfig,
    boost: TimeSyncBoostHandle,
    on_log: FLog,
) -> io::Result<u16>
where
    FLog: Fn(&str) + Send + 'static,
{
    let sock = bind_dual_stack_udp()?;
    let local_port = sock.local_addr()?.port();
    let cfg = cfg.sanitized();
    let mut cur_recv_to = Duration::from_millis(25);
    sock.set_read_timeout(Some(cur_recv_to))?;

    let expected_peer = normalize_ip(peer_ip);
    let target = match peer_ip {
        IpAddr::V4(v4) => SocketAddr::V6(SocketAddrV6::new(
            v4.to_ipv6_mapped(),
            peer_timing_port,
            0,
            0,
        )),
        IpAddr::V6(v6) => SocketAddr::V6(SocketAddrV6::new(v6, peer_timing_port, 0, peer_scope_id)),
    };

    thread::Builder::new()
        .name("cprx-timesync".into())
        .spawn(move || {
            #[cfg(target_os = "linux")]
            unsafe {
                // Match `cprx-screen` / `cprx-events` / `cprx-hid-dgram` priority so RTCP TimeSync
                // probes & responses are never jittered by background tasks on dual-core CPUs.
                libc::setpriority(libc::PRIO_PROCESS, 0, -10);
            }
            let start_at = Instant::now();
            let mut cadence = TimeSyncCadence::new(cfg, start_at);
            let mut watchdog = TimeSyncWatchdog::new(start_at);
            let mut min_rtt_ns: Option<i64> = None;
            let mut locked = false;
            let mut offset_ns: i64 = 0;
            let mut buf = [0u8; 64];

            while !stop.is_stopped() {
                let now = Instant::now();
                let boosted = boost.is_boosted(now);
                let speech_active = boost.is_speech_active();
                let stalled = watchdog.is_stalled();
                if peer_timing_port > 0
                    && cadence.is_probe_due(now, boosted, speech_active, stalled)
                {
                    let t1 = mono_ns_to_ntp(now_mono_ns());
                    let req = encode_timesync_request(t1);
                    let _ = sock.send_to(&req, target);
                    cadence.on_probe_sent(now);
                }
                let desired_to = cadence.recv_timeout(now, boosted, speech_active, stalled);
                if desired_to != cur_recv_to {
                    let _ = sock.set_read_timeout(Some(desired_to));
                    cur_recv_to = desired_to;
                }

                match sock.recv_from(&mut buf) {
                    Ok((n, src))
                        if n >= TIMESYNC_PKT_LEN && normalize_ip(src.ip()) == expected_peer =>
                    {
                        let t_now = mono_ns_to_ntp(now_mono_ns());
                        let rx_at = Instant::now();
                        match buf[1] {
                            PT_TIMESYNC_RESP => {
                                liveness.record_timesync(rx_at);
                                if watchdog.on_rx(rx_at) == TimeSyncAction::RecoveredNow {
                                    on_log("TimeSync UDP recovered");
                                }
                                if let Some(sample) = parse_timesync_response(&buf[..n], t_now)
                                    && sample.rtt_ns >= 0
                                {
                                    let rtt_us =
                                        (sample.rtt_ns / 1_000).min(i64::from(u32::MAX)) as u32;
                                    liveness.record_timesync_rtt_us(rtt_us);
                                    let accept = match min_rtt_ns {
                                        None => true,
                                        Some(min_r) => {
                                            sample.rtt_ns <= (min_r * 2).max(4_000_000)
                                                && (!locked || sample.rtt_ns <= 25_000_000)
                                        }
                                    };
                                    if accept {
                                        min_rtt_ns = Some(match min_rtt_ns {
                                            None => sample.rtt_ns,
                                            Some(m) => m.min(sample.rtt_ns),
                                        });
                                        if !locked {
                                            offset_ns = sample.offset_ns;
                                            locked = true;
                                        } else {
                                            offset_ns += (sample.offset_ns - offset_ns) / 8;
                                        }
                                    }
                                }
                            }
                            PT_TIMESYNC_REQ => {
                                // Answer peer TimeSync probes cleanly too (client transmit timestamp
                                // `t1` lives in `buf[24..32]` and is echoed back in `resp[8..16]`).
                                liveness.record_timesync(rx_at);
                                if watchdog.on_rx(rx_at) == TimeSyncAction::RecoveredNow {
                                    on_log("TimeSync UDP recovered");
                                }
                                let t1 = u64::from_be_bytes(buf[24..32].try_into().unwrap());
                                let resp = encode_timesync_response(
                                    t1,
                                    t_now,
                                    mono_ns_to_ntp(now_mono_ns()),
                                );
                                let _ = sock.send_to(&resp, src);
                            }
                            _ => {}
                        }
                    }
                    _ => {}
                }

                // Only tear down on TimeSync silence when all other session channels are ALSO silent.
                if peer_timing_port > 0 {
                    let now = Instant::now();
                    let other_fresh = liveness.is_other_channel_fresh(
                        now,
                        Duration::from_millis(TIMESYNC_OTHER_CHANNEL_FRESH_MS),
                    );
                    match watchdog.poll(now, other_fresh) {
                        TimeSyncAction::StalledNow => {
                            on_log(
                                "TimeSync UDP stalled (>12 s); keeping session alive while other channels are active",
                            );
                        }
                        TimeSyncAction::Timeout => {
                            let _ = offset_ns;
                            stop.trigger(StopReason::TimesyncTimeout);
                            return;
                        }
                        TimeSyncAction::Healthy | TimeSyncAction::RecoveredNow => {}
                    }
                }
            }
            let _ = SocketAddrV4::new(std::net::Ipv4Addr::UNSPECIFIED, 0);
        })?;

    Ok(local_port)
}

/// Spawns the dual-stack UDP keepalive sink (`keepAlivePort`) that drains incoming iOS
/// `carplay-kplv` datagrams (`<= 8 B`) from `peer_ip` without replying and refreshes
/// multi-channel `SessionLiveness` so `LowPowerOnIdle` heartbeats keep the session alive.
pub fn spawn_keepalive_sink(
    peer_ip: IpAddr,
    stop: Arc<SessionStopSignal>,
    liveness: Arc<SessionLiveness>,
) -> io::Result<u16> {
    let sock = bind_dual_stack_udp()?;
    let local_port = sock.local_addr()?.port();
    sock.set_read_timeout(Some(Duration::from_millis(250)))?;
    let expected_peer = normalize_ip(peer_ip);
    thread::Builder::new()
        .name("cprx-kplv".into())
        .spawn(move || {
            let mut buf = [0u8; 64];
            while !stop.is_stopped() {
                if let Ok((n, src)) = sock.recv_from(&mut buf)
                    && n > 0
                    && normalize_ip(src.ip()) == expected_peer
                {
                    liveness.record_keepalive(Instant::now());
                }
            }
        })?;
    Ok(local_port)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vector_8_rtcp_timesync_request_exact_32_bytes() {
        let t1 = 0x0000_000A_8000_0000u64; // 10.5 s
        assert_eq!(mono_ns_to_ntp(10_500_000_000), t1);
        let pkt = encode_timesync_request(t1);
        let expected: [u8; 32] = [
            0x80, 0xD2, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0A,
            0x80, 0x00, 0x00, 0x00,
        ];
        assert_eq!(pkt, expected);
    }

    #[test]
    fn timesync_rejects_zero_origin_and_roundtrips_bidirectional_0xd2_0xd3() {
        // 1) Zeroed echoed t1 MUST be rejected so clock lock & telemetry are never poisoned by uptime!
        let bad = encode_timesync_response(
            0,
            mono_ns_to_ntp(10_000_000_000),
            mono_ns_to_ntp(10_000_500_000),
        );
        assert!(parse_timesync_response(&bad, mono_ns_to_ntp(10_002_000_000)).is_none());

        // 2) Live bidirectional UDP proof:
        //    - cprxd sends 0xD2 with t1 in [24..32] & zeroed [8..24]; echoing [24..32] into 0xD3
        //      [8..16] produces a real sub-100ms RTT sample in SessionLiveness.
        //    - Sending a peer 0xD2 with t1 in [24..32] to cprxd's local timingPort echoes exact
        //      t1 into 0xD3 [8..16] with non-zero t2/t3!
        let peer_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let peer_port = peer_sock.local_addr().unwrap().port();
        peer_sock
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        let stop = Arc::new(SessionStopSignal::new());
        let liveness = Arc::new(SessionLiveness::new(Instant::now()));
        let local_port = spawn_timesync(
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            0,
            peer_port,
            Arc::clone(&stop),
            Arc::clone(&liveness),
            |_| {},
        )
        .unwrap();

        // Receive cprxd's outbound 0xD2 request and verify bytes [8..24]==0, [24..32]!=0
        let mut buf = [0u8; 64];
        let (n, src) = peer_sock.recv_from(&mut buf).unwrap();
        assert_eq!(n, TIMESYNC_PKT_LEN);
        assert_eq!(buf[1], PT_TIMESYNC_REQ);
        assert_eq!(&buf[8..24], &[0u8; 16]);
        let req_t1 = u64::from_be_bytes(buf[24..32].try_into().unwrap());
        assert_ne!(req_t1, 0);

        let peer_now = mono_ns_to_ntp(now_mono_ns());
        let resp = encode_timesync_response(req_t1, peer_now, peer_now);
        peer_sock.send_to(&resp, src).unwrap();

        // Wait briefly for cprxd to record the real RTT sample
        let mut rtt_window = None;
        for _ in 0..40 {
            if let Some(w) = liveness.take_timesync_rtt_window() {
                rtt_window = Some(w);
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let (avg_us, max_us) = rtt_window.expect("expected valid TimeSync RTT sample");
        assert!(
            max_us < 200_000 && avg_us <= max_us,
            "RTT must reflect real roundtrip, not monotonic uptime: avg_us={avg_us} max_us={max_us}"
        );

        // Now send a peer-originated 0xD2 request to cprxd and verify cprxd echoes [24..32] -> [8..16]!
        let peer_t1 = 0x0000_002A_4000_0000u64; // 42.25 s
        let peer_req = encode_timesync_request(peer_t1);
        peer_sock
            .send_to(&peer_req, ("127.0.0.1", local_port))
            .unwrap();
        let mut echoed = false;
        for _ in 0..10 {
            let (rn, _) = peer_sock.recv_from(&mut buf).unwrap();
            if rn == TIMESYNC_PKT_LEN && buf[1] == PT_TIMESYNC_RESP {
                let got_t1 = u64::from_be_bytes(buf[8..16].try_into().unwrap());
                let got_t2 = u64::from_be_bytes(buf[16..24].try_into().unwrap());
                let got_t3 = u64::from_be_bytes(buf[24..32].try_into().unwrap());
                assert_eq!(
                    got_t1, peer_t1,
                    "0xD3 must echo peer's [24..32] t1 into [8..16]"
                );
                assert_ne!(got_t2, 0);
                assert_ne!(got_t3, 0);
                echoed = true;
                break;
            }
        }
        assert!(echoed, "cprxd must reply to incoming 0xD2 TimeSync probe");
        stop.trigger(StopReason::IpcDisconnect);
    }

    #[test]
    fn timesync_extreme_untrusted_timestamps_do_not_overflow() {
        let pkt = encode_timesync_response(0, u64::MAX, 0);
        // Must cleanly return Some or None without panicking on i64 overflow
        let _ = parse_timesync_response(&pkt, u64::MAX);
        let pkt2 = encode_timesync_response(u64::MAX, 0, u64::MAX);
        let _ = parse_timesync_response(&pkt2, 0);
    }

    #[test]
    fn timesync_watchdog_survives_udp_stall_while_other_channels_active_and_times_out_on_total_silence()
     {
        let t0 = Instant::now();
        let mut wd = TimeSyncWatchdog::new(t0);
        assert!(!wd.is_stalled());
        assert_eq!(wd.probe_interval(), Duration::from_millis(1_000));

        // 11 s without TimeSync -> still healthy
        assert_eq!(
            wd.poll(t0 + Duration::from_secs(11), true),
            TimeSyncAction::Healthy
        );

        // 13 s without TimeSync while RTSP/keepalive/Screen active -> StalledNow once, NO timeout!
        assert_eq!(
            wd.poll(t0 + Duration::from_secs(13), true),
            TimeSyncAction::StalledNow
        );
        assert!(wd.is_stalled());
        assert_eq!(wd.probe_interval(), Duration::from_millis(2_000));

        // Even after 45 s of UDP TimeSync silence, active RTSP/keepalive prevents session teardown!
        assert_eq!(
            wd.poll(t0 + Duration::from_secs(45), true),
            TimeSyncAction::Healthy
        );

        // Recovery packet restores healthy state & 1 s probe cadence
        assert_eq!(
            wd.on_rx(t0 + Duration::from_secs(46)),
            TimeSyncAction::RecoveredNow
        );
        assert!(!wd.is_stalled());
        assert_eq!(wd.probe_interval(), Duration::from_millis(1_000));

        // True walk-away: ALL channels silent >= 30 s -> clean Timeout!
        assert_eq!(
            wd.poll(t0 + Duration::from_secs(46 + 31), false),
            TimeSyncAction::Timeout
        );
    }

    #[test]
    fn keepalive_sink_refreshes_liveness_for_matching_peer_only() {
        let t0 = Instant::now();
        let stop = Arc::new(SessionStopSignal::new());
        let liveness = Arc::new(SessionLiveness::new(t0));
        let peer_ip = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        let port = spawn_keepalive_sink(peer_ip, Arc::clone(&stop), Arc::clone(&liveness)).unwrap();

        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        tx.send_to(&[0x01, 0x02, 0x03, 0x04], ("127.0.0.1", port))
            .unwrap();

        for _ in 0..40 {
            if liveness.snapshot(Instant::now()).keepalive_rx >= 1 {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(liveness.snapshot(Instant::now()).keepalive_rx >= 1);
        stop.trigger(StopReason::IpcDisconnect);
    }

    #[test]
    fn timesync_udp_socket_sets_ac_vo_qos() {
        use std::os::unix::io::AsRawFd;
        let sock = bind_dual_stack_udp().expect("bind dual-stack UDP");
        let fd = sock.as_raw_fd();
        let mut tclass: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::IPPROTO_IPV6,
                libc::IPV6_TCLASS,
                &mut tclass as *mut _ as *mut libc::c_void,
                &mut len,
            )
        };
        assert_eq!(rc, 0, "getsockopt(IPV6_TCLASS) should succeed");
        assert_eq!(tclass, 0xC0, "TimeSync UDP socket must use AC_VO (0xC0)");
        #[cfg(target_os = "linux")]
        {
            let mut prio: libc::c_int = 0;
            let mut plen = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            let prc = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_PRIORITY,
                    &mut prio as *mut _ as *mut libc::c_void,
                    &mut plen,
                )
            };
            assert_eq!(prc, 0, "getsockopt(SO_PRIORITY) should succeed on Linux");
            assert_eq!(
                prio, 6,
                "AC_VO sockets must set SO_PRIORITY=6 alongside DSCP CS6"
            );
        }
    }

    #[test]
    fn timesync_cadence_covers_burst_startup_boost_speech_steady_and_stalled() {
        let t0 = Instant::now();
        let cfg = TimeSyncConfig::default();
        let mut cad = TimeSyncCadence::new(cfg, t0);
        let boost = TimeSyncBoostHandle::new_at(t0);

        // 1) Initial 5-probe lock burst at 40 ms intervals (0..200 ms) with 25 ms recv timeout
        for i in 0..5u64 {
            let ti = t0 + Duration::from_millis(i * 40);
            assert!(cad.is_probe_due(ti, false, false, false));
            assert_eq!(
                cad.current_interval(ti, false, false, false),
                Duration::from_millis(40)
            );
            assert_eq!(
                cad.recv_timeout(ti, false, false, false),
                Duration::from_millis(25)
            );
            cad.on_probe_sent(ti);
        }

        // 2) Startup keep-awake window (0..4000 ms) holds 80 ms cadence across SCREEN_SETUP
        let t_startup_early = t0 + Duration::from_millis(230);
        assert!(!cad.is_probe_due(t_startup_early, false, false, false));
        let t_startup_due = t0 + Duration::from_millis(240);
        assert_eq!(
            cad.current_interval(t_startup_due, false, false, false),
            Duration::from_millis(80)
        );
        assert!(cad.is_probe_due(t_startup_due, false, false, false));
        assert_eq!(
            cad.recv_timeout(t_startup_due, false, false, false),
            Duration::from_millis(25)
        );
        cad.on_probe_sent(t_startup_due);

        // 3) After 4 s startup window, relaxes to 500 ms steady cadence & 50 ms recv timeout
        let t5 = t0 + Duration::from_secs(5);
        assert_eq!(
            cad.current_interval(t5, false, false, false),
            Duration::from_millis(500)
        );
        assert_eq!(
            cad.recv_timeout(t5, false, false, false),
            Duration::from_millis(50)
        );
        cad.on_probe_sent(t5);
        assert!(!cad.is_probe_due(t5 + Duration::from_millis(100), false, false, false));

        // 4) Triggering a 3 s boost mid-steady-wait immediately wakes probe at 80 ms & 25 ms timeout!
        boost.boost_for_at(t5 + Duration::from_millis(50), Duration::from_secs(3));
        assert!(boost.is_boosted(t5 + Duration::from_millis(80)));
        assert!(cad.is_probe_due(
            t5 + Duration::from_millis(80),
            boost.is_boosted(t5 + Duration::from_millis(80)),
            false,
            false
        ));
        assert_eq!(
            cad.current_interval(t5 + Duration::from_millis(80), true, false, false),
            Duration::from_millis(80)
        );
        assert_eq!(
            cad.recv_timeout(t5 + Duration::from_millis(80), true, false, false),
            Duration::from_millis(25)
        );
        // Shorter boost never shortens an active longer boost (monotonic fetch_max)
        boost.boost_for_at(t5 + Duration::from_millis(100), Duration::from_millis(500));
        assert!(boost.is_boosted(t5 + Duration::from_millis(3_000)));
        assert!(!boost.is_boosted(t5 + Duration::from_millis(3_050)));

        // 5) Duplex speech_active maintains 120 ms keep-awake cadence & 25 ms recv timeout
        boost.set_speech_active(true);
        assert!(boost.is_speech_active());
        let t9 = t0 + Duration::from_secs(9);
        assert_eq!(
            cad.current_interval(t9, false, boost.is_speech_active(), false),
            Duration::from_millis(120)
        );
        assert_eq!(
            cad.recv_timeout(t9, false, boost.is_speech_active(), false),
            Duration::from_millis(25)
        );

        // 6) Watchdog stalled backs off cleanly to 2000 ms & 50 ms timeout even if boosted/speech
        assert_eq!(
            cad.current_interval(t9, true, true, true),
            Duration::from_millis(2_000)
        );
        assert_eq!(
            cad.recv_timeout(t9, true, true, true),
            Duration::from_millis(50)
        );

        boost.clear();
        assert!(!boost.is_boosted(t5 + Duration::from_millis(500)));
        assert!(!boost.is_speech_active());
    }

    #[test]
    fn timesync_config_clamps_out_of_range_values() {
        let clamped = TimeSyncConfig {
            startup_interval_ms: 5,
            boost_interval_ms: 9_999,
            steady_interval_ms: 10,
            ..Default::default()
        }
        .sanitized();
        assert_eq!(clamped.startup_interval_ms, 40);
        assert_eq!(clamped.boost_interval_ms, 1_000);
        assert_eq!(clamped.steady_interval_ms, 100);
        let summary = clamped.format_summary();
        assert!(summary.contains("startup=40ms/4000ms"));
        assert!(summary.contains("boost=1000ms/3000ms"));
        assert!(summary.contains("steady=100ms"));
    }
}
