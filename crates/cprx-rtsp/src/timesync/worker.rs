// SPDX-License-Identifier: GPL-3.0-or-later
//! Dual-stack RTCP TimeSync UDP worker (`cprx-timesync`) and `keepAlivePort` sink (`cprx-kplv`).

use super::cadence::{
    TIMESYNC_OTHER_CHANNEL_FRESH_MS, TimeSyncAction, TimeSyncBoostHandle, TimeSyncCadence,
    TimeSyncConfig, TimeSyncWatchdog,
};
use super::protocol::{
    PT_TIMESYNC_REQ, PT_TIMESYNC_RESP, TIMESYNC_PKT_LEN, encode_timesync_request,
    encode_timesync_response, mono_ns_to_ntp, now_mono_ns, parse_timesync_response,
};
use crate::rtsp_wire::{
    SessionLiveness, SessionStopSignal, StopReason, bind_dual_stack_udp_qos, normalize_ip,
};
use std::io;
use std::net::{IpAddr, SocketAddr, SocketAddrV6, UdpSocket};
use std::os::unix::io::{AsRawFd, RawFd};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

const IO_ERR_LOG_INTERVAL: Duration = Duration::from_secs(5);
const WATCHDOG_POLL_CAP: Duration = Duration::from_millis(1_000);

/// Remote peer endpoint for outbound RTCP TimeSync `0xD2` probes and inbound peer filtering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeSyncPeer {
    pub ip: IpAddr,
    pub scope_id: u32,
    pub timing_port: u16,
}

impl TimeSyncPeer {
    fn target_addr(self) -> SocketAddr {
        match self.ip {
            IpAddr::V4(v4) => SocketAddr::V6(SocketAddrV6::new(
                v4.to_ipv6_mapped(),
                self.timing_port,
                0,
                0,
            )),
            IpAddr::V6(v6) => {
                SocketAddr::V6(SocketAddrV6::new(v6, self.timing_port, 0, self.scope_id))
            }
        }
    }
}

fn poll_udp_and_wakes(
    sock_fd: RawFd,
    stop_wake: Option<RawFd>,
    boost_wake: Option<RawFd>,
    timeout_ms: libc::c_int,
) -> io::Result<(bool, bool)> {
    let mut pfds = [libc::pollfd {
        fd: sock_fd,
        events: libc::POLLIN,
        revents: 0,
    }; 3];
    let mut nfds: libc::nfds_t = 1;
    let mut boost_idx = None;
    if let Some(fd) = stop_wake {
        pfds[nfds as usize] = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        nfds += 1;
    }
    if let Some(fd) = boost_wake {
        boost_idx = Some(nfds as usize);
        pfds[nfds as usize] = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        nfds += 1;
    }
    // SAFETY: `pfds[..nfds]` contains valid open file descriptors owned for this call.
    let rc = unsafe { libc::poll(pfds.as_mut_ptr(), nfds, timeout_ms) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let sock_ready = (pfds[0].revents & (libc::POLLIN | libc::POLLERR | libc::POLLHUP)) != 0;
    let boost_ready = boost_idx.is_some_and(|i| (pfds[i].revents & libc::POLLIN) != 0);
    Ok((sock_ready, boost_ready))
}

fn duration_to_poll_ms(dur: Duration) -> libc::c_int {
    if dur.is_zero() {
        return 0;
    }
    let ms = dur.as_nanos().saturating_add(999_999) / 1_000_000;
    ms.min(i32::MAX as u128) as libc::c_int
}

struct TimeSyncWorker<FLog> {
    sock: UdpSocket,
    peer_timing_port: u16,
    expected_peer: IpAddr,
    target: SocketAddr,
    stop: Arc<SessionStopSignal>,
    liveness: Arc<SessionLiveness>,
    boost: TimeSyncBoostHandle,
    on_log: FLog,
    cadence: TimeSyncCadence,
    watchdog: TimeSyncWatchdog,
    last_io_err: Option<Instant>,
}

impl<FLog: Fn(&str) + Send + 'static> TimeSyncWorker<FLog> {
    fn run(mut self) {
        #[cfg(target_os = "linux")]
        // SAFETY: `PRIO_PROCESS` with `who = 0` adjusts only the calling thread's scheduling
        // nice value and cannot violate memory safety.
        unsafe {
            // Match `cprx-screen` / `cprx-events` / `cprx-hid-dgram` priority so RTCP TimeSync
            // probes & responses are never jittered by background tasks on dual-core CPUs.
            libc::setpriority(libc::PRIO_PROCESS, 0, -10);
        }

        let mut buf = [0u8; 64];
        while !self.stop.is_stopped() {
            if self.peer_timing_port > 0 {
                self.maybe_send_probe();
                if self.poll_watchdog_timed_out() {
                    return;
                }
            }

            let timeout_ms = self.next_poll_timeout_ms();
            let boost_wake = (self.peer_timing_port > 0)
                .then(|| self.boost.wake_fd())
                .flatten();
            match poll_udp_and_wakes(
                self.sock.as_raw_fd(),
                self.stop.wake_fd(),
                boost_wake,
                timeout_ms,
            ) {
                Ok((sock_ready, boost_ready)) => {
                    if boost_ready {
                        self.boost.drain_wake();
                    }
                    if sock_ready {
                        self.drain_socket(&mut buf);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => self.log_io_err("TimeSync poll failed", &e),
            }
        }
    }

    fn log_io_err(&mut self, context: &str, err: &io::Error) {
        let now = Instant::now();
        if self
            .last_io_err
            .is_some_and(|prev| now.saturating_duration_since(prev) < IO_ERR_LOG_INTERVAL)
        {
            return;
        }
        self.last_io_err = Some(now);
        (self.on_log)(&format!("{context}: {err}"));
    }

    fn maybe_send_probe(&mut self) {
        let now = Instant::now();
        let keep_awake = self.boost.keep_awake(now);
        let stalled = self.watchdog.is_stalled();
        if self.cadence.is_probe_due(now, keep_awake, stalled) {
            let t1 = mono_ns_to_ntp(now_mono_ns());
            let req = encode_timesync_request(t1);
            if let Err(e) = self.sock.send_to(&req, self.target)
                && !matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                )
            {
                self.log_io_err("TimeSync UDP probe send failed", &e);
            }
            self.cadence.on_probe_sent(now);
        }
    }

    fn next_poll_timeout_ms(&self) -> libc::c_int {
        if self.peer_timing_port == 0 {
            return if self.stop.wake_fd().is_some() {
                -1
            } else {
                250
            };
        }
        let now = Instant::now();
        let keep_awake = self.boost.keep_awake(now);
        let stalled = self.watchdog.is_stalled();
        let delay = self.cadence.next_probe_delay(now, keep_awake, stalled);
        let cap = if self.boost.wake_fd().is_some() {
            WATCHDOG_POLL_CAP
        } else {
            Duration::from_millis(100)
        };
        duration_to_poll_ms(delay.min(cap))
    }

    fn drain_socket(&mut self, buf: &mut [u8; 64]) {
        loop {
            match self.sock.recv_from(buf) {
                Ok((n, src)) => {
                    if n >= TIMESYNC_PKT_LEN && normalize_ip(src.ip()) == self.expected_peer {
                        self.handle_datagram(&buf[..n], src);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    self.log_io_err("TimeSync UDP recv failed", &e);
                    break;
                }
            }
        }
    }

    fn handle_datagram(&mut self, pkt: &[u8], src: SocketAddr) {
        let t_now = mono_ns_to_ntp(now_mono_ns());
        let rx_at = Instant::now();
        match pkt[1] {
            PT_TIMESYNC_RESP => self.handle_response(pkt, t_now, rx_at),
            PT_TIMESYNC_REQ => self.handle_request(pkt, t_now, rx_at, src),
            _ => {}
        }
    }

    fn handle_response(&mut self, pkt: &[u8], t_now: u64, rx_at: Instant) {
        self.liveness.record_timesync(rx_at);
        if self.watchdog.on_rx(rx_at) == TimeSyncAction::RecoveredNow {
            (self.on_log)("TimeSync UDP recovered");
        }
        let Some(sample) = parse_timesync_response(pkt, t_now) else {
            return;
        };
        self.cadence.on_reply_received();
        if sample.rtt_ns < 0 {
            return;
        }
        let rtt_us = (sample.rtt_ns / 1_000).min(i64::from(u32::MAX)) as u32;
        self.liveness.record_timesync_rtt_us(rtt_us);
    }

    fn handle_request(&mut self, pkt: &[u8], t_now: u64, rx_at: Instant, src: SocketAddr) {
        // Answer peer TimeSync probes cleanly too (client transmit timestamp
        // `t1` lives in `pkt[24..32]` and is echoed back in `resp[8..16]`).
        self.liveness.record_timesync(rx_at);
        if self.watchdog.on_rx(rx_at) == TimeSyncAction::RecoveredNow {
            (self.on_log)("TimeSync UDP recovered");
        }
        let Ok(t1_bytes) = pkt[24..32].try_into() else {
            return;
        };
        let t1 = u64::from_be_bytes(t1_bytes);
        let resp = encode_timesync_response(t1, t_now, mono_ns_to_ntp(now_mono_ns()));
        if let Err(e) = self.sock.send_to(&resp, src)
            && !matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            )
        {
            self.log_io_err("TimeSync UDP reply send failed", &e);
        }
    }

    /// Only tears down on TimeSync silence when all other session channels are ALSO silent.
    fn poll_watchdog_timed_out(&mut self) -> bool {
        let now = Instant::now();
        let other_fresh = self
            .liveness
            .is_other_channel_fresh(now, Duration::from_millis(TIMESYNC_OTHER_CHANNEL_FRESH_MS));
        match self.watchdog.poll(now, other_fresh) {
            TimeSyncAction::StalledNow => {
                (self.on_log)(
                    "TimeSync UDP stalled (>12 s); keeping session alive while other channels are active",
                );
                false
            }
            TimeSyncAction::Timeout => {
                self.stop.trigger(StopReason::TimesyncTimeout);
                true
            }
            TimeSyncAction::Healthy | TimeSyncAction::RecoveredNow => false,
        }
    }
}

/// Spawns the RTCP TimeSync UDP loop with default adaptive cadence and returns `timingPort`.
#[cfg(test)]
pub(super) fn spawn_timesync<FLog>(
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
        TimeSyncPeer {
            ip: peer_ip,
            scope_id: peer_scope_id,
            timing_port: peer_timing_port,
        },
        stop,
        liveness,
        TimeSyncConfig::default(),
        TimeSyncBoostHandle::new(),
        on_log,
    )
}

/// Spawns the RTCP TimeSync UDP loop with adaptive radio keep-awake cadence and returns `timingPort`.
pub fn spawn_timesync_with_config<FLog>(
    peer: TimeSyncPeer,
    stop: Arc<SessionStopSignal>,
    liveness: Arc<SessionLiveness>,
    cfg: TimeSyncConfig,
    boost: TimeSyncBoostHandle,
    on_log: FLog,
) -> io::Result<u16>
where
    FLog: Fn(&str) + Send + 'static,
{
    // Tag RTCP TimeSync UDP packets with WMM AC_VO (DSCP CS6 = 0xC0) so NTP probes are never
    // starved behind H.264 video bursts on half-duplex 2.4 GHz Wi-Fi.
    let sock = bind_dual_stack_udp_qos(Some(0xC0))?;
    let local_port = sock.local_addr()?.port();
    sock.set_nonblocking(true)?;
    let cfg = cfg.sanitized();

    let expected_peer = normalize_ip(peer.ip);
    let target = peer.target_addr();

    thread::Builder::new()
        .name("cprx-timesync".into())
        .spawn(move || {
            let start_at = Instant::now();
            TimeSyncWorker {
                sock,
                peer_timing_port: peer.timing_port,
                expected_peer,
                target,
                stop,
                liveness,
                boost,
                on_log,
                cadence: TimeSyncCadence::new(cfg, start_at),
                watchdog: TimeSyncWatchdog::new(start_at),
                last_io_err: None,
            }
            .run();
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
    let sock = bind_dual_stack_udp_qos(None)?;
    let local_port = sock.local_addr()?.port();
    sock.set_nonblocking(true)?;
    let expected_peer = normalize_ip(peer_ip);
    thread::Builder::new()
        .name("cprx-kplv".into())
        .spawn(move || {
            let mut buf = [0u8; 64];
            let timeout_ms = if stop.wake_fd().is_some() { -1 } else { 250 };
            while !stop.is_stopped() {
                match poll_udp_and_wakes(sock.as_raw_fd(), stop.wake_fd(), None, timeout_ms) {
                    Ok((true, _)) => loop {
                        match sock.recv_from(&mut buf) {
                            Ok((n, src)) => {
                                if n > 0 && normalize_ip(src.ip()) == expected_peer {
                                    liveness.record_keepalive(Instant::now());
                                }
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                            Err(_) => break,
                        }
                    },
                    Ok((false, _)) => {}
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(_) => break,
                }
            }
        })?;
    Ok(local_port)
}
