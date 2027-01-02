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
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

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
    cur_recv_to: Duration,
    min_rtt_ns: Option<i64>,
    locked: bool,
    offset_ns: i64,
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
            self.maybe_send_probe_and_update_timeout();

            if let Ok((n, src)) = self.sock.recv_from(&mut buf)
                && n >= TIMESYNC_PKT_LEN
                && normalize_ip(src.ip()) == self.expected_peer
            {
                self.handle_datagram(&buf[..n], src);
            }

            if self.peer_timing_port > 0 && self.poll_watchdog_timed_out() {
                return;
            }
        }
    }

    fn maybe_send_probe_and_update_timeout(&mut self) {
        let now = Instant::now();
        let keep_awake = self.boost.keep_awake(now);
        let stalled = self.watchdog.is_stalled();
        if self.peer_timing_port > 0 && self.cadence.is_probe_due(now, keep_awake, stalled) {
            let t1 = mono_ns_to_ntp(now_mono_ns());
            let req = encode_timesync_request(t1);
            let _ = self.sock.send_to(&req, self.target);
            self.cadence.on_probe_sent(now);
        }
        let desired_to = self.cadence.recv_timeout(now, keep_awake, stalled);
        if desired_to != self.cur_recv_to {
            let _ = self.sock.set_read_timeout(Some(desired_to));
            self.cur_recv_to = desired_to;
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
        let accept = match self.min_rtt_ns {
            None => true,
            Some(min_r) => {
                sample.rtt_ns <= (min_r * 2).max(4_000_000)
                    && (!self.locked || sample.rtt_ns <= 25_000_000)
            }
        };
        if accept {
            self.min_rtt_ns = Some(match self.min_rtt_ns {
                None => sample.rtt_ns,
                Some(m) => m.min(sample.rtt_ns),
            });
            if !self.locked {
                self.offset_ns = sample.offset_ns;
                self.locked = true;
            } else {
                self.offset_ns += (sample.offset_ns - self.offset_ns) / 8;
            }
        }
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
        let _ = self.sock.send_to(&resp, src);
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
                let _ = self.offset_ns;
                self.stop.trigger(StopReason::TimesyncTimeout);
                true
            }
            TimeSyncAction::Healthy | TimeSyncAction::RecoveredNow => false,
        }
    }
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
    let cfg = cfg.sanitized();
    let cur_recv_to = Duration::from_millis(25);
    sock.set_read_timeout(Some(cur_recv_to))?;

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
                cur_recv_to,
                min_rtt_ns: None,
                locked: false,
                offset_ns: 0,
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
