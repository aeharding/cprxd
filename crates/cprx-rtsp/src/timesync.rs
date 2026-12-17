// SPDX-License-Identifier: GPL-3.0-or-later
//! Apple RTCP TimeSync / NTP UDP client & responder (`docs/WIRE_SPEC.md` §12 & Vector 8).

use crate::rtsp_wire::{
    SessionLiveness, SessionStopSignal, StopReason, normalize_ip, set_socket_qos,
};
use std::io;
use std::net::{IpAddr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::os::unix::io::FromRawFd;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

pub const PT_TIMESYNC_REQ: u8 = 0xD2;
pub const PT_TIMESYNC_RESP: u8 = 0xD3;
pub const TIMESYNC_PKT_LEN: usize = 32;
pub const TIMESYNC_STALL_WARN_MS: u64 = 12_000;
pub const TIMESYNC_TIMEOUT_MS: u64 = 30_000;
pub const TIMESYNC_OTHER_CHANNEL_FRESH_MS: u64 = 25_000;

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

/// Spawns the RTCP TimeSync UDP loop and returns the bound local `timingPort`.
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
    let sock = bind_dual_stack_udp()?;
    let local_port = sock.local_addr()?.port();
    sock.set_read_timeout(Some(Duration::from_millis(50)))?;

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
            let mut burst_left = 5u8;
            let mut next_probe = Instant::now();
            let mut watchdog = TimeSyncWatchdog::new(Instant::now());
            let mut min_rtt_ns: Option<i64> = None;
            let mut locked = false;
            let mut offset_ns: i64 = 0;
            let mut buf = [0u8; 64];

            while !stop.is_stopped() {
                if peer_timing_port > 0 && Instant::now() >= next_probe {
                    let t1 = mono_ns_to_ntp(now_mono_ns());
                    let req = encode_timesync_request(t1);
                    let _ = sock.send_to(&req, target);
                    if burst_left > 1 {
                        burst_left -= 1;
                        next_probe = Instant::now() + Duration::from_millis(50);
                    } else {
                        burst_left = 0;
                        next_probe = Instant::now() + watchdog.probe_interval();
                    }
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
}
