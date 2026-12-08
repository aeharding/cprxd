// SPDX-License-Identifier: GPL-3.0-or-later
//! Apple RTCP TimeSync / NTP UDP client & responder (`docs/WIRE_SPEC.md` §12 & Vector 8).

use std::io;
use std::net::{IpAddr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket};
use std::os::unix::io::FromRawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

pub const PT_TIMESYNC_REQ: u8 = 0xD2;
pub const PT_TIMESYNC_RESP: u8 = 0xD3;
pub const TIMESYNC_PKT_LEN: usize = 32;
pub const TIMESYNC_TIMEOUT_MS: u64 = 10_000;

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
    pkt[8..16].copy_from_slice(&t1_ntp.to_be_bytes());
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
    let t1 = i128::from(ntp_to_ns(u64::from_be_bytes(pkt[8..16].try_into().ok()?)));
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
pub fn spawn_timesync<FTimeout>(
    peer_ip: IpAddr,
    peer_scope_id: u32,
    peer_timing_port: u16,
    stop: Arc<AtomicBool>,
    on_timeout: FTimeout,
) -> io::Result<u16>
where
    FTimeout: FnOnce() + Send + 'static,
{
    let sock = bind_dual_stack_udp()?;
    let local_port = sock.local_addr()?.port();
    sock.set_read_timeout(Some(Duration::from_millis(50)))?;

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
            let mut burst_left = 5u8;
            let mut next_probe = Instant::now();
            let mut last_rx = Instant::now();
            let mut min_rtt_ns: Option<i64> = None;
            let mut locked = false;
            let mut offset_ns: i64 = 0;
            let mut buf = [0u8; 64];

            while !stop.load(Ordering::Relaxed) {
                if peer_timing_port > 0 && Instant::now() >= next_probe {
                    let t1 = mono_ns_to_ntp(now_mono_ns());
                    let req = encode_timesync_request(t1);
                    let _ = sock.send_to(&req, target);
                    if burst_left > 1 {
                        burst_left -= 1;
                        next_probe = Instant::now() + Duration::from_millis(50);
                    } else {
                        burst_left = 0;
                        next_probe = Instant::now() + Duration::from_millis(1000);
                    }
                }

                match sock.recv_from(&mut buf) {
                    Ok((n, src)) if n >= TIMESYNC_PKT_LEN => {
                        let t_now = mono_ns_to_ntp(now_mono_ns());
                        match buf[1] {
                            PT_TIMESYNC_RESP => {
                                last_rx = Instant::now();
                                if let Some(sample) = parse_timesync_response(&buf[..n], t_now)
                                    && sample.rtt_ns >= 0
                                {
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
                                // Answer peer TimeSync probes cleanly too.
                                last_rx = Instant::now();
                                let t1 = u64::from_be_bytes(buf[8..16].try_into().unwrap());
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

                // Trigger timeout watchdog if iPhone stops answering TimeSync for > 10 s
                if peer_timing_port > 0
                    && last_rx.elapsed() >= Duration::from_millis(TIMESYNC_TIMEOUT_MS)
                {
                    let _ = offset_ns;
                    on_timeout();
                    return;
                }
            }
            let _ = SocketAddrV4::new(std::net::Ipv4Addr::UNSPECIFIED, 0);
        })?;

    Ok(local_port)
}

/// Spawns a passive dual-stack UDP keepalive sink (`keepAlivePort`) that drains incoming iOS
/// `carplay-kplv` datagrams (`<= 8 B`) without replying, exiting cleanly when `stop` is set.
pub fn spawn_keepalive_sink(stop: Arc<AtomicBool>) -> io::Result<u16> {
    let sock = bind_dual_stack_udp()?;
    let local_port = sock.local_addr()?.port();
    sock.set_read_timeout(Some(Duration::from_millis(250)))?;
    thread::Builder::new()
        .name("cprx-kplv".into())
        .spawn(move || {
            let mut buf = [0u8; 64];
            while !stop.load(Ordering::Relaxed) {
                let _ = sock.recv(&mut buf);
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
            0x80, 0xD2, 0x00, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0A, 0x80, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(pkt, expected);
    }

    #[test]
    fn timesync_extreme_untrusted_timestamps_do_not_overflow() {
        let pkt = encode_timesync_response(0, u64::MAX, 0);
        // Must cleanly return Some or None without panicking on i64 overflow
        let _ = parse_timesync_response(&pkt, u64::MAX);
        let pkt2 = encode_timesync_response(u64::MAX, 0, u64::MAX);
        let _ = parse_timesync_response(&pkt2, 0);
    }
}
