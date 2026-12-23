// SPDX-License-Identifier: GPL-3.0-or-later
//! Active `_carplay-ctrl._tcp` HTTP/1.1 invite client (`GET /ctrl-int/1/connect`)
//! (`docs/WIRE_SPEC.md` §6.2).
//!
//! When an iPhone joins `wlan0` and advertises `_carplay-ctrl._tcp.local.`, sending
//! `GET /ctrl-int/1/connect` with `AirPlay-Receiver-Device-ID: <mac_u48_decimal>` causes iOS
//! to match our `_airplay._tcp` advertisement and immediately connect to RTSP port `7000`.

use crate::mdns::CarPlayCtrlPeer;
use crate::rtsp_wire::{set_socket_qos, set_tcp_quickack};
use crate::server::ActiveSessionControl;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, SocketAddrV6, TcpStream};
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

/// Converts a 6-byte big-endian MAC address into its 48-bit unsigned decimal integer
/// required by Apple's `AirPlay-Receiver-Device-ID` header.
pub const fn mac_bytes_to_u48_decimal(mac: [u8; 6]) -> u64 {
    ((mac[0] as u64) << 40)
        | ((mac[1] as u64) << 32)
        | ((mac[2] as u64) << 24)
        | ((mac[3] as u64) << 16)
        | ((mac[4] as u64) << 8)
        | (mac[5] as u64)
}

/// Builds the exact HTTP/1.1 CarPlay Control invite request.
pub fn build_connect_invite_http(port: u16, receiver_mac: [u8; 6]) -> Vec<u8> {
    let dev_id = mac_bytes_to_u48_decimal(receiver_mac);
    format!(
        "GET /ctrl-int/1/connect HTTP/1.1\r\n\
         Host: carplay:{port}\r\n\
         AirPlay-Receiver-Device-ID: {dev_id}\r\n\
         User-Agent: cprxd/0.1\r\n\
         Connection: close\r\n\
         \r\n"
    )
    .into_bytes()
}

/// Bounded per-batch TCP connect timeout for local 1-hop AP `_carplay-ctrl._tcp` invites.
/// Because `connect_parallel_race()` already races IPv6 (`fe80::`) and IPv4 simultaneously at
/// `t = 0 ms` (Happy Eyeballs), healthy AP links still complete SYN-ACK in `2–25 ms` with zero
/// failover penalty, while clients waking from 802.11 Power Save (`400–900 ms`) complete cleanly
/// without premature `RST` churn or ARP/ND `DELAY -> PROBE` retries.
pub const CTRL_CONNECT_TIMEOUT: Duration = Duration::from_millis(1200);

/// Cooldown after an HTTP `200 OK` `/ctrl-int/1/connect` invite on the same `(instance, port)`
/// so follow-up mDNS packets adding extra addresses do not fire duplicate invites while iOS is
/// opening the RTSP connection.
pub const INVITE_OK_COOLDOWN: Duration = Duration::from_millis(2500);

/// Bounded duration for keeping a per-port `ECONNREFUSED` tombstone so stale mDNS echoes of a
/// closed ephemeral port cannot re-trigger retries while still allowing cleanup or rare port reuse.
pub const STALE_PORT_TOMBSTONE_TTL: Duration = Duration::from_secs(10);

const MAX_TRACKED_FAILED_IPS: usize = 16;

fn classify_usable_addr(ip: IpAddr, port: u16, if_index: u32) -> Option<(u8, SocketAddr)> {
    match ip {
        IpAddr::V6(v6) => {
            if (v6.segments()[0] & 0xFFC0) == 0xFE80 {
                Some((0, SocketAddr::V6(SocketAddrV6::new(v6, port, 0, if_index))))
            } else if v6.is_loopback() {
                Some((1, SocketAddr::V6(SocketAddrV6::new(v6, port, 0, 0))))
            } else {
                None
            }
        }
        IpAddr::V4(v4) => Some((2, SocketAddr::new(IpAddr::V4(v4), port))),
    }
}

/// Orders resolved peer IP addresses while preserving sticky `preferred_ip` (last `200 OK`),
/// sticky `demoted_ips` (previously timed-out/failed candidates pushed strictly behind fresh
/// candidates), and omitting `unreachable_ips` (`ENETUNREACH`/`EHOSTUNREACH` on this port).
///
/// Within each tier (fresh vs demoted), prefers IPv6 `fe80::` link-local, then IPv6 loopback
/// (tests), then IPv4, and drops non-link-local global/ULA IPv6 addresses.
pub fn ordered_peer_addrs(
    peer: &CarPlayCtrlPeer,
    if_index: u32,
    preferred_ip: Option<IpAddr>,
    demoted_ips: &[IpAddr],
    unreachable_ips: &[IpAddr],
) -> Vec<SocketAddr> {
    let mut seen: Vec<IpAddr> = Vec::with_capacity(peer.addrs.len());
    let mut preferred = Vec::new();
    let mut fresh_ll = Vec::new();
    let mut fresh_lo = Vec::new();
    let mut fresh_v4 = Vec::new();
    let mut demoted_ll = Vec::new();
    let mut demoted_lo = Vec::new();
    let mut demoted_v4 = Vec::new();

    for &ip in &peer.addrs {
        if seen.contains(&ip) || unreachable_ips.contains(&ip) {
            continue;
        }
        seen.push(ip);
        let Some((family_rank, sa)) = classify_usable_addr(ip, peer.port, if_index) else {
            continue;
        };
        let is_demoted = demoted_ips.contains(&ip);
        if preferred_ip == Some(ip) && !is_demoted {
            preferred.push(sa);
            continue;
        }
        match (is_demoted, family_rank) {
            (false, 0) => fresh_ll.push(sa),
            (false, 1) => fresh_lo.push(sa),
            (false, _) => fresh_v4.push(sa),
            (true, 0) => demoted_ll.push(sa),
            (true, 1) => demoted_lo.push(sa),
            (true, _) => demoted_v4.push(sa),
        }
    }

    let mut out = Vec::with_capacity(seen.len());
    out.extend(preferred);
    out.extend(fresh_ll);
    out.extend(fresh_lo);
    out.extend(fresh_v4);
    out.extend(demoted_ll);
    out.extend(demoted_lo);
    out.extend(demoted_v4);
    out
}

/// Orders resolved peer IP addresses by connect speed: IPv6 `fe80::` link-local first,
/// then IPv6 loopback (tests), then IPv4. Drops non-link-local global/ULA IPv6 addresses
/// (which can leak from a phone's home-LAN cache and always fail with `ENETUNREACH`).
pub fn prioritized_peer_addrs(peer: &CarPlayCtrlPeer, if_index: u32) -> Vec<SocketAddr> {
    ordered_peer_addrs(peer, if_index, None, &[], &[])
}

#[derive(Debug)]
struct InviteErr {
    message: String,
    unreachable: bool,
    refused: bool,
}

fn is_unreachable_io_err(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::NetworkUnreachable | std::io::ErrorKind::HostUnreachable
    ) || matches!(
        e.raw_os_error(),
        Some(libc::ENETUNREACH | libc::EHOSTUNREACH)
    )
}

fn is_unreachable_errno(errno: libc::c_int) -> bool {
    matches!(errno, libc::ENETUNREACH | libc::EHOSTUNREACH)
}

fn is_refused_io_err(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::ConnectionRefused
        || e.raw_os_error() == Some(libc::ECONNREFUSED)
}

fn is_refused_errno(errno: libc::c_int) -> bool {
    errno == libc::ECONNREFUSED
}

/// Splits `candidates` into sequential parallel-race batches of up to 2 addresses, always pairing
/// the top candidate with the highest-priority candidate of the opposite IP family (`fe80::` +
/// IPv4) when available so Happy-Eyeballs races IPv6 and IPv4 simultaneously with `0 ms` stagger!
pub fn plan_parallel_race_batches(candidates: &[SocketAddr]) -> Vec<Vec<SocketAddr>> {
    let mut remaining: Vec<SocketAddr> = candidates.to_vec();
    let mut batches: Vec<Vec<SocketAddr>> = Vec::new();
    while !remaining.is_empty() {
        let first = remaining.remove(0);
        if remaining.is_empty() {
            batches.push(vec![first]);
            break;
        }
        let other_family_idx = remaining
            .iter()
            .position(|a| a.is_ipv4() != first.is_ipv4())
            .unwrap_or(0);
        let second = remaining.remove(other_family_idx);
        batches.push(vec![first, second]);
    }
    batches
}

struct PendingConnect {
    addr: SocketAddr,
    fd: RawFd,
}

impl Drop for PendingConnect {
    fn drop(&mut self) {
        if self.fd >= 0 {
            unsafe {
                libc::close(self.fd);
            }
        }
    }
}

fn start_nonblocking_tcp_connect(addr: SocketAddr) -> Result<(RawFd, bool), InviteErr> {
    let (domain, storage, salen): (libc::c_int, libc::sockaddr_storage, libc::socklen_t) =
        match addr {
            SocketAddr::V4(v4) => {
                let mut st: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
                let sa = unsafe {
                    &mut *(&mut st as *mut libc::sockaddr_storage as *mut libc::sockaddr_in)
                };
                sa.sin_family = libc::AF_INET as libc::sa_family_t;
                sa.sin_port = v4.port().to_be();
                sa.sin_addr = libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                };
                (
                    libc::AF_INET,
                    st,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
            SocketAddr::V6(v6) => {
                let mut st: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
                let sa = unsafe {
                    &mut *(&mut st as *mut libc::sockaddr_storage as *mut libc::sockaddr_in6)
                };
                sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                sa.sin6_port = v6.port().to_be();
                sa.sin6_flowinfo = v6.flowinfo();
                sa.sin6_addr = libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                };
                sa.sin6_scope_id = v6.scope_id();
                (
                    libc::AF_INET6,
                    st,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        };

    #[cfg(target_os = "linux")]
    let sock_type = libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let sock_type = libc::SOCK_STREAM;

    let fd = unsafe { libc::socket(domain, sock_type, 0) };
    if fd < 0 {
        let e = std::io::Error::last_os_error();
        return Err(InviteErr {
            message: format!("socket {addr}: {e}"),
            unreachable: is_unreachable_io_err(&e),
            refused: false,
        });
    }
    #[cfg(not(target_os = "linux"))]
    unsafe {
        let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }

    let rc = unsafe {
        libc::connect(
            fd,
            &storage as *const libc::sockaddr_storage as *const libc::sockaddr,
            salen,
        )
    };
    if rc == 0 {
        return Ok((fd, true));
    }
    let err = std::io::Error::last_os_error();
    if matches!(
        err.raw_os_error(),
        Some(libc::EINPROGRESS) | Some(libc::EAGAIN)
    ) {
        return Ok((fd, false));
    }
    unsafe {
        libc::close(fd);
    }
    Err(InviteErr {
        message: format!("connect {addr}: {err}"),
        unreachable: is_unreachable_io_err(&err),
        refused: is_refused_io_err(&err),
    })
}

fn finalize_connected_stream(fd: RawFd) -> TcpStream {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFL, flags & !libc::O_NONBLOCK);
        }
        TcpStream::from_raw_fd(fd)
    }
}

enum RaceConnectOutcome {
    Connected {
        addr: SocketAddr,
        stream: TcpStream,
        failures: Vec<(SocketAddr, InviteErr)>,
    },
    AllFailed {
        failures: Vec<(SocketAddr, InviteErr)>,
    },
    Aborted {
        failures: Vec<(SocketAddr, InviteErr)>,
    },
}

/// True `0 ms` parallel Happy-Eyeballs TCP connect race over up to 2 addresses in a single
/// `libc::poll()` loop (zero extra threads!). The first `POLLOUT` with `SO_ERROR == 0` wins and
/// immediately closes the losing socket.
fn connect_parallel_race<F>(
    batch: &[SocketAddr],
    timeout: Duration,
    should_abort: &F,
) -> RaceConnectOutcome
where
    F: Fn() -> bool,
{
    let mut pending: Vec<PendingConnect> = Vec::with_capacity(batch.len());
    let mut failures: Vec<(SocketAddr, InviteErr)> = Vec::new();

    for &addr in batch {
        if should_abort() {
            return RaceConnectOutcome::Aborted { failures };
        }
        match start_nonblocking_tcp_connect(addr) {
            Ok((fd, true)) => {
                // Immediate connect winner -> drop any previously opened pending sockets!
                pending.clear();
                return RaceConnectOutcome::Connected {
                    addr,
                    stream: finalize_connected_stream(fd),
                    failures,
                };
            }
            Ok((fd, false)) => {
                pending.push(PendingConnect { addr, fd });
            }
            Err(err) => {
                failures.push((addr, err));
            }
        }
    }

    let deadline = Instant::now() + timeout;
    while !pending.is_empty() {
        if should_abort() {
            return RaceConnectOutcome::Aborted { failures };
        }
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            for p in pending.drain(..) {
                failures.push((
                    p.addr,
                    InviteErr {
                        message: format!(
                            "connect {}: timed out ({} ms)",
                            p.addr,
                            timeout.as_millis()
                        ),
                        unreachable: false,
                        refused: false,
                    },
                ));
            }
            break;
        }

        let mut pfds: Vec<libc::pollfd> = pending
            .iter()
            .map(|p| libc::pollfd {
                fd: p.fd,
                events: libc::POLLOUT,
                revents: 0,
            })
            .collect();
        let wait_ms = rem.as_millis().min(50) as libc::c_int;
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, wait_ms) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            for p in pending.drain(..) {
                failures.push((
                    p.addr,
                    InviteErr {
                        message: format!("poll {}: {err}", p.addr),
                        unreachable: false,
                        refused: false,
                    },
                ));
            }
            break;
        }
        if rc == 0 {
            continue;
        }

        // Check completed sockets in priority order; first `SO_ERROR == 0` wins!
        let mut idx = 0usize;
        while idx < pending.len() {
            let revents = pfds[idx].revents;
            if revents == 0 {
                idx += 1;
                continue;
            }
            let fd = pending[idx].fd;
            let addr = pending[idx].addr;
            let mut so_err: libc::c_int = 0;
            let mut opt_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            let grc = unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_ERROR,
                    &mut so_err as *mut libc::c_int as *mut libc::c_void,
                    &mut opt_len,
                )
            };
            if grc == 0 && so_err == 0 && (revents & (libc::POLLERR | libc::POLLNVAL)) == 0 {
                let mut winner = pending.remove(idx);
                let win_fd = winner.fd;
                winner.fd = -1; // transfer ownership to TcpStream
                drop(winner);
                // Close all losing pending sockets immediately!
                pending.clear();
                return RaceConnectOutcome::Connected {
                    addr,
                    stream: finalize_connected_stream(win_fd),
                    failures,
                };
            }
            let err_code = if grc != 0 {
                std::io::Error::last_os_error()
                    .raw_os_error()
                    .unwrap_or(libc::EIO)
            } else if so_err != 0 {
                so_err
            } else {
                libc::ECONNREFUSED
            };
            let io_e = std::io::Error::from_raw_os_error(err_code);
            failures.push((
                addr,
                InviteErr {
                    message: format!("connect {addr}: {io_e}"),
                    unreachable: is_unreachable_errno(err_code),
                    refused: grc == 0 && is_refused_errno(so_err),
                },
            ));
            pending.remove(idx);
            pfds.remove(idx);
        }
    }

    RaceConnectOutcome::AllFailed { failures }
}

fn send_invite_on_stream(
    mut stream: TcpStream,
    addr: SocketAddr,
    port: u16,
    receiver_mac: [u8; 6],
) -> Result<String, InviteErr> {
    let _ = stream.set_nodelay(true);
    set_tcp_quickack(stream.as_raw_fd());
    set_socket_qos(stream.as_raw_fd(), 0xC0); // WMM AC_VO (DSCP CS6)
    let _ = stream.set_read_timeout(Some(Duration::from_millis(1500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(1000)));

    let req = build_connect_invite_http(port, receiver_mac);
    stream.write_all(&req).map_err(|e| InviteErr {
        message: format!("write invite {addr}: {e}"),
        unreachable: false,
        refused: false,
    })?;
    let _ = stream.flush();

    let mut resp = Vec::with_capacity(256);
    let mut buf = [0u8; 256];
    while resp.len() < 2048 {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                set_tcp_quickack(stream.as_raw_fd());
                resp.extend_from_slice(&buf[..n]);
                // Return immediately once HTTP response headers finish (never stall waiting for EOF!)
                if resp.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }

    let first_line = std::str::from_utf8(&resp)
        .ok()
        .and_then(|s| s.lines().next())
        .unwrap_or("(empty)")
        .trim()
        .to_string();
    Ok(first_line)
}

fn send_connect_invite_classified(
    addr: SocketAddr,
    port: u16,
    receiver_mac: [u8; 6],
) -> Result<String, InviteErr> {
    let stream =
        TcpStream::connect_timeout(&addr, CTRL_CONNECT_TIMEOUT).map_err(|e| InviteErr {
            message: format!("connect {addr}: {e}"),
            unreachable: is_unreachable_io_err(&e),
            refused: is_refused_io_err(&e),
        })?;
    send_invite_on_stream(stream, addr, port, receiver_mac)
}

/// Performs one synchronous `GET /ctrl-int/1/connect` HTTP invite to `addr` (`CTRL_CONNECT_TIMEOUT`
/// connect, 1.5 s read timeout, returning immediately once `\r\n\r\n` arrives without waiting for EOF).
/// Returns the first HTTP status line on success.
pub fn send_connect_invite(
    addr: SocketAddr,
    port: u16,
    receiver_mac: [u8; 6],
) -> Result<String, String> {
    send_connect_invite_classified(addr, port, receiver_mac).map_err(|e| e.message)
}

/// Stepped retry backoff after a failed or non-200 `/ctrl-int/1/connect` invite:
/// starts at `200 ms` so initial bring-up recovers fast, then backs off to `1500 ms` to prevent
/// 2.4 GHz TCP SYN churn when a peer stops listening.
pub fn invite_error_backoff(consecutive_errors: u8) -> Duration {
    match consecutive_errors {
        0 => Duration::from_millis(200),
        1 => Duration::from_millis(400),
        2 => Duration::from_millis(800),
        _ => Duration::from_millis(1500),
    }
}

struct PeerRecord {
    peer: CarPlayCtrlPeer,
    last_seen: Instant,
    next_try: Instant,
    consecutive_errors: u8,
    preferred_ip: Option<IpAddr>,
    demoted_ips: Vec<IpAddr>,
    unreachable_ips: Vec<IpAddr>,
    refused_ips: Vec<IpAddr>,
    stale_since: Option<Instant>,
    last_invite_ok_at: Option<Instant>,
}

fn push_bounded_unique(list: &mut Vec<IpAddr>, ip: IpAddr) {
    if !list.contains(&ip) {
        if list.len() >= MAX_TRACKED_FAILED_IPS {
            list.remove(0);
        }
        list.push(ip);
    }
}

struct AttemptOutcome<'a> {
    attempted_port: u16,
    succeeded_ip: Option<IpAddr>,
    connected_any: bool,
    got_200: bool,
    unreachable_ips: &'a [IpAddr],
    refused_ips: &'a [IpAddr],
    failed_ips: &'a [IpAddr],
    aborted_by_state: bool,
    now: Instant,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct RecordOutcome {
    remove_key: bool,
    stale_port_evicted: bool,
}

impl PeerRecord {
    fn new(peer: CarPlayCtrlPeer, now: Instant) -> Self {
        Self {
            peer,
            last_seen: now,
            next_try: now,
            consecutive_errors: 0,
            preferred_ip: None,
            demoted_ips: Vec::new(),
            unreachable_ips: Vec::new(),
            refused_ips: Vec::new(),
            stale_since: None,
            last_invite_ok_at: None,
        }
    }

    fn is_excluded_on_port(&self, ip: &IpAddr) -> bool {
        self.unreachable_ips.contains(ip) || self.refused_ips.contains(ip)
    }

    fn candidates(&self, if_index: u32) -> Vec<SocketAddr> {
        let mut excluded = Vec::with_capacity(self.unreachable_ips.len() + self.refused_ips.len());
        excluded.extend_from_slice(&self.unreachable_ips);
        for &ip in &self.refused_ips {
            if !excluded.contains(&ip) {
                excluded.push(ip);
            }
        }
        ordered_peer_addrs(
            &self.peer,
            if_index,
            self.preferred_ip,
            &self.demoted_ips,
            &excluded,
        )
    }

    fn has_usable_remaining_addr(&self) -> bool {
        self.peer.addrs.iter().any(|&ip| {
            classify_usable_addr(ip, self.peer.port, 0).is_some() && !self.is_excluded_on_port(&ip)
        })
    }

    fn on_refresh(&mut self, peer: CarPlayCtrlPeer, now: Instant) {
        self.last_seen = now;
        if self.peer.port != peer.port {
            // Fresh SRV port = brand-new `_carplay-ctrl._tcp` listener; reset per-port history.
            self.peer = peer;
            self.preferred_ip = None;
            self.demoted_ips.clear();
            self.unreachable_ips.clear();
            self.refused_ips.clear();
            self.stale_since = None;
            self.last_invite_ok_at = None;
            self.consecutive_errors = 0;
            self.next_try = now;
            return;
        }
        let has_fresh_non_demoted = peer.addrs.iter().any(|ip| {
            classify_usable_addr(*ip, peer.port, 0).is_some()
                && !self.peer.addrs.contains(ip)
                && !self.demoted_ips.contains(ip)
                && !self.is_excluded_on_port(ip)
        });
        self.peer = peer;
        if !self.unreachable_ips.is_empty() || !self.refused_ips.is_empty() {
            let unreach = &self.unreachable_ips;
            let refused = &self.refused_ips;
            self.peer
                .addrs
                .retain(|ip| !unreach.contains(ip) && !refused.contains(ip));
        }
        if self.has_usable_remaining_addr() {
            self.stale_since = None;
        }
        let recently_invited_ok = self
            .last_invite_ok_at
            .is_some_and(|t| now.saturating_duration_since(t) < INVITE_OK_COOLDOWN);
        if has_fresh_non_demoted && !recently_invited_ok {
            // Newly discovered working candidate (e.g. DHCP IPv4 arriving after `fe80::` timed out):
            // wake immediately while preserving `demoted_ips` so the fresh candidate is tried first!
            self.next_try = now;
            self.consecutive_errors = 0;
        }
    }

    /// Applies the outcome of one invite pass for `outcome.attempted_port`.
    ///
    /// - When all candidates on this port failed with `ENETUNREACH`/`EHOSTUNREACH` (no refusals),
    ///   signals `remove_key = true` so the dead entry is dropped immediately.
    /// - When all reachable candidates failed with `ECONNREFUSED` (no timeouts/connect successes),
    ///   evicts all refused candidates on this port, arms a bounded `STALE_PORT_TOMBSTONE_TTL`
    ///   tombstone so stale mDNS echoes of the closed ephemeral port cannot re-trigger retries,
    ///   and signals `stale_port_evicted = true` so the caller can issue one rate-limited mDNS
    ///   browse query for the peer's new ephemeral port.
    fn record_attempt_outcome(&mut self, outcome: AttemptOutcome<'_>) -> RecordOutcome {
        if self.peer.port != outcome.attempted_port {
            return RecordOutcome::default();
        }
        for &ip in outcome.unreachable_ips {
            push_bounded_unique(&mut self.unreachable_ips, ip);
            if self.preferred_ip == Some(ip) {
                self.preferred_ip = None;
            }
        }
        for &ip in outcome.refused_ips {
            push_bounded_unique(&mut self.refused_ips, ip);
            if self.preferred_ip == Some(ip) {
                self.preferred_ip = None;
            }
        }
        if !outcome.unreachable_ips.is_empty() || !outcome.refused_ips.is_empty() {
            self.peer.addrs.retain(|ip| {
                !outcome.unreachable_ips.contains(ip) && !outcome.refused_ips.contains(ip)
            });
        }
        for &ip in outcome.failed_ips {
            push_bounded_unique(&mut self.demoted_ips, ip);
            if self.preferred_ip == Some(ip) {
                self.preferred_ip = None;
            }
        }
        if let Some(ok_ip) = outcome.succeeded_ip {
            self.preferred_ip = Some(ok_ip);
            self.demoted_ips.retain(|&ip| ip != ok_ip);
            self.unreachable_ips.retain(|&ip| ip != ok_ip);
            self.refused_ips.retain(|&ip| ip != ok_ip);
            self.stale_since = None;
            if let Some(pos) = self.peer.addrs.iter().position(|&ip| ip == ok_ip) {
                let ip = self.peer.addrs.remove(pos);
                self.peer.addrs.insert(0, ip);
            }
        }

        if !self.has_usable_remaining_addr() {
            let all_refused = !outcome.aborted_by_state
                && !outcome.connected_any
                && outcome.failed_ips.is_empty()
                && !outcome.refused_ips.is_empty();
            if all_refused {
                self.stale_since = Some(outcome.now);
                return RecordOutcome {
                    remove_key: false,
                    stale_port_evicted: true,
                };
            }
            return RecordOutcome {
                remove_key: true,
                stale_port_evicted: false,
            };
        }
        if outcome.got_200 {
            self.consecutive_errors = 0;
            self.last_invite_ok_at = Some(outcome.now);
            self.next_try = outcome.now + INVITE_OK_COOLDOWN;
        } else if outcome.aborted_by_state {
            self.next_try = outcome.now + Duration::from_millis(200);
        } else {
            let delay = invite_error_backoff(self.consecutive_errors);
            self.consecutive_errors = self.consecutive_errors.saturating_add(1);
            self.next_try = outcome.now + delay;
        }
        RecordOutcome::default()
    }
}

type StalePortCallback = Arc<dyn Fn(&str, u16) + Send + Sync>;

/// Thread-safe handle feeding discovered `_carplay-ctrl._tcp` peers into the background inviter.
#[derive(Clone)]
pub struct CarPlayCtrlInviter {
    peers: Arc<(Mutex<HashMap<String, PeerRecord>>, Condvar)>,
    iface_state: Arc<Mutex<([u8; 6], u32)>>,
    pause_until: Arc<Mutex<Option<Instant>>>,
    on_stale_port: Arc<Mutex<Option<StalePortCallback>>>,
}

impl CarPlayCtrlInviter {
    pub fn spawn<FSup, FLog>(
        receiver_mac: [u8; 6],
        if_index: u32,
        session_ctl: ActiveSessionControl,
        stop: Arc<AtomicBool>,
        should_suppress: FSup,
        on_log: FLog,
    ) -> Self
    where
        FSup: Fn() -> bool + Send + 'static,
        FLog: Fn(&str) + Send + 'static,
    {
        let peers: Arc<(Mutex<HashMap<String, PeerRecord>>, Condvar)> =
            Arc::new((Mutex::new(HashMap::new()), Condvar::new()));
        let iface_state = Arc::new(Mutex::new((receiver_mac, if_index)));
        let pause_until: Arc<Mutex<Option<Instant>>> = Arc::new(Mutex::new(None));
        let on_stale_port: Arc<Mutex<Option<StalePortCallback>>> = Arc::new(Mutex::new(None));
        let peers_t = Arc::clone(&peers);
        let iface_t = Arc::clone(&iface_state);
        let pause_t = Arc::clone(&pause_until);
        let stale_cb_t = Arc::clone(&on_stale_port);

        let on_log = Arc::new(Mutex::new(on_log));
        let on_log_t = Arc::clone(&on_log);

        if let Err(e) = thread::Builder::new()
            .name("cprx-cp-ctrl".into())
            .spawn(move || {
                let on_log = move |msg: &str| {
                    if let Ok(f) = on_log_t.lock() {
                        f(msg);
                    }
                };
                let is_paused = |p: &Mutex<Option<Instant>>| {
                    p.lock()
                        .ok()
                        .and_then(|g| *g)
                        .is_some_and(|until| Instant::now() < until)
                };
                while !stop.load(Ordering::Relaxed) {
                    if session_ctl.is_active() || should_suppress() || is_paused(&pause_t) {
                        let (lock, cv) = &*peers_t;
                        if let Ok(g) = lock.lock() {
                            let _ = cv.wait_timeout(g, Duration::from_millis(100));
                        }
                        continue;
                    }

                    let (cur_mac, cur_if_index) = iface_t
                        .lock()
                        .map(|g| *g)
                        .unwrap_or((receiver_mac, if_index));

                    // Select any peer due for an invite attempt (prune peers unseen > 60 s and
                    // expired stale-port tombstones > STALE_PORT_TOMBSTONE_TTL).
                    let due_peer: Option<(String, String, u16, Vec<SocketAddr>)> = {
                        let (lock, cv) = &*peers_t;
                        let Ok(mut map) = lock.lock() else {
                            break;
                        };
                        let now = Instant::now();
                        map.retain(|_, rec| {
                            let unseen_ok =
                                now.saturating_duration_since(rec.last_seen) < Duration::from_secs(60);
                            let tombstone_ok = rec.stale_since.is_none_or(|t| {
                                now.saturating_duration_since(t) < STALE_PORT_TOMBSTONE_TTL
                            });
                            unseen_ok && tombstone_ok
                        });
                        let found_key = map
                            .iter()
                            .find(|(_, rec)| {
                                now >= rec.next_try && !rec.candidates(cur_if_index).is_empty()
                            })
                            .map(|(k, _)| k.clone());
                        if let Some(k) = found_key {
                            let rec = map.get_mut(&k).unwrap();
                            rec.next_try = now + Duration::from_millis(1200);
                            let candidates = rec.candidates(cur_if_index);
                            Some((k, rec.peer.instance.clone(), rec.peer.port, candidates))
                        } else {
                            let _ = cv.wait_timeout(map, Duration::from_millis(50));
                            None
                        }
                    };

                    if let Some((key, peer_instance, peer_port, candidates)) = due_peer {
                        if session_ctl.is_active() || should_suppress() || is_paused(&pause_t) {
                            continue;
                        }
                        let mut got_200 = false;
                        let mut connected_any = false;
                        let mut succeeded_ip: Option<IpAddr> = None;
                        let mut unreachable_ips: Vec<IpAddr> = Vec::new();
                        let mut refused_ips: Vec<IpAddr> = Vec::new();
                        let mut failed_ips: Vec<IpAddr> = Vec::new();
                        let mut aborted_by_state = false;
                        let should_abort_invite = || {
                            stop.load(Ordering::Relaxed)
                                || session_ctl.is_active()
                                || should_suppress()
                                || is_paused(&pause_t)
                        };
                        let batches = plan_parallel_race_batches(&candidates);
                        for batch in batches {
                            if should_abort_invite() {
                                aborted_by_state = true;
                                break;
                            }
                            let record_failures = |errs: Vec<(SocketAddr, InviteErr)>,
                                                   unreachable: &mut Vec<IpAddr>,
                                                   refused: &mut Vec<IpAddr>,
                                                   failed: &mut Vec<IpAddr>| {
                                for (faddr, ferr) in errs {
                                    if ferr.unreachable {
                                        unreachable.push(faddr.ip());
                                    } else if ferr.refused {
                                        refused.push(faddr.ip());
                                    } else {
                                        failed.push(faddr.ip());
                                    }
                                    on_log(&format!(
                                        "CARPLAY_CTRL_INVITE_ERR: peer={} addr={} err={}",
                                        peer_instance, faddr, ferr.message
                                    ));
                                }
                            };
                            match connect_parallel_race(
                                &batch,
                                CTRL_CONNECT_TIMEOUT,
                                &should_abort_invite,
                            ) {
                                RaceConnectOutcome::Connected {
                                    addr,
                                    stream,
                                    failures,
                                } => {
                                    connected_any = true;
                                    record_failures(
                                        failures,
                                        &mut unreachable_ips,
                                        &mut refused_ips,
                                        &mut failed_ips,
                                    );
                                    match send_invite_on_stream(stream, addr, peer_port, cur_mac) {
                                        Ok(status) => {
                                            if status.contains("200") {
                                                got_200 = true;
                                                succeeded_ip = Some(addr.ip());
                                            }
                                            on_log(&format!(
                                                "CARPLAY_CTRL_INVITE: peer={} addr={} dev_id={} status=\"{}\"",
                                                peer_instance,
                                                addr,
                                                mac_bytes_to_u48_decimal(cur_mac),
                                                status
                                            ));
                                            break;
                                        }
                                        Err(err) => {
                                            if err.unreachable {
                                                unreachable_ips.push(addr.ip());
                                            } else if err.refused {
                                                refused_ips.push(addr.ip());
                                            } else {
                                                failed_ips.push(addr.ip());
                                            }
                                            on_log(&format!(
                                                "CARPLAY_CTRL_INVITE_ERR: peer={} addr={} err={}",
                                                peer_instance, addr, err.message
                                            ));
                                        }
                                    }
                                }
                                RaceConnectOutcome::AllFailed { failures } => {
                                    record_failures(
                                        failures,
                                        &mut unreachable_ips,
                                        &mut refused_ips,
                                        &mut failed_ips,
                                    );
                                }
                                RaceConnectOutcome::Aborted { failures } => {
                                    record_failures(
                                        failures,
                                        &mut unreachable_ips,
                                        &mut refused_ips,
                                        &mut failed_ips,
                                    );
                                    aborted_by_state = true;
                                    break;
                                }
                            }
                        }
                        let mut stale_evicted = false;
                        let (lock, _) = &*peers_t;
                        if let Ok(mut map) = lock.lock() {
                            let outcome = map
                                .get_mut(&key)
                                .map(|rec| {
                                    rec.record_attempt_outcome(AttemptOutcome {
                                        attempted_port: peer_port,
                                        succeeded_ip,
                                        connected_any,
                                        got_200,
                                        unreachable_ips: &unreachable_ips,
                                        refused_ips: &refused_ips,
                                        failed_ips: &failed_ips,
                                        aborted_by_state,
                                        now: Instant::now(),
                                    })
                                })
                                .unwrap_or_default();
                            if outcome.remove_key {
                                map.remove(&key);
                            }
                            stale_evicted = outcome.stale_port_evicted;
                        }
                        if stale_evicted {
                            on_log(&format!(
                                "CARPLAY_CTRL_STALE_PORT: peer={} port={} action=evict_and_browse",
                                peer_instance, peer_port
                            ));
                            let cb = stale_cb_t.lock().ok().and_then(|g| g.clone());
                            if let Some(cb) = cb {
                                cb(&peer_instance, peer_port);
                            }
                        }
                    }
                }
            })
            && let Ok(f) = on_log.lock()
        {
            f(&format!(
                "CARPLAY_CTRL_INVITE_ERR: failed to spawn cprx-cp-ctrl thread: {e}"
            ));
        }

        Self {
            peers,
            iface_state,
            pause_until,
            on_stale_port,
        }
    }

    /// Registers a callback invoked once whenever all reachable candidates of a cached
    /// `(peer, port)` fail with `ECONNREFUSED`, allowing the mDNS responder to send one
    /// rate-limited `_carplay-ctrl._tcp` browse query for the peer's fresh ephemeral port.
    pub fn set_on_stale_port<F>(&self, cb: F)
    where
        F: Fn(&str, u16) + Send + Sync + 'static,
    {
        if let Ok(mut g) = self.on_stale_port.lock() {
            *g = Some(Arc::new(cb));
        }
    }

    /// Updates live `(receiver_mac, if_index)` once `wlan0` is ready after early boot.
    pub fn update_iface(&self, receiver_mac: [u8; 6], if_index: u32) {
        if let Ok(mut g) = self.iface_state.lock() {
            *g = (receiver_mac, if_index);
        }
    }

    /// Clears all cached `_carplay-ctrl._tcp` peers immediately (called on explicit
    /// `DisconnectSession`, `SetPairingMode(true)`, `ForgetDevice`, and `ClearPairings`)
    /// so a disconnected phone is never re-invited from stale cache entries.
    pub fn clear_peers(&self) {
        let (lock, cv) = &*self.peers;
        if let Ok(mut map) = lock.lock() {
            map.clear();
            cv.notify_one();
        }
    }

    /// Temporarily pauses outbound invites (e.g. while an RTSP handshake is already in flight
    /// prior to Pair-Verify M4 so duplicate `/ctrl-int/1/connect` requests never disrupt setup).
    pub fn pause_for(&self, dur: Duration) {
        let next = Instant::now() + dur;
        if let Ok(mut g) = self.pause_until.lock() {
            *g = Some(match *g {
                Some(prev) if prev > next => prev,
                _ => next,
            });
        }
    }

    /// Returns `true` while an explicit handshake pause (`pause_for`) is active.
    pub fn is_paused(&self) -> bool {
        self.pause_until
            .lock()
            .ok()
            .and_then(|g| *g)
            .is_some_and(|until| Instant::now() < until)
    }

    /// Clears any temporary handshake pause and wakes the inviter immediately.
    pub fn clear_pause(&self) {
        if let Ok(mut g) = self.pause_until.lock() {
            *g = None;
        }
        let (lock, cv) = &*self.peers;
        if let Ok(_g) = lock.lock() {
            cv.notify_one();
        }
    }

    /// Registers or refreshes a resolved `_carplay-ctrl._tcp` peer and wakes the inviter immediately.
    pub fn on_peer(&self, peer: CarPlayCtrlPeer) {
        if peer.port == 0 || peer.addrs.is_empty() {
            return;
        }
        let (lock, cv) = &*self.peers;
        if let Ok(mut map) = lock.lock() {
            let now = Instant::now();
            match map.get_mut(&peer.instance) {
                Some(rec) => rec.on_refresh(peer, now),
                None => {
                    map.insert(peer.instance.clone(), PeerRecord::new(peer, now));
                }
            }
            cv.notify_one();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn mac_to_u48_decimal_matches_exact_wire_vectors() {
        assert_eq!(
            mac_bytes_to_u48_decimal([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]),
            187_723_572_702_975
        );
        assert_eq!(
            mac_bytes_to_u48_decimal([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
            73_588_229_205
        );

        let http = String::from_utf8(build_connect_invite_http(
            50867,
            [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
        ))
        .unwrap();
        assert!(http.starts_with("GET /ctrl-int/1/connect HTTP/1.1\r\n"));
        assert!(http.contains("Host: carplay:50867\r\n"));
        assert!(http.contains("AirPlay-Receiver-Device-ID: 187723572702975\r\n"));
        assert!(http.ends_with("Connection: close\r\n\r\n"));
    }

    #[test]
    fn prioritizes_fe80_link_local_before_ipv4() {
        let peer = CarPlayCtrlPeer {
            instance: "iPhone._carplay-ctrl._tcp.local".into(),
            bt_id: None,
            port: 50867,
            addrs: vec![
                IpAddr::V4(Ipv4Addr::new(192, 168, 100, 103)),
                IpAddr::V6(Ipv6Addr::new(
                    0xfe80, 0, 0, 0, 0xcd7, 0x26a8, 0x647a, 0xec6f,
                )),
            ],
        };
        let ordered = prioritized_peer_addrs(&peer, 3);
        assert_eq!(ordered.len(), 2);
        match ordered[0] {
            SocketAddr::V6(v6) => assert_eq!(v6.scope_id(), 3),
            _ => panic!("expected link-local IPv6 first"),
        }
        assert!(ordered[1].is_ipv4());
    }

    #[test]
    fn prioritized_peer_addrs_drops_global_and_ula_ipv6_keeping_link_local_and_ipv4() {
        let peer = CarPlayCtrlPeer {
            instance: "iPhone._carplay-ctrl._tcp.local".into(),
            bt_id: None,
            port: 51286,
            addrs: vec![
                IpAddr::V6(Ipv6Addr::new(
                    0xfd00, 0x1234, 0x200, 0, 0x0001, 0x0002, 0x0003, 0x0004,
                )),
                IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x0001, 0x0002, 0, 0, 0, 1)),
                IpAddr::V4(Ipv4Addr::new(192, 168, 100, 103)),
                IpAddr::V6(Ipv6Addr::new(
                    0xfe80, 0, 0, 0, 0x00aa, 0x00bb, 0x00cc, 0x00dd,
                )),
            ],
        };
        let ordered = prioritized_peer_addrs(&peer, 2);
        assert_eq!(ordered.len(), 2);
        assert_eq!(
            ordered[0],
            SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::new(0xfe80, 0, 0, 0, 0x00aa, 0x00bb, 0x00cc, 0x00dd),
                51286,
                0,
                2
            ))
        );
        assert_eq!(
            ordered[1],
            SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 100, 103)), 51286)
        );
    }

    #[test]
    fn invite_error_backoff_steps_and_caps_cleanly() {
        assert_eq!(invite_error_backoff(0), Duration::from_millis(200));
        assert_eq!(invite_error_backoff(1), Duration::from_millis(400));
        assert_eq!(invite_error_backoff(2), Duration::from_millis(800));
        assert_eq!(invite_error_backoff(3), Duration::from_millis(1500));
        assert_eq!(invite_error_backoff(10), Duration::from_millis(1500));
    }

    #[test]
    fn ctrl_inviter_respects_suppression_clear_peers_and_handshake_pause() {
        use std::net::TcpListener;
        use std::sync::atomic::AtomicU32;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();

        let hits = Arc::new(AtomicU32::new(0));
        let hits_srv = Arc::clone(&hits);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let _srv = thread::spawn(move || {
            while !stop_srv.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        hits_srv.fetch_add(1, Ordering::SeqCst);
                        let mut b = [0u8; 256];
                        let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
                        let _ = s.read(&mut b);
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                    }
                    Err(_) => thread::sleep(Duration::from_millis(10)),
                }
            }
        });

        let suppressed = Arc::new(AtomicBool::new(true));
        let sup_c = Arc::clone(&suppressed);
        let inviter = CarPlayCtrlInviter::spawn(
            [0x02, 0x11, 0x22, 0x33, 0x44, 0x56],
            0,
            ActiveSessionControl::new(),
            Arc::clone(&stop),
            move || sup_c.load(Ordering::SeqCst),
            |_| {},
        );

        let peer = CarPlayCtrlPeer {
            instance: "BenchPhone._carplay-ctrl._tcp.local".into(),
            bt_id: None,
            port,
            addrs: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        };

        // 1) While suppressed, cached peer MUST NOT be invited!
        inviter.on_peer(peer.clone());
        thread::sleep(Duration::from_millis(180));
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        // 2) clear_peers() + un-suppress MUST NOT invite the evicted peer!
        inviter.clear_peers();
        suppressed.store(false, Ordering::SeqCst);
        thread::sleep(Duration::from_millis(180));
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        // 3) pause_for() suppresses duplicate invites while handshake is in flight;
        //    clear_pause() immediately allows the invite to succeed!
        inviter.pause_for(Duration::from_secs(5));
        inviter.on_peer(peer);
        thread::sleep(Duration::from_millis(180));
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        inviter.clear_pause();
        for _ in 0..40 {
            if hits.load(Ordering::SeqCst) >= 1 {
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
        assert!(
            hits.load(Ordering::SeqCst) >= 1,
            "inviter must connect once unpaused & unsuppressed"
        );

        stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn ctrl_inviter_recovers_immediately_when_peer_updates_port_and_replaces_dead_addrs() {
        use std::net::TcpListener;
        use std::sync::atomic::AtomicU32;

        // Grab an unused port for the stale announcement, then a live listener on a new port
        let dead_port = {
            let tmp = TcpListener::bind("127.0.0.1:0").unwrap();
            tmp.local_addr().unwrap().port()
        };
        let live_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let live_port = live_listener.local_addr().unwrap().port();
        live_listener.set_nonblocking(true).unwrap();

        let hits = Arc::new(AtomicU32::new(0));
        let hits_srv = Arc::clone(&hits);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let _srv = thread::spawn(move || {
            while !stop_srv.load(Ordering::Relaxed) {
                match live_listener.accept() {
                    Ok((mut s, _)) => {
                        hits_srv.fetch_add(1, Ordering::SeqCst);
                        let mut b = [0u8; 256];
                        let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
                        let _ = s.read(&mut b);
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                    }
                    Err(_) => thread::sleep(Duration::from_millis(10)),
                }
            }
        });

        let inviter = CarPlayCtrlInviter::spawn(
            [0x02, 0x11, 0x22, 0x33, 0x44, 0x56],
            0,
            ActiveSessionControl::new(),
            Arc::clone(&stop),
            || false,
            |_| {},
        );

        // Stale discovery with dead port + unroutable home-LAN IPv6
        inviter.on_peer(CarPlayCtrlPeer {
            instance: "iPhone._carplay-ctrl._tcp.local".into(),
            bt_id: None,
            port: dead_port,
            addrs: vec![
                IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x0001, 0x0002, 0, 0, 0, 1)),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
            ],
        });
        thread::sleep(Duration::from_millis(80));
        assert_eq!(hits.load(Ordering::SeqCst), 0);

        // Fresh post-roam discovery updates port + live address -> resets backoff and invites immediately!
        inviter.on_peer(CarPlayCtrlPeer {
            instance: "iPhone._carplay-ctrl._tcp.local".into(),
            bt_id: None,
            port: live_port,
            addrs: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        });
        for _ in 0..40 {
            if hits.load(Ordering::SeqCst) >= 1 {
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
        assert!(
            hits.load(Ordering::SeqCst) >= 1,
            "inviter must immediately invite when fresh SRV port & live addr arrive"
        );

        stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn sticky_demotion_preferred_ip_and_cooldown_survive_mdns_refreshes() {
        assert_eq!(CTRL_CONNECT_TIMEOUT, Duration::from_millis(1200));

        let fe80 = IpAddr::V6(Ipv6Addr::new(
            0xfe80, 0, 0, 0, 0x04ee, 0x2e10, 0xf22c, 0xc03e,
        ));
        let v4 = IpAddr::V4(Ipv4Addr::new(192, 168, 100, 103));
        let stale_lan = IpAddr::V4(Ipv4Addr::new(10, 94, 20, 103));
        let t0 = Instant::now();

        // 1) Initial announcement with only fe80:: -> fe80:: times out and is demoted.
        let mut rec = PeerRecord::new(
            CarPlayCtrlPeer {
                instance: "iPhone._carplay-ctrl._tcp.local".into(),
                bt_id: None,
                port: 51422,
                addrs: vec![fe80],
            },
            t0,
        );
        assert_eq!(rec.candidates(2).len(), 1);
        assert!(rec.candidates(2)[0].is_ipv6());

        let out1 = rec.record_attempt_outcome(AttemptOutcome {
            attempted_port: 51422,
            succeeded_ip: None,
            connected_any: false,
            got_200: false,
            unreachable_ips: &[],
            refused_ips: &[],
            failed_ips: &[fe80],
            aborted_by_state: false,
            now: t0 + CTRL_CONNECT_TIMEOUT,
        });
        assert!(!out1.remove_key && !out1.stale_port_evicted);
        assert_eq!(rec.demoted_ips, vec![fe80]);
        assert_eq!(rec.consecutive_errors, 1);

        // 2) Follow-up mDNS packet adds DHCP IPv4 alongside the timed-out fe80:: ->
        //    wakes immediately (next_try == now) AND orders IPv4 strictly ahead of demoted fe80::!
        let t1 = t0 + Duration::from_millis(1250);
        rec.on_refresh(
            CarPlayCtrlPeer {
                instance: "iPhone._carplay-ctrl._tcp.local".into(),
                bt_id: None,
                port: 51422,
                addrs: vec![fe80, v4],
            },
            t1,
        );
        assert_eq!(rec.next_try, t1);
        assert_eq!(rec.consecutive_errors, 0);
        let cands = rec.candidates(2);
        assert_eq!(cands.len(), 2);
        assert_eq!(cands[0], SocketAddr::new(v4, 51422));
        assert_eq!(
            cands[1],
            SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::new(0xfe80, 0, 0, 0, 0x04ee, 0x2e10, 0xf22c, 0xc03e),
                51422,
                0,
                2
            ))
        );

        // 3) IPv4 succeeds (200 OK) while stale_lan was unreachable -> IPv4 pinned first,
        //    fe80:: remains demoted, and INVITE_OK_COOLDOWN suppresses immediate re-invites.
        let t2 = t1 + Duration::from_millis(15);
        let out2 = rec.record_attempt_outcome(AttemptOutcome {
            attempted_port: 51422,
            succeeded_ip: Some(v4),
            connected_any: true,
            got_200: true,
            unreachable_ips: &[stale_lan],
            refused_ips: &[],
            failed_ips: &[],
            aborted_by_state: false,
            now: t2,
        });
        assert!(!out2.remove_key && !out2.stale_port_evicted);
        assert_eq!(rec.preferred_ip, Some(v4));
        assert_eq!(rec.next_try, t2 + INVITE_OK_COOLDOWN);

        // 4) Follow-up mDNS refresh within INVITE_OK_COOLDOWN re-announcing [fe80, v4, stale_lan]
        //    MUST NOT reset next_try, MUST NOT promote fe80::, and MUST drop stale_lan!
        let t3 = t2 + Duration::from_millis(50);
        rec.on_refresh(
            CarPlayCtrlPeer {
                instance: "iPhone._carplay-ctrl._tcp.local".into(),
                bt_id: None,
                port: 51422,
                addrs: vec![fe80, v4, stale_lan],
            },
            t3,
        );
        assert_eq!(rec.next_try, t2 + INVITE_OK_COOLDOWN);
        let cands_after = rec.candidates(2);
        assert_eq!(cands_after.len(), 2);
        assert_eq!(cands_after[0], SocketAddr::new(v4, 51422));
        assert!(cands_after[1].is_ipv6());

        // 5) Fresh SRV port resets demotion/cooldown/preferred history cleanly.
        let t4 = t3 + Duration::from_millis(10);
        rec.on_refresh(
            CarPlayCtrlPeer {
                instance: "iPhone._carplay-ctrl._tcp.local".into(),
                bt_id: None,
                port: 51999,
                addrs: vec![v4, fe80],
            },
            t4,
        );
        assert_eq!(rec.next_try, t4);
        assert!(rec.demoted_ips.is_empty());
        assert!(rec.preferred_ip.is_none());
        assert!(rec.candidates(2)[0].is_ipv6());
    }

    #[test]
    fn ctrl_inviter_fails_over_to_ipv4_and_suppresses_duplicate_invite_after_200_ok() {
        use std::net::TcpListener;
        use std::sync::atomic::AtomicU32;

        // Bind strictly IPv4 loopback so `[::1]:port` fails immediately while `127.0.0.1:port`
        // answers 200 OK — proving fast failover + sticky demotion + zero duplicate invites.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();

        let hits = Arc::new(AtomicU32::new(0));
        let hits_srv = Arc::clone(&hits);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let _srv = thread::spawn(move || {
            while !stop_srv.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        hits_srv.fetch_add(1, Ordering::SeqCst);
                        let mut b = [0u8; 256];
                        let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
                        let _ = s.read(&mut b);
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                    }
                    Err(_) => thread::sleep(Duration::from_millis(5)),
                }
            }
        });

        let inviter = CarPlayCtrlInviter::spawn(
            [0x02, 0x11, 0x22, 0x33, 0x44, 0x56],
            0,
            ActiveSessionControl::new(),
            Arc::clone(&stop),
            || false,
            |_| {},
        );

        let t_start = Instant::now();
        inviter.on_peer(CarPlayCtrlPeer {
            instance: "FailoverPhone._carplay-ctrl._tcp.local".into(),
            bt_id: None,
            port,
            addrs: vec![
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
            ],
        });
        for _ in 0..80 {
            if hits.load(Ordering::SeqCst) >= 1 {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert!(
            t_start.elapsed() < Duration::from_millis(500),
            "IPv6 -> IPv4 failover must succeed quickly, took {:?}",
            t_start.elapsed()
        );

        // Follow-up mDNS refreshes adding/reordering addrs on the same port right after 200 OK
        // MUST NOT trigger a duplicate /ctrl-int/1/connect invite!
        inviter.on_peer(CarPlayCtrlPeer {
            instance: "FailoverPhone._carplay-ctrl._tcp.local".into(),
            bt_id: None,
            port,
            addrs: vec![
                IpAddr::V6(Ipv6Addr::LOCALHOST),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)),
            ],
        });
        thread::sleep(Duration::from_millis(220));
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "mDNS refresh after 200 OK must not fire duplicate invite within cooldown"
        );

        stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn parallel_happy_eyeballs_pairs_v6_and_v4_and_connects_with_zero_penalty() {
        let ll1: SocketAddr = "[fe80::1]:50000".parse().unwrap();
        let ll2: SocketAddr = "[fe80::2]:50000".parse().unwrap();
        let v4: SocketAddr = "192.168.100.103:50000".parse().unwrap();
        // Top fe80:: MUST be paired immediately with top IPv4 at t=0 (not fe80::1 + fe80::2!)
        let batches = plan_parallel_race_batches(&[ll1, ll2, v4]);
        assert_eq!(batches, vec![vec![ll1, v4], vec![ll2]]);

        // Live loopback race: bind one closed port (refused) + one live HTTP 200 OK listener on IPv4;
        // race them simultaneously in `connect_parallel_race` and verify < 150 ms win (zero 1,200 ms wait!).
        let dead_sock = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead_sock.local_addr().unwrap();
        drop(dead_sock);

        let live_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let live_addr = live_listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            if let Ok((mut s, _)) = live_listener.accept() {
                let mut buf = [0u8; 512];
                let _ = s.read(&mut buf);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            }
        });

        let t0 = Instant::now();
        match connect_parallel_race(&[dead_addr, live_addr], CTRL_CONNECT_TIMEOUT, &|| false) {
            RaceConnectOutcome::Connected {
                addr,
                stream,
                failures: _,
            } => {
                assert_eq!(addr, live_addr);
                let status = send_invite_on_stream(
                    stream,
                    addr,
                    live_addr.port(),
                    [0x02, 0x11, 0x22, 0x33, 0x44, 0x56],
                )
                .unwrap();
                assert!(status.contains("200"), "status={status}");
                assert!(
                    t0.elapsed() < Duration::from_millis(150),
                    "parallel race should win immediately without sequential timeout, took {:?}",
                    t0.elapsed()
                );
            }
            RaceConnectOutcome::AllFailed { failures } => {
                panic!(
                    "expected live_addr to win parallel race, failures: {}",
                    failures.len()
                )
            }
            RaceConnectOutcome::Aborted { .. } => panic!("unexpected abort"),
        }
        let _ = srv.join();
    }

    #[test]
    fn ctrl_inviter_completes_slow_power_save_peer_without_premature_abort() {
        use std::net::TcpListener;
        use std::sync::atomic::AtomicU32;

        assert_eq!(CTRL_CONNECT_TIMEOUT, Duration::from_millis(1200));

        // Simulate a client waking slowly from 802.11 Power Save (~450 ms, well above the old
        // 350 ms ceiling yet comfortably inside CTRL_CONNECT_TIMEOUT = 1,200 ms).
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();

        let hits = Arc::new(AtomicU32::new(0));
        let hits_srv = Arc::clone(&hits);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let srv = thread::spawn(move || {
            while !stop_srv.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut s, _)) => {
                        hits_srv.fetch_add(1, Ordering::SeqCst);
                        let mut b = [0u8; 256];
                        let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
                        let _ = s.read(&mut b);
                        thread::sleep(Duration::from_millis(450));
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                    }
                    Err(_) => thread::sleep(Duration::from_millis(5)),
                }
            }
        });

        let logs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let logs_cb = Arc::clone(&logs);
        let inviter = CarPlayCtrlInviter::spawn(
            [0x02, 0x11, 0x22, 0x33, 0x44, 0x56],
            0,
            ActiveSessionControl::new(),
            Arc::clone(&stop),
            || false,
            move |msg| {
                if let Ok(mut g) = logs_cb.lock() {
                    g.push(msg.to_string());
                }
            },
        );

        inviter.on_peer(CarPlayCtrlPeer {
            instance: "PowerSavePhone._carplay-ctrl._tcp.local".into(),
            bt_id: None,
            port,
            addrs: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        });

        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            let done = logs
                .lock()
                .ok()
                .is_some_and(|g| g.iter().any(|l| l.contains("CARPLAY_CTRL_INVITE:")));
            if done {
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }

        stop.store(true, Ordering::SeqCst);
        let _ = srv.join();

        assert_eq!(hits.load(Ordering::SeqCst), 1);
        let captured = logs.lock().unwrap();
        assert!(
            captured
                .iter()
                .any(|l| l.contains("CARPLAY_CTRL_INVITE:") && l.contains("200 OK")),
            "expected HTTP 200 OK invite completion, got: {captured:?}"
        );
        assert!(
            !captured
                .iter()
                .any(|l| l.contains("CARPLAY_CTRL_INVITE_ERR")),
            "slow power-save peer must complete cleanly with zero errors, got: {captured:?}"
        );
    }

    #[test]
    fn stale_port_econnrefused_evicts_immediately_triggers_single_browse_and_recovers_on_new_port()
    {
        use std::net::TcpListener;
        use std::sync::atomic::AtomicU32;

        // 1) Dead ephemeral port (guaranteed ECONNREFUSED on 127.0.0.1) + fresh live port.
        let dead_port = {
            let tmp = TcpListener::bind("127.0.0.1:0").unwrap();
            tmp.local_addr().unwrap().port()
        };
        let live_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let live_port = live_listener.local_addr().unwrap().port();
        live_listener.set_nonblocking(true).unwrap();

        let live_hits = Arc::new(AtomicU32::new(0));
        let live_hits_srv = Arc::clone(&live_hits);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_srv = Arc::clone(&stop);
        let srv = thread::spawn(move || {
            while !stop_srv.load(Ordering::Relaxed) {
                match live_listener.accept() {
                    Ok((mut s, _)) => {
                        live_hits_srv.fetch_add(1, Ordering::SeqCst);
                        let mut b = [0u8; 256];
                        let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
                        let _ = s.read(&mut b);
                        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                    }
                    Err(_) => thread::sleep(Duration::from_millis(5)),
                }
            }
        });

        let logs: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let logs_cb = Arc::clone(&logs);
        let stale_refreshes = Arc::new(AtomicU32::new(0));
        let stale_refreshes_cb = Arc::clone(&stale_refreshes);

        let inviter = CarPlayCtrlInviter::spawn(
            [0x02, 0x11, 0x22, 0x33, 0x44, 0x56],
            0,
            ActiveSessionControl::new(),
            Arc::clone(&stop),
            || false,
            move |msg| {
                if let Ok(mut g) = logs_cb.lock() {
                    g.push(msg.to_string());
                }
            },
        );
        inviter.set_on_stale_port(move |_peer, port| {
            assert_eq!(port, dead_port);
            stale_refreshes_cb.fetch_add(1, Ordering::SeqCst);
        });

        // 2) Feed stale cached port (including a filtered non-usable global IPv6 alongside the
        //    live loopback IP) -> MUST attempt ONCE, evict immediately, trigger exactly 1 mDNS
        //    browse callback, and NEVER hammer dead_port across 650 ms (previously 3 retries)!
        let stale_peer = CarPlayCtrlPeer {
            instance: "DrivePhone._carplay-ctrl._tcp.local".into(),
            bt_id: None,
            port: dead_port,
            addrs: vec![
                IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0x0001, 0x0002, 0, 0, 0, 1)),
                IpAddr::V4(Ipv4Addr::LOCALHOST),
            ],
        };
        inviter.on_peer(stale_peer.clone());

        for _ in 0..60 {
            if stale_refreshes.load(Ordering::SeqCst) >= 1 {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            stale_refreshes.load(Ordering::SeqCst),
            1,
            "ECONNREFUSED on all candidates must trigger exactly 1 mDNS refresh"
        );

        // Even if a stale mDNS cache echoes the exact same dead_port, MUST NOT retry it!
        inviter.on_peer(stale_peer);
        thread::sleep(Duration::from_millis(650));

        let err_count_before_new_port = logs
            .lock()
            .unwrap()
            .iter()
            .filter(|l| l.contains("CARPLAY_CTRL_INVITE_ERR"))
            .count();
        assert_eq!(
            err_count_before_new_port, 1,
            "dead port must be probed exactly once with zero retry storm"
        );
        assert_eq!(stale_refreshes.load(Ordering::SeqCst), 1);

        // 3) Fresh mDNS SRV arrives with new ephemeral live_port -> clears tombstone & gets 200 OK!
        inviter.on_peer(CarPlayCtrlPeer {
            instance: "DrivePhone._carplay-ctrl._tcp.local".into(),
            bt_id: None,
            port: live_port,
            addrs: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        });
        for _ in 0..60 {
            if live_hits.load(Ordering::SeqCst) >= 1 {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(live_hits.load(Ordering::SeqCst), 1);

        stop.store(true, Ordering::SeqCst);
        let _ = srv.join();

        let captured = logs.lock().unwrap();
        assert!(
            captured
                .iter()
                .any(|l| l.contains("CARPLAY_CTRL_STALE_PORT:")
                    && l.contains(&dead_port.to_string())),
            "expected CARPLAY_CTRL_STALE_PORT diagnostic, got: {captured:?}"
        );
        assert!(
            captured
                .iter()
                .any(|l| l.contains("CARPLAY_CTRL_INVITE:") && l.contains("200 OK")),
            "expected immediate 200 OK on fresh ephemeral port, got: {captured:?}"
        );
    }
}
