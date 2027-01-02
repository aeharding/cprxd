// SPDX-License-Identifier: GPL-3.0-or-later
//! Dual-stack TCP listener setup, WMM QoS / DSCP socket helpers, TCP keepalive / quickack,
//! and Linux `TCP_INFO` diagnostics.

use std::io;
use std::net::{TcpListener, UdpSocket};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};

/// Resilient 2.4 GHz wireless TCP keepalive parameters (`10 s` idle + `5 × 3 s` probes = `25 s`,
/// with `TCP_USER_TIMEOUT = 20 s` so transient combo-radio interference bursts never kill healthy
/// streams while silent half-open Wi-Fi blackholes still tear down cleanly).
pub const TCP_KEEPIDLE_SECS: i32 = 10;
pub const TCP_KEEPINTVL_SECS: i32 = 3;
pub const TCP_KEEPCNT_PROBES: i32 = 5;
pub const TCP_USER_TIMEOUT_MS: u32 = 20_000;

/// Linux `TCP_INFO` snapshot sampled from the Reverse Event TCP socket (`cprx-events`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EventTcpInfo {
    pub rtt_us: u32,
    pub rttvar_us: u32,
    pub retrans: u32,
    pub total_retrans: u32,
    pub unacked: u32,
    pub snd_cwnd: u32,
}

/// Queries Linux `TCP_INFO` metrics (`rtt`, `rttvar`, `retrans`, `total_retrans`, `unacked`,
/// `snd_cwnd`) from a live TCP socket fd with `offset_of!`-guarded length validation.
#[cfg(target_os = "linux")]
pub fn query_event_tcp_info(fd: RawFd) -> Option<EventTcpInfo> {
    // SAFETY: `libc::tcp_info` is a C POD struct of integer fields where all-zero is valid.
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
    // SAFETY: `info` points to writable `tcp_info` storage of `len` bytes; `getsockopt` writes
    // at most `len` bytes and updates `len` to the actual kernel struct size returned.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            (&mut info as *mut libc::tcp_info).cast::<libc::c_void>(),
            &mut len,
        )
    };
    let min_len = (std::mem::offset_of!(libc::tcp_info, tcpi_rtt) + std::mem::size_of::<u32>())
        .max(std::mem::offset_of!(libc::tcp_info, tcpi_rttvar) + std::mem::size_of::<u32>())
        .max(std::mem::offset_of!(libc::tcp_info, tcpi_retrans) + std::mem::size_of::<u32>())
        .max(std::mem::offset_of!(libc::tcp_info, tcpi_total_retrans) + std::mem::size_of::<u32>())
        .max(std::mem::offset_of!(libc::tcp_info, tcpi_unacked) + std::mem::size_of::<u32>())
        .max(std::mem::offset_of!(libc::tcp_info, tcpi_snd_cwnd) + std::mem::size_of::<u32>());
    if rc == 0 && (len as usize) >= min_len {
        Some(EventTcpInfo {
            rtt_us: info.tcpi_rtt,
            rttvar_us: info.tcpi_rttvar,
            retrans: info.tcpi_retrans,
            total_retrans: info.tcpi_total_retrans,
            unacked: info.tcpi_unacked,
            snd_cwnd: info.tcpi_snd_cwnd,
        })
    } else {
        None
    }
}

/// Non-Linux stub returning `None` (no Linux `TCP_INFO` struct layout).
#[cfg(not(target_os = "linux"))]
pub fn query_event_tcp_info(_fd: RawFd) -> Option<EventTcpInfo> {
    None
}

fn setsockopt_val<T>(fd: RawFd, level: libc::c_int, name: libc::c_int, val: &T) -> io::Result<()> {
    // SAFETY: `val` is a valid initialized value of `size_of::<T>()` bytes and `setsockopt`
    // reads at most `socklen_t` bytes without retaining the pointer.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (val as *const T).cast::<libc::c_void>(),
            std::mem::size_of::<T>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn create_cloexec_v6_socket(sock_type: libc::c_int) -> io::Result<OwnedFd> {
    #[cfg(target_os = "linux")]
    // SAFETY: `libc::socket` takes primitive integer arguments and returns a new fd or -1.
    let raw = unsafe { libc::socket(libc::AF_INET6, sock_type | libc::SOCK_CLOEXEC, 0) };
    #[cfg(not(target_os = "linux"))]
    // SAFETY: `libc::socket` takes primitive integer arguments and returns a new fd or -1.
    let raw = unsafe { libc::socket(libc::AF_INET6, sock_type, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a freshly created, uniquely owned socket descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    #[cfg(not(target_os = "linux"))]
    {
        // SAFETY: `fd` is a valid open socket descriptor owned by this function.
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` is a valid open socket descriptor owned by this function.
        if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(fd)
}

fn bind_wildcard_v6(fd: RawFd, port: u16) -> io::Result<()> {
    // SAFETY: `libc::sockaddr_in6` is a C POD address struct; all-zero selects `[::]` wildcard.
    let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
    addr.sin6_port = port.to_be();
    // SAFETY: `addr` is a properly initialized `sockaddr_in6` with matching byte length.
    let rc = unsafe {
        libc::bind(
            fd,
            (&addr as *const libc::sockaddr_in6).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Binds a dual-stack IPv6+IPv4 TCP listener (`[::]:port` with `IPV6_V6ONLY = 0`), setting
/// `TCP_NODELAY = 1` and optional WMM QoS (`IP_TOS` / `IPV6_TCLASS` / Linux `SO_PRIORITY`)
/// strictly BEFORE `listen()` so kernel-generated `SYN-ACK` packets inherit QoS on frame 0.
pub fn bind_dual_stack_tcp_qos(port: u16, tos: Option<i32>) -> io::Result<TcpListener> {
    let fd = create_cloexec_v6_socket(libc::SOCK_STREAM)?;
    let raw = fd.as_raw_fd();
    let one: libc::c_int = 1;
    let zero: libc::c_int = 0;
    setsockopt_val(raw, libc::SOL_SOCKET, libc::SO_REUSEADDR, &one)?;
    setsockopt_val(raw, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, &zero)?;
    setsockopt_val(raw, libc::IPPROTO_TCP, libc::TCP_NODELAY, &one)?;
    if let Some(t) = tos {
        set_socket_qos(raw, t)?;
    }
    bind_wildcard_v6(raw, port)?;
    // SAFETY: `raw` is an open, bound TCP socket owned exclusively by `fd`.
    if unsafe { libc::listen(raw, 8) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(TcpListener::from(fd))
}

/// Binds a dual-stack IPv6+IPv4 UDP socket (`[::]:0` with `IPV6_V6ONLY = 0`) and optional
/// WMM QoS (`IP_TOS` / `IPV6_TCLASS` / Linux `SO_PRIORITY`).
pub(crate) fn bind_dual_stack_udp_qos(tos: Option<i32>) -> io::Result<UdpSocket> {
    let fd = create_cloexec_v6_socket(libc::SOCK_DGRAM)?;
    let raw = fd.as_raw_fd();
    let zero: libc::c_int = 0;
    setsockopt_val(raw, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, &zero)?;
    if let Some(t) = tos {
        set_socket_qos(raw, t)?;
    }
    bind_wildcard_v6(raw, 0)?;
    Ok(UdpSocket::from(fd))
}

fn is_family_mismatch_errno(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::EINVAL | libc::ENOPROTOOPT | libc::EAFNOSUPPORT)
    )
}

/// Applies `IP_TOS` and/or `IPV6_TCLASS` WMM DSCP marking (`0xC0` AC_VO, `0x80` AC_VI, `0x00` AC_BE),
/// plus Linux `SO_PRIORITY` (`6` for `AC_VO` `0xC0`, `5` for `AC_VI` `0x80`) so wireless
/// qdisc/driver queues classify IPv4 and IPv6 sockets reliably even if DSCP mapping varies.
pub fn set_socket_qos(fd: RawFd, tos: i32) -> io::Result<()> {
    let val: libc::c_int = tos;
    // Set both IPV6_TCLASS (for IPv6/dual-stack) and IP_TOS (for IPv4/v4-mapped).
    let v6_res = setsockopt_val(fd, libc::IPPROTO_IPV6, libc::IPV6_TCLASS, &val);
    let v4_res = setsockopt_val(fd, libc::IPPROTO_IP, libc::IP_TOS, &val);
    match (v6_res, v4_res) {
        (Ok(()), Ok(())) => {}
        (Ok(()), Err(e)) | (Err(e), Ok(())) if is_family_mismatch_errno(&e) => {}
        (Err(e), _) | (Ok(()), Err(e)) => return Err(e),
    }
    #[cfg(target_os = "linux")]
    if let Some(prio) = match tos {
        0xC0 => Some(6 as libc::c_int),
        0x80 => Some(5 as libc::c_int),
        _ => None,
    } {
        setsockopt_val(fd, libc::SOL_SOCKET, libc::SO_PRIORITY, &prio)?;
    }
    Ok(())
}

/// Re-arms Linux one-shot `TCP_QUICKACK` to avoid 40 ms delayed-ACK stalls.
pub fn set_tcp_quickack(fd: RawFd) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let one: libc::c_int = 1;
        setsockopt_val(fd, libc::IPPROTO_TCP, libc::TCP_QUICKACK, &one)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = fd;
        Ok(())
    }
}

/// Enables kernel TCP keepalive (`10 s` idle + `5 x 3 s` probes = `25 s`) and Linux
/// `TCP_USER_TIMEOUT = 20 s` so transient 2.4 GHz Wi-Fi congestion bursts never drop live
/// sessions while genuinely dead half-open Wi-Fi blackholes still tear down cleanly.
pub fn set_tcp_keepalive(fd: RawFd) -> io::Result<()> {
    let one: libc::c_int = 1;
    setsockopt_val(fd, libc::SOL_SOCKET, libc::SO_KEEPALIVE, &one)?;
    #[cfg(target_os = "linux")]
    {
        let idle: libc::c_int = TCP_KEEPIDLE_SECS;
        let intvl: libc::c_int = TCP_KEEPINTVL_SECS;
        let cnt: libc::c_int = TCP_KEEPCNT_PROBES;
        let user_to_ms: libc::c_uint = TCP_USER_TIMEOUT_MS;
        setsockopt_val(fd, libc::IPPROTO_TCP, libc::TCP_KEEPIDLE, &idle)?;
        setsockopt_val(fd, libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, &intvl)?;
        setsockopt_val(fd, libc::IPPROTO_TCP, libc::TCP_KEEPCNT, &cnt)?;
        setsockopt_val(fd, libc::IPPROTO_TCP, libc::TCP_USER_TIMEOUT, &user_to_ms)?;
    }
    Ok(())
}
