// SPDX-License-Identifier: GPL-3.0-or-later
//! Non-blocking POSIX TCP socket setup, `OwnedFd` descriptor guard, and errno classification for
//! `_carplay-ctrl._tcp` invites.

use std::net::{SocketAddr, TcpStream};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};

#[derive(Debug)]
pub(super) struct InviteErr {
    pub(super) message: String,
    pub(super) unreachable: bool,
    pub(super) refused: bool,
}

pub(super) fn is_unreachable_io_err(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::NetworkUnreachable | std::io::ErrorKind::HostUnreachable
    ) || matches!(
        e.raw_os_error(),
        Some(libc::ENETUNREACH | libc::EHOSTUNREACH)
    )
}

pub(super) fn is_unreachable_errno(errno: libc::c_int) -> bool {
    matches!(errno, libc::ENETUNREACH | libc::EHOSTUNREACH)
}

pub(super) fn is_refused_io_err(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::ConnectionRefused
        || e.raw_os_error() == Some(libc::ECONNREFUSED)
}

pub(super) fn is_refused_errno(errno: libc::c_int) -> bool {
    errno == libc::ECONNREFUSED
}

pub(super) struct PendingConnect {
    pub(super) addr: SocketAddr,
    pub(super) fd: OwnedFd,
}

fn build_sockaddr(addr: SocketAddr) -> (libc::c_int, libc::sockaddr_storage, libc::socklen_t) {
    match addr {
        SocketAddr::V4(v4) => {
            // SAFETY: `libc::sockaddr_storage` is a plain-old-data C struct for which all-zero
            // bytes are valid, and POSIX guarantees size and alignment sufficient for `sockaddr_in`.
            let mut st: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            // SAFETY: `st` is uniquely borrowed and properly aligned for `libc::sockaddr_in`.
            let sa = unsafe { &mut *(&raw mut st).cast::<libc::sockaddr_in>() };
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
            // SAFETY: `libc::sockaddr_storage` is a plain-old-data C struct for which all-zero
            // bytes are valid, and POSIX guarantees size and alignment sufficient for `sockaddr_in6`.
            let mut st: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            // SAFETY: `st` is uniquely borrowed and properly aligned for `libc::sockaddr_in6`.
            let sa = unsafe { &mut *(&raw mut st).cast::<libc::sockaddr_in6>() };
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
    }
}

pub(super) fn start_nonblocking_tcp_connect(
    addr: SocketAddr,
) -> Result<(OwnedFd, bool), InviteErr> {
    let (domain, storage, salen) = build_sockaddr(addr);

    #[cfg(target_os = "linux")]
    let sock_type = libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
    #[cfg(not(target_os = "linux"))]
    let sock_type = libc::SOCK_STREAM;

    // SAFETY: Standard POSIX `socket(2)` syscall with scalar domain/type/protocol arguments.
    let raw = unsafe { libc::socket(domain, sock_type, 0) };
    if raw < 0 {
        let e = std::io::Error::last_os_error();
        return Err(InviteErr {
            message: format!("socket {addr}: {e}"),
            unreachable: is_unreachable_io_err(&e),
            refused: false,
        });
    }
    // SAFETY: `raw` is a freshly created, uniquely owned socket descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    #[cfg(not(target_os = "linux"))]
    // SAFETY: `fd` is a valid open socket FD just created above and exclusively owned here.
    unsafe {
        let _ = libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC);
        let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
        if flags >= 0 {
            let _ = libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }

    // SAFETY: `fd` is an open socket FD, `storage` is initialized for `domain`, and `salen`
    // matches the initialized address length.
    let rc = unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&raw const storage).cast::<libc::sockaddr>(),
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
    Err(InviteErr {
        message: format!("connect {addr}: {err}"),
        unreachable: is_unreachable_io_err(&err),
        refused: is_refused_io_err(&err),
    })
}

pub(super) fn finalize_connected_stream(fd: OwnedFd) -> TcpStream {
    // SAFETY: `fd` is a live connected TCP socket FD exclusively owned here.
    unsafe {
        let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
        if flags >= 0 {
            let _ = libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags & !libc::O_NONBLOCK);
        }
    }
    TcpStream::from(fd)
}
