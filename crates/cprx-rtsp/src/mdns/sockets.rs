// SPDX-License-Identifier: GPL-3.0-or-later
//! Linux multicast UDP (`224.0.0.251` / `ff02::fb`) and `NETLINK_ROUTE` socket setup helpers.

use super::netlink::{NetlinkRouteWake, parse_netlink_route_events};
use super::{MDNS_MCAST_V4, MDNS_MCAST_V6, MDNS_PORT};
use cprx_os::socket::{create_cloexec_v6_socket, setsockopt_val};
use std::ffi::CString;
use std::io;
use std::net::{Ipv4Addr, UdpSocket};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};

fn bind_socket_to_device(fd: RawFd, iface: &str) -> io::Result<()> {
    let c_iface = CString::new(iface)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "iface contains NUL"))?;
    // SAFETY: `fd` is a valid open socket descriptor and `c_iface` is a valid NUL-terminated
    // C string whose byte length (including NUL) is passed to `SO_BINDTODEVICE`.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            c_iface.as_ptr().cast(),
            c_iface.as_bytes_with_nul().len() as libc::socklen_t,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub(super) fn bind_mdns_v4(iface: &str, if_index: u32, ipv4: Ipv4Addr) -> io::Result<UdpSocket> {
    // SAFETY: Standard Linux `AF_INET` `SOCK_DGRAM | SOCK_CLOEXEC` socket creation.
    let raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` was just returned by `libc::socket` (>= 0) and is exclusively owned here.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let sock_fd = fd.as_raw_fd();
    let one: libc::c_int = 1;
    setsockopt_val(sock_fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, &one)?;
    setsockopt_val(sock_fd, libc::SOL_SOCKET, libc::SO_REUSEPORT, &one)?;
    bind_socket_to_device(sock_fd, iface)?;

    let addr = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: MDNS_PORT.to_be(),
        sin_addr: libc::in_addr { s_addr: 0 },
        sin_zero: [0; 8],
    };
    // SAFETY: `addr` is a properly initialized `sockaddr_in` with matching byte size.
    let rc = unsafe {
        libc::bind(
            sock_fd,
            (&raw const addr).cast(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }

    let mreq = libc::ip_mreqn {
        imr_multiaddr: libc::in_addr {
            s_addr: u32::from(MDNS_MCAST_V4).to_be(),
        },
        imr_address: libc::in_addr {
            s_addr: u32::from(ipv4).to_be(),
        },
        imr_ifindex: if_index as libc::c_int,
    };
    let ttl: libc::c_int = 255;
    setsockopt_val(sock_fd, libc::IPPROTO_IP, libc::IP_ADD_MEMBERSHIP, &mreq)?;
    setsockopt_val(sock_fd, libc::IPPROTO_IP, libc::IP_MULTICAST_IF, &mreq)?;
    setsockopt_val(sock_fd, libc::IPPROTO_IP, libc::IP_MULTICAST_TTL, &ttl)?;

    let sock = UdpSocket::from(fd);
    sock.set_nonblocking(true)?;
    Ok(sock)
}

pub(super) fn bind_mdns_v6(iface: &str, if_index: u32) -> io::Result<UdpSocket> {
    let fd = create_cloexec_v6_socket(libc::SOCK_DGRAM)?;
    let sock_fd = fd.as_raw_fd();
    let one: libc::c_int = 1;
    setsockopt_val(sock_fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, &one)?;
    setsockopt_val(sock_fd, libc::SOL_SOCKET, libc::SO_REUSEPORT, &one)?;
    setsockopt_val(sock_fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, &one)?;
    bind_socket_to_device(sock_fd, iface)?;

    // SAFETY: `sockaddr_in6` is a plain C struct safe to zero-initialize before setting fields.
    let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
    addr.sin6_port = MDNS_PORT.to_be();
    // SAFETY: `addr` is a properly initialized `sockaddr_in6` with matching byte size.
    let rc = unsafe {
        libc::bind(
            sock_fd,
            (&raw const addr).cast(),
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }

    let mreq = libc::ipv6_mreq {
        ipv6mr_multiaddr: libc::in6_addr {
            s6_addr: MDNS_MCAST_V6.octets(),
        },
        ipv6mr_interface: if_index,
    };
    let hops: libc::c_int = 255;
    let idx: libc::c_uint = if_index;
    setsockopt_val(
        sock_fd,
        libc::IPPROTO_IPV6,
        libc::IPV6_ADD_MEMBERSHIP,
        &mreq,
    )?;
    setsockopt_val(sock_fd, libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_IF, &idx)?;
    setsockopt_val(
        sock_fd,
        libc::IPPROTO_IPV6,
        libc::IPV6_MULTICAST_HOPS,
        &hops,
    )?;

    let sock = UdpSocket::from(fd);
    sock.set_nonblocking(true)?;
    Ok(sock)
}

pub(super) struct OwnedNlFd(OwnedFd);

impl OwnedNlFd {
    pub(super) fn as_raw_fd(&self) -> RawFd {
        self.0.as_raw_fd()
    }

    /// Drains all currently queued `NETLINK_ROUTE` datagrams without blocking.
    pub(super) fn drain_route_events(&self, cur_if_index: u32) -> NetlinkRouteWake {
        let mut nl_wake = NetlinkRouteWake::default();
        let mut nl_buf = [0u8; 4096];
        loop {
            // SAFETY: `self.0` is an open non-blocking `AF_NETLINK` fd; `nl_buf` is valid for writes.
            let n = unsafe {
                libc::recv(
                    self.0.as_raw_fd(),
                    nl_buf.as_mut_ptr().cast(),
                    nl_buf.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ENOBUFS) {
                    nl_wake.iface_addr_changed = true;
                    continue;
                }
                break;
            }
            if n == 0 {
                break;
            }
            nl_wake.merge(parse_netlink_route_events(
                &nl_buf[..n as usize],
                cur_if_index,
            ));
        }
        nl_wake
    }
}

/// Polls IPv6 UDP, IPv4 UDP, `NETLINK_ROUTE`, and control wake descriptors for `POLLIN`,
/// returning the Netlink `revents` bitmask. Any `-1` descriptor is ignored by POSIX `poll(2)`.
pub(super) fn poll_mdns_and_netlink(
    v6_fd: RawFd,
    v4_fd: RawFd,
    nl_fd: RawFd,
    wake_fd: RawFd,
    poll_ms: libc::c_int,
) -> libc::c_short {
    let mut pfds = [
        libc::pollfd {
            fd: v6_fd,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: v4_fd,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: nl_fd,
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: wake_fd,
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    // SAFETY: `pfds` is a valid stack array of 4 `pollfd` entries with live or `-1` descriptors.
    let _ = unsafe { libc::poll(pfds.as_mut_ptr(), 4, poll_ms) };
    pfds[2].revents
}

pub(super) fn open_netlink_route_monitor() -> io::Result<OwnedNlFd> {
    // SAFETY: Standard Linux `AF_NETLINK` `NETLINK_ROUTE` non-blocking cloexec socket creation.
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            libc::NETLINK_ROUTE,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` was returned by `libc::socket` (>= 0) and is uniquely owned here.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    // SAFETY: `sockaddr_nl` is a plain C struct safe to zero-initialize before setting fields.
    let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    sa.nl_groups =
        (libc::RTMGRP_NEIGH | libc::RTMGRP_IPV4_IFADDR | libc::RTMGRP_IPV6_IFADDR) as u32;
    // SAFETY: `fd` is open and `sa` is a valid `sockaddr_nl` of exact size.
    let rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&raw const sa).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(OwnedNlFd(fd))
}
