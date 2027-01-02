// SPDX-License-Identifier: GPL-3.0-or-later
//! Dual-stack IPv6/IPv4 TCP/UDP socket helpers, WMM QoS / TCP keepalive / quickack tuning,
//! IPv4-mapped IPv6 normalization, and symlink-safe Unix domain socket binding.

use std::fs;
use std::io;
use std::net::{IpAddr, TcpListener, UdpSocket};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixDatagram, UnixListener};
use std::path::{Path, PathBuf};

/// Resilient 2.4 GHz wireless TCP keepalive parameters (`10 s` idle + `5 × 3 s` probes = `25 s`,
/// with `TCP_USER_TIMEOUT = 20 s` so transient combo-radio interference bursts never kill healthy
/// streams while silent half-open Wi-Fi blackholes still tear down cleanly).
pub const TCP_KEEPIDLE_SECS: i32 = 10;
pub const TCP_KEEPINTVL_SECS: i32 = 3;
pub const TCP_KEEPCNT_PROBES: i32 = 5;
pub const TCP_USER_TIMEOUT_MS: u32 = 20_000;

/// Normalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to plain IPv4 so dual-stack UDP/TCP
/// peer comparisons match reliably across IPv4 and IPv6 sockets.
#[inline]
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

/// Checked typed wrapper around POSIX `setsockopt(2)`.
pub fn setsockopt_val<T>(
    fd: RawFd,
    level: libc::c_int,
    name: libc::c_int,
    val: &T,
) -> io::Result<()> {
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

/// Creates a close-on-exec `AF_INET6` socket of `sock_type` (`SOCK_STREAM` or `SOCK_DGRAM`).
pub fn create_cloexec_v6_socket(sock_type: libc::c_int) -> io::Result<OwnedFd> {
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

/// Binds an IPv6 socket to the wildcard address `[::]:port`.
pub fn bind_wildcard_v6(fd: RawFd, port: u16) -> io::Result<()> {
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
pub fn bind_dual_stack_udp_qos(tos: Option<i32>) -> io::Result<UdpSocket> {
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

/// Performs a one-shot Linux trailing-ACK flush on bulk-receive TCP sockets: `TCP_QUICKACK = 1`
/// immediately flushes any pending odd-segment delayed ACK at end-of-frame (preventing 40 ms
/// `TCP_DELACK_MIN` stalls against peer TLP), then `TCP_QUICKACK = 0` immediately restores
/// kernel pingpong mode so multi-segment bulk frames keep standard 1:2 ACK decimation instead
/// of flooding half-duplex wireless links with 1:1 standalone ACKs.
#[inline]
pub fn flush_tcp_quickack(fd: RawFd) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let one: libc::c_int = 1;
        let zero: libc::c_int = 0;
        setsockopt_val(fd, libc::IPPROTO_TCP, libc::TCP_QUICKACK, &one)?;
        setsockopt_val(fd, libc::IPPROTO_TCP, libc::TCP_QUICKACK, &zero)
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

/// Creates or validates a runtime directory (`0750`), failing closed if it is a symlink or file.
pub fn ensure_dir_safe(dir: &Path) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if !meta.file_type().is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("path is not a real directory: {}", dir.display()),
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
        }
        Err(e) => return Err(e),
    }
    if !matches!(dir.to_str(), Some("/" | "/tmp" | "/var/tmp" | "/run")) {
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o750));
    }
    Ok(())
}

fn prepare_socket_path(path: &Path, kind_label: &str) -> io::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_dir_safe(parent)?;
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "refusing to unlink non-socket {kind_label} path: {}",
                        path.display()
                    ),
                ));
            }
            fs::remove_file(path)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    Ok(())
}

/// Binds a non-blocking Unix `SOCK_STREAM` listener at `path` (`0660`), refusing to traverse
/// symlinked parent directories or unlink symlinks/non-socket files. Returns the listener paired
/// with an inode-verified [`SocketPathGuard`] so post-bind setup errors never leak the socket path.
pub fn bind_unix_stream_safe(path: &Path) -> io::Result<(UnixListener, SocketPathGuard)> {
    prepare_socket_path(path, "stream")?;
    let listener = UnixListener::bind(path)?;
    let guard = SocketPathGuard::capture(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
    listener.set_nonblocking(true)?;
    Ok((listener, guard))
}

/// Binds a non-blocking Unix `SOCK_DGRAM` socket at `path` (`0660`), refusing to traverse
/// symlinked parent directories or unlink symlinks/non-socket files. Returns the socket paired
/// with an inode-verified [`SocketPathGuard`] so post-bind setup errors never leak the socket path.
pub fn bind_unix_dgram_safe(path: &Path) -> io::Result<(UnixDatagram, SocketPathGuard)> {
    prepare_socket_path(path, "datagram")?;
    let sock = UnixDatagram::bind(path)?;
    let guard = SocketPathGuard::capture(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
    sock.set_nonblocking(true)?;
    Ok((sock, guard))
}

/// RAII guard that unlinks a bound Unix domain socket path on drop strictly when the path still
/// refers to the exact `(st_dev, st_ino)` socket inode bound by this instance.
pub struct SocketPathGuard {
    path: PathBuf,
    dev: u64,
    ino: u64,
}

impl SocketPathGuard {
    fn capture(path: &Path) -> io::Result<Self> {
        let meta = fs::symlink_metadata(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            dev: meta.dev(),
            ino: meta.ino(),
        })
    }
}

impl Drop for SocketPathGuard {
    fn drop(&mut self) {
        if let Ok(meta) = fs::symlink_metadata(&self.path)
            && meta.file_type().is_socket()
            && meta.dev() == self.dev
            && meta.ino() == self.ino
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn normalize_ip_unmaps_ipv4_mapped_v6() {
        let v4 = Ipv4Addr::new(192, 0, 2, 10);
        let mapped = v4.to_ipv6_mapped();
        assert_eq!(normalize_ip(IpAddr::V6(mapped)), IpAddr::V4(v4));
        assert_eq!(normalize_ip(IpAddr::V4(v4)), IpAddr::V4(v4));
        let ll = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
        assert_eq!(normalize_ip(IpAddr::V6(ll)), IpAddr::V6(ll));
    }

    #[test]
    fn unix_dgram_bind_refuses_symlinks_and_guard_unlinks_sockets() {
        let dir = std::env::temp_dir().join(format!("cprx-os-sock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let reg = dir.join("regular.txt");
        fs::write(&reg, b"keep-me").unwrap();
        assert!(bind_unix_dgram_safe(&reg).is_err());
        assert_eq!(fs::read(&reg).unwrap(), b"keep-me");

        let link = dir.join("symlink.sock");
        std::os::unix::fs::symlink(&reg, &link).unwrap();
        assert!(bind_unix_dgram_safe(&link).is_err());
        assert_eq!(fs::read(&reg).unwrap(), b"keep-me");

        let real_target = dir.join("real_target");
        fs::create_dir_all(&real_target).unwrap();
        let sym_dir = dir.join("symlink_dir");
        std::os::unix::fs::symlink(&real_target, &sym_dir).unwrap();
        assert!(bind_unix_dgram_safe(&sym_dir.join("hid.sock")).is_err());
        assert!(!real_target.join("hid.sock").exists());

        let sock_path = dir.join("test.sock");
        {
            let (_sock, _guard) = bind_unix_dgram_safe(&sock_path).unwrap();
            let mode = fs::symlink_metadata(&sock_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o660);
        }
        assert!(!sock_path.exists());

        // Replacing the socket path with a newer socket (distinct inode) must NOT be unlinked
        // when the older SocketPathGuard drops.
        let replaced_path = dir.join("replaced.sock");
        let (old_sock, old_guard) = bind_unix_dgram_safe(&replaced_path).unwrap();
        let (new_sock, new_guard) = bind_unix_dgram_safe(&replaced_path).unwrap();
        drop(old_guard);
        drop(old_sock);
        assert!(
            replaced_path.exists(),
            "old guard must not unlink replacement socket inode"
        );
        drop(new_guard);
        drop(new_sock);
        assert!(!replaced_path.exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
