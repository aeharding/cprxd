// SPDX-License-Identifier: GPL-3.0-or-later
//! Dual-stack Screen TCP listener/tuning, Linux `TCP_INFO` telemetry, VPU Unix stream sink,
//! monotonic clock, and stoppable exact-read helper.

use super::VPU_SOCK_SNDBUF;
use cprx_os::socket::{
    bind_dual_stack_tcp_qos, flush_tcp_quickack, set_socket_qos, set_tcp_keepalive, setsockopt_val,
};
pub(super) use cprx_os::time::mono_us;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub(super) struct VpuSink(UnixStream);

impl VpuSink {
    pub(super) fn open(sock_path: &Path) -> io::Result<Self> {
        let sock = UnixStream::connect(sock_path)?;
        sock.set_write_timeout(Some(Duration::from_millis(500)))?;
        let snd = VPU_SOCK_SNDBUF;
        setsockopt_val(sock.as_raw_fd(), libc::SOL_SOCKET, libc::SO_SNDBUF, &snd)?;
        Ok(Self(sock))
    }

    pub(super) fn write_frame(&mut self, framed: &[u8]) -> io::Result<()> {
        self.0.write_all(framed)
    }
}

/// Linux `TCP_INFO` snapshot sampled from the active Screen H.264 TCP socket for `SCREEN_CADENCE`.
///
/// Note: on a receive-only video socket, `rtt_us`/`rttvar_us` reflect the initial SYN-ACK handshake
/// estimate and `retrans` counts outbound retransmits, whereas `rcv_rtt_us` and `rcv_ooopack` track
/// live receiver-side RTT and inbound out-of-order / lost-and-retransmitted video segments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScreenTcpMetrics {
    pub rtt_us: u32,
    pub rttvar_us: u32,
    pub rcv_rtt_us: u32,
    pub rcv_space: u32,
    pub retrans: u32,
    pub rcv_ooopack: Option<u32>,
}

#[cfg(target_os = "linux")]
pub(super) fn query_screen_tcp_metrics(fd: RawFd) -> Option<ScreenTcpMetrics> {
    // SAFETY: `libc::tcp_info` is a plain-old-data C struct where all-zero bits are valid.
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
    // SAFETY: `fd` is a valid TCP socket fd, `&mut info` has exact capacity `len` bytes.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            (&raw mut info).cast::<libc::c_void>(),
            &mut len,
        )
    };
    let min_len = (std::mem::offset_of!(libc::tcp_info, tcpi_rtt) + std::mem::size_of::<u32>())
        .max(std::mem::offset_of!(libc::tcp_info, tcpi_rttvar) + std::mem::size_of::<u32>())
        .max(std::mem::offset_of!(libc::tcp_info, tcpi_rcv_rtt) + std::mem::size_of::<u32>())
        .max(std::mem::offset_of!(libc::tcp_info, tcpi_rcv_space) + std::mem::size_of::<u32>())
        .max(std::mem::offset_of!(libc::tcp_info, tcpi_total_retrans) + std::mem::size_of::<u32>());
    if rc == 0 && (len as usize) >= min_len {
        #[cfg(target_env = "gnu")]
        let rcv_ooopack = {
            let ooo_end =
                std::mem::offset_of!(libc::tcp_info, tcpi_rcv_ooopack) + std::mem::size_of::<u32>();
            ((len as usize) >= ooo_end).then_some(info.tcpi_rcv_ooopack)
        };
        #[cfg(not(target_env = "gnu"))]
        let rcv_ooopack = None;
        Some(ScreenTcpMetrics {
            rtt_us: info.tcpi_rtt,
            rttvar_us: info.tcpi_rttvar,
            rcv_rtt_us: info.tcpi_rcv_rtt,
            rcv_space: info.tcpi_rcv_space,
            retrans: info.tcpi_total_retrans,
            rcv_ooopack,
        })
    } else {
        None
    }
}

#[cfg(not(target_os = "linux"))]
pub(super) fn query_screen_tcp_metrics(_fd: RawFd) -> Option<ScreenTcpMetrics> {
    None
}

pub(super) fn bind_screen_listener() -> io::Result<TcpListener> {
    // Set TCP_NODELAY + WMM AC_VI QoS (DSCP CS4 = 0x80, SO_PRIORITY = 5) strictly BEFORE
    // listen() so kernel-generated SYN-ACK packets inherit AC_VI priority on frame 0.
    bind_dual_stack_tcp_qos(0, Some(0x80))
}

pub(super) fn tune_screen_socket(fd: RawFd, rcvbuf: u32) {
    let _ = set_socket_qos(fd, 0x80);
    let _ = set_tcp_keepalive(fd);
    // Leave SO_RCVBUF unlocked (Linux TCP DRS) unless explicitly overridden via CPRX_SCREEN_RCVBUF > 0
    if rcvbuf > 0 {
        let sz = rcvbuf as libc::c_int;
        let _ = setsockopt_val(fd, libc::SOL_SOCKET, libc::SO_RCVBUF, &sz);
    }
    quickack(fd);
}

#[inline]
pub(super) fn quickack(fd: RawFd) {
    let _ = flush_tcp_quickack(fd);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ReadExactOutcome {
    Complete,
    Stopped,
    CleanEof,
}

pub(super) fn read_exact_stoppable(
    stream: &mut TcpStream,
    buf: &mut [u8],
    stop: &AtomicBool,
) -> io::Result<ReadExactOutcome> {
    let mut off = 0usize;
    let mut stalled_ticks = 0u8;
    while off < buf.len() {
        if stop.load(Ordering::Relaxed) {
            return Ok(ReadExactOutcome::Stopped);
        }
        match stream.read(&mut buf[off..]) {
            Ok(0) => {
                if off == 0 {
                    return Ok(ReadExactOutcome::CleanEof);
                }
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!(
                        "screen TCP peer closed mid-read ({off}/{} bytes)",
                        buf.len()
                    ),
                ));
            }
            Ok(n) => {
                off += n;
                stalled_ticks = 0;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if e.raw_os_error() != Some(libc::ETIMEDOUT)
                    && matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) =>
            {
                if off > 0 {
                    stalled_ticks = stalled_ticks.saturating_add(1);
                    if stalled_ticks >= 40 {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "screen mid-frame read stalled",
                        ));
                    }
                }
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(ReadExactOutcome::Complete)
}
