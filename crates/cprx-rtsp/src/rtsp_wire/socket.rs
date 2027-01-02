// SPDX-License-Identifier: GPL-3.0-or-later
//! Dual-stack TCP/UDP socket helpers (re-exported from `cprx-os`) and Linux `TCP_INFO` diagnostics.

pub use cprx_os::socket::{
    TCP_KEEPCNT_PROBES, TCP_KEEPIDLE_SECS, TCP_KEEPINTVL_SECS, TCP_USER_TIMEOUT_MS,
    bind_dual_stack_tcp_qos, bind_dual_stack_udp_qos, set_socket_qos, set_tcp_keepalive,
    set_tcp_quickack,
};
use std::os::unix::io::RawFd;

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
