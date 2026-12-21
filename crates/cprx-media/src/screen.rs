// SPDX-License-Identifier: GPL-3.0-or-later
//! Zero-alloc ARMv7 NEON Screen H.264 TCP receiver (`docs/WIRE_SPEC.md` §10)
//! streaming `[u32_le len][Annex-B]` straight to `--vpu-sock` (`docs/IPC_V1.md` §2).

use cprx_hap::aead::{self, TAG_LEN, hap_counter_nonce};
use cprx_hap::hkdf::derive_data_stream_keys;
use cprx_hid::pll::VideoFramePll;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

pub const SCREEN_HDR_LEN: usize = 128;
pub const MAX_VPU_FRAME_BYTES: usize = 4 * 1024 * 1024;
pub const VPU_SOCK_SNDBUF: libc::c_int = 1_048_576;
/// Active-motion inter-frame interval ceiling (`250 ms`); longer gaps are idle screen pauses.
pub const SCREEN_ACTIVE_MAX_DT_US: u64 = 250_000;
/// Multi-frame TCP burst clump threshold (`4 ms`): consecutive frames arriving `< 4 ms` apart
/// indicate transport/radio batching rather than smooth 60 fps pacing.
pub const SCREEN_CLUMP_US: u64 = 4_000;
/// Early 1-shot `SCREEN_CADENCE_EARLY` measurement window after `SCREEN_FIRST_IDR` (`5 s`).
pub const SCREEN_EARLY_CADENCE_WINDOW_US: u64 = 5_000_000;
/// Minimum active frames before emitting `SCREEN_CADENCE_EARLY`.
pub const SCREEN_EARLY_CADENCE_MIN_FRAMES: usize = 10;
/// Steady periodic `SCREEN_CADENCE` window (`30 s`).
pub const SCREEN_STEADY_CADENCE_WINDOW_US: u64 = 30_000_000;

/// Extracts the raw 32.32 fixed-point NTP presentation timestamp (`params[0]`, `u64 LE`) from a
/// 128-byte Screen `OPCODE_VIDEO_FRAME` header (`docs/WIRE_SPEC.md` §10.1).
#[inline]
pub fn screen_hdr_pts_ntp(hdr: &[u8; SCREEN_HDR_LEN]) -> u64 {
    u64::from_le_bytes([
        hdr[8], hdr[9], hdr[10], hdr[11], hdr[12], hdr[13], hdr[14], hdr[15],
    ])
}

/// Computes the monotonic presentation-timestamp delta in microseconds between two consecutive
/// Screen `OPCODE_VIDEO_FRAME` 32.32 fixed-point NTP timestamps (`hdr[8..16]`).
///
/// Wrapping-safe across 32-bit NTP second rollovers, overflow-free in 64-bit arithmetic, and
/// returns `None` if either timestamp is `0`, non-monotonic/duplicate, or exceeds
/// `SCREEN_ACTIVE_MAX_DT_US` (`250 ms`) so idle pauses or zero-PTS peers never skew cadence stats.
#[inline]
pub fn ntp_pts_delta_us(prev_ntp: u64, cur_ntp: u64) -> Option<u32> {
    if prev_ntp == 0 || cur_ntp == 0 {
        return None;
    }
    let diff_ntp = cur_ntp.wrapping_sub(prev_ntp);
    if (diff_ntp as i64) <= 0 || (diff_ntp >> 32) > 0 {
        return None;
    }
    // `diff_ntp <= 0xFFFF_FFFF` -> `diff_ntp * 1_000_000 + 2^31 < 4.3e15 << u64::MAX`.
    let dt_us = ((diff_ntp * 1_000_000 + (1u64 << 31)) >> 32) as u32;
    (1..=(SCREEN_ACTIVE_MAX_DT_US as u32))
        .contains(&dt_us)
        .then_some(dt_us)
}

pub const OPCODE_VIDEO_FRAME: u8 = 0;
pub const OPCODE_VIDEO_CONFIG: u8 = 1;
pub const OPCODE_KEEPALIVE: u8 = 2;
pub const OPCODE_FORCE_KEYFRAME: u8 = 3;
pub const OPCODE_IGNORE: u8 = 4;
pub const OPCODE_KEEPALIVE_BODY: u8 = 5;

const ANNEX_B_SC: [u8; 4] = [0x00, 0x00, 0x00, 0x01];

/// Cached H.264 AVCC configuration parsed from `opcode == 1` (`AVCDecoderConfigurationRecord`).
#[derive(Debug, Clone)]
pub struct AvccConfig {
    pub nal_size_len: usize,
    pub annex_b_sps_pps: Vec<u8>,
}

/// Parses ISO/IEC 14496-15 `AVCDecoderConfigurationRecord` into Annex-B `SPS + PPS`.
pub fn parse_avcc_config(data: &[u8]) -> Option<AvccConfig> {
    if data.len() < 7 || data[0] != 1 {
        return None;
    }
    let nal_size_len = usize::from(data[4] & 0x03) + 1;
    let num_sps = usize::from(data[5] & 0x1F);
    let mut off = 6usize;
    let mut out = Vec::with_capacity(data.len() + 16);

    for _ in 0..num_sps {
        if data.len() - off < 2 {
            return None;
        }
        let len = usize::from(u16::from_be_bytes([data[off], data[off + 1]]));
        off += 2;
        if len == 0 || len > data.len() - off {
            return None;
        }
        out.extend_from_slice(&ANNEX_B_SC);
        out.extend_from_slice(&data[off..off + len]);
        off += len;
    }

    if off >= data.len() {
        return None;
    }
    let num_pps = usize::from(data[off]);
    off += 1;
    for _ in 0..num_pps {
        if data.len() - off < 2 {
            return None;
        }
        let len = usize::from(u16::from_be_bytes([data[off], data[off + 1]]));
        off += 2;
        if len == 0 || len > data.len() - off {
            return None;
        }
        out.extend_from_slice(&ANNEX_B_SC);
        out.extend_from_slice(&data[off..off + len]);
        off += len;
    }

    if out.is_empty() {
        return None;
    }
    Some(AvccConfig {
        nal_size_len,
        annex_b_sps_pps: out,
    })
}

/// Converts AVCC length-prefixed NAL units into a single `[u32_le len][Annex-B]` VPU frame
/// directly inside reusable `out_buf` (zero per-frame heap allocation after warmup).
///
/// Returns `Ok(contains_idr)` or `Err(())` if malformed/empty/oversized.
pub fn encode_avcc_to_vpu_frame(
    avcc: &[u8],
    cfg: Option<&AvccConfig>,
    force_prepend_sps_pps: bool,
    out_buf: &mut Vec<u8>,
) -> Option<bool> {
    let nal_size_len = cfg.map(|c| c.nal_size_len).unwrap_or(4);
    if !(1..=4).contains(&nal_size_len) || avcc.is_empty() {
        return None;
    }

    // First scan NAL units to detect whether an IDR (type 5) is present
    let mut contains_idr = false;
    let mut has_any_nal = false;
    let mut off = 0usize;
    while avcc.len() - off >= nal_size_len {
        let nal_len = read_be_nal_len(&avcc[off..off + nal_size_len]);
        off += nal_size_len;
        if nal_len == 0 || nal_len > avcc.len() - off {
            return None;
        }
        let nal_type = avcc[off] & 0x1F;
        if nal_type == 5 {
            contains_idr = true;
        }
        has_any_nal = true;
        off += nal_len;
    }
    if !has_any_nal {
        return None;
    }

    out_buf.clear();
    out_buf.extend_from_slice(&[0u8; 4]); // placeholder for u32 LE body_len

    if (contains_idr || force_prepend_sps_pps)
        && let Some(c) = cfg
    {
        out_buf.extend_from_slice(&c.annex_b_sps_pps);
    }

    off = 0;
    while avcc.len() - off >= nal_size_len {
        let nal_len = read_be_nal_len(&avcc[off..off + nal_size_len]);
        off += nal_size_len;
        if nal_len == 0 || nal_len > avcc.len() - off {
            return None;
        }
        out_buf.extend_from_slice(&ANNEX_B_SC);
        out_buf.extend_from_slice(&avcc[off..off + nal_len]);
        off += nal_len;
    }

    let body_len = out_buf.len() - 4;
    if body_len == 0 || body_len > MAX_VPU_FRAME_BYTES {
        return None;
    }
    out_buf[0..4].copy_from_slice(&(body_len as u32).to_le_bytes());
    Some(contains_idr)
}

#[inline]
fn read_be_nal_len(slice: &[u8]) -> usize {
    let mut v = 0usize;
    for &b in slice {
        v = (v << 8) | usize::from(b);
    }
    v
}

struct VpuSink(UnixStream);

impl VpuSink {
    fn open(sock_path: &Path) -> io::Result<Self> {
        let sock = UnixStream::connect(sock_path)?;
        let _ = sock.set_write_timeout(Some(Duration::from_millis(500)));
        let snd = VPU_SOCK_SNDBUF;
        unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                &snd as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        Ok(Self(sock))
    }

    fn write_frame(&mut self, framed: &[u8]) -> io::Result<()> {
        self.0.write_all(framed)
    }
}

#[derive(Debug, Clone)]
pub struct ScreenStreamConfig {
    pub shared_secret: [u8; 32],
    pub stream_connection_id: u64,
    pub vpu_stream_sock: PathBuf,
    pub screen_rcvbuf: u32,
}

#[derive(Clone)]
pub struct ScreenStreamHandle {
    stop: Arc<AtomicBool>,
    expect_teardown: Arc<AtomicBool>,
    frames_decoded: Arc<AtomicU32>,
    force_sps_pps: Arc<AtomicBool>,
}

impl ScreenStreamHandle {
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }

    /// Signals that an imminent frame-boundary TCP EOF is expected (e.g. host requested
    /// `changeModes` MainScreen Take or RTSP `TEARDOWN streams:[110]`).
    pub fn mark_expect_teardown(&self) {
        self.expect_teardown.store(true, Ordering::SeqCst);
    }

    pub fn request_sps_pps_prepend(&self) {
        self.force_sps_pps.store(true, Ordering::SeqCst);
    }

    pub fn frames_decoded(&self) -> u32 {
        self.frames_decoded.load(Ordering::Relaxed)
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
fn query_screen_tcp_metrics(fd: RawFd) -> Option<ScreenTcpMetrics> {
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::tcp_info>() as libc::socklen_t;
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
fn query_screen_tcp_metrics(_fd: RawFd) -> Option<ScreenTcpMetrics> {
    None
}

fn create_cloexec_stream_v6() -> io::Result<RawFd> {
    #[cfg(target_os = "linux")]
    let fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    #[cfg(not(target_os = "linux"))]
    let fd = unsafe { libc::socket(libc::AF_INET6, libc::SOCK_STREAM, 0) };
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
    Ok(fd)
}

fn set_ac_vi_qos(fd: RawFd) {
    let tos_vi: libc::c_int = 0x80; // WMM AC_VI (DSCP CS4)
    unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_TCLASS,
            &tos_vi as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_TOS,
            &tos_vi as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        #[cfg(target_os = "linux")]
        {
            // Map outbound Screen TCP SYN-ACK & ACKs into WMM AC_VI (UP 5, below AC_VO=6 and
            // above AC_BE=0) on both IPv4 and IPv6 (`fe80::`) wireless queues.
            let prio_vi: libc::c_int = 5;
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PRIORITY,
                &prio_vi as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
}

fn bind_screen_listener() -> io::Result<TcpListener> {
    let fd = create_cloexec_stream_v6()?;
    let one: libc::c_int = 1;
    let zero: libc::c_int = 0;
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_REUSEADDR,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        libc::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_V6ONLY,
            &zero as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        // Set TCP_NODELAY + WMM AC_VI QoS strictly BEFORE listen() so kernel-generated
        // SYN-ACK packets inherit AC_VI priority & SO_PRIORITY=5 on Frame 0!
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_NODELAY,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    set_ac_vi_qos(fd);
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
    if unsafe { libc::listen(fd, 2) } < 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err);
    }
    Ok(unsafe { TcpListener::from_raw_fd(fd) })
}

fn tune_screen_socket(fd: RawFd, rcvbuf: u32) {
    set_ac_vi_qos(fd);
    let one: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_KEEPALIVE,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        #[cfg(target_os = "linux")]
        {
            let idle: libc::c_int = 10;
            let intvl: libc::c_int = 3;
            let cnt: libc::c_int = 5;
            let user_to_ms: libc::c_uint = 20_000;
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPIDLE,
                &idle as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPINTVL,
                &intvl as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_KEEPCNT,
                &cnt as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                libc::TCP_USER_TIMEOUT,
                &user_to_ms as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
            );
        }
        // Leave SO_RCVBUF unlocked (Linux TCP DRS) unless explicitly overridden via CPRX_SCREEN_RCVBUF > 0
        if rcvbuf > 0 {
            let sz = rcvbuf as libc::c_int;
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                &sz as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
    quickack(fd);
}

#[inline]
/// Re-arms Linux one-shot `TCP_QUICKACK` (`val = 1`) once per completed video frame / control
/// message so 128 B Screen headers and small P-frames never hit Linux's 40 ms pingpong delayed-ACK
/// timer (`TCP_DELACK_MIN`) and inflate iOS AirPlay video RTT / congestion throttling.
fn quickack(fd: RawFd) {
    #[cfg(target_os = "linux")]
    unsafe {
        let one: libc::c_int = 1;
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_QUICKACK,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    #[cfg(not(target_os = "linux"))]
    let _ = fd;
}

fn mono_us() -> u64 {
    unsafe {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        if libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) == 0 && ts.tv_sec >= 0 {
            return (ts.tv_sec as u64)
                .saturating_mul(1_000_000)
                .saturating_add((ts.tv_nsec.max(0) as u64) / 1_000);
        }
    }
    0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadExactOutcome {
    Complete,
    Stopped,
    CleanEof,
}

fn read_exact_stoppable(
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

/// Compact in-place shellsort (~80 B codegen vs ~8 KiB driftsort; <0.1 ms once/30s).
fn shellsort_u32(vals: &mut [u32]) {
    let n = vals.len();
    let mut gap = n / 2;
    while gap > 0 {
        for i in gap..n {
            let v = vals[i];
            let mut j = i;
            while j >= gap && vals[j - gap] > v {
                vals[j] = vals[j - gap];
                j -= gap;
            }
            vals[j] = v;
        }
        gap /= 2;
    }
}

#[inline]
fn percentile_tenths_ms(sorted: &[u32], pct: usize) -> (u32, u32) {
    let n = sorted.len();
    let idx = ((n - 1) * pct / 100).min(n - 1);
    let tenths = sorted[idx] / 100;
    (tenths / 10, tenths % 10)
}

/// Formats one 30 s `SCREEN_CADENCE` summary line including inter-frame arrival percentiles,
/// stall & burst-clump counts (`gt25`, `gt35`, `gt50`, `clump4`), optional encoder presentation
/// timestamp cadence (`pts_p50_ms`, `pts_p95_ms` when peer sends valid NTP 32.32 PTS),
/// active-motion H.264 payload bitrate/size telemetry (`kbps`, `avg_bytes`, `max_bytes`), max VPU
/// Unix-socket handoff write time (`vpu_max_ms`), and optional Linux `TCP_INFO` socket health
/// (`rtt_ms`, `rttvar_ms`, `rcv_rtt_ms`, `rcv_space`, `retrans`, optional `ooo`).
#[allow(clippy::too_many_arguments)]
pub fn format_cadence_summary(
    dts: &mut [u32],
    pts_dts: &mut [u32],
    gt25: u32,
    gt35: u32,
    gt50: u32,
    clump_lt4: u32,
    active_us: u64,
    active_bytes: u64,
    max_bytes: u32,
    vpu_max_us: u32,
    tcp: Option<ScreenTcpMetrics>,
) -> String {
    use std::fmt::Write as _;

    let n = dts.len();
    debug_assert!(n > 0);
    shellsort_u32(dts);
    let (p50_i, p50_f) = percentile_tenths_ms(dts, 50);
    let (p95_i, p95_f) = percentile_tenths_ms(dts, 95);
    let (p99_i, p99_f) = percentile_tenths_ms(dts, 99);
    let max_t = dts[n - 1] / 100;
    let avg_bytes = active_bytes / (n as u64);
    // Clamp sub-frame burst durations (>= 1 frame @ 60 fps = 16,667 us) so tiny 2-frame TCP clumps
    // never report artificially inflated burst drain rates or effective FPS.
    let denom_us = active_us.max(16_667);
    let eff_fps_t = (n as u64).saturating_mul(10_000_000) / denom_us;
    let st25_t = u64::from(gt25).min(n as u64).saturating_mul(1_000) / (n as u64);
    let st50_t = u64::from(gt50).min(n as u64).saturating_mul(1_000) / (n as u64);
    let kbps = active_bytes.saturating_mul(8_000) / denom_us;
    let vpu_t = vpu_max_us / 100;
    let mut line = format!(
        "frames={n} effective_fps={}.{} stutter25_pct={}.{} stutter50_pct={}.{} dt_p50_ms={p50_i}.{p50_f} dt_p95_ms={p95_i}.{p95_f} dt_p99_ms={p99_i}.{p99_f} dt_max_ms={}.{} gt25={gt25} gt35={gt35} gt50={gt50} clump4={clump_lt4}",
        eff_fps_t / 10,
        eff_fps_t % 10,
        st25_t / 10,
        st25_t % 10,
        st50_t / 10,
        st50_t % 10,
        max_t / 10,
        max_t % 10,
    );
    if !pts_dts.is_empty() {
        shellsort_u32(pts_dts);
        let (pp50_i, pp50_f) = percentile_tenths_ms(pts_dts, 50);
        let (pp95_i, pp95_f) = percentile_tenths_ms(pts_dts, 95);
        let _ = write!(
            line,
            " pts_p50_ms={pp50_i}.{pp50_f} pts_p95_ms={pp95_i}.{pp95_f}"
        );
    }
    let _ = write!(
        line,
        " kbps={kbps} avg_bytes={avg_bytes} max_bytes={max_bytes} vpu_max_ms={}.{}",
        vpu_t / 10,
        vpu_t % 10
    );
    if let Some(m) = tcp {
        let rtt_t = m.rtt_us / 100;
        let var_t = m.rttvar_us / 100;
        let rcv_rtt_t = m.rcv_rtt_us / 100;
        let _ = write!(
            line,
            " rtt_ms={}.{} rttvar_ms={}.{} rcv_rtt_ms={}.{} rcv_space={} retrans={}",
            rtt_t / 10,
            rtt_t % 10,
            var_t / 10,
            var_t % 10,
            rcv_rtt_t / 10,
            rcv_rtt_t % 10,
            m.rcv_space,
            m.retrans
        );
        if let Some(ooo) = m.rcv_ooopack {
            let _ = write!(line, " ooo={ooo}");
        }
    }
    line
}

/// Formats one `SCREEN_ACCEPTED` Frame-1 TCP handshake diagnostic line (`accept_ms` + initial
/// Linux `TCP_INFO` `rtt_ms`/`rttvar_ms`/`rcv_space`).
pub fn format_screen_accepted(accept_ms: u32, tcp: Option<ScreenTcpMetrics>) -> String {
    if let Some(m) = tcp {
        let rtt_t = m.rtt_us / 100;
        let var_t = m.rttvar_us / 100;
        format!(
            "accept_ms={accept_ms} rtt_ms={}.{} rttvar_ms={}.{} rcv_space={}",
            rtt_t / 10,
            rtt_t % 10,
            var_t / 10,
            var_t % 10,
            m.rcv_space
        )
    } else {
        format!("accept_ms={accept_ms}")
    }
}

/// Decides whether the active cadence window should flush now:
/// - `Some(true)` -> 1-shot `SCREEN_CADENCE_EARLY` (`>= 5 s` after `SCREEN_FIRST_IDR` with `>= 10` frames)
/// - `Some(false)` -> steady `30 s` `SCREEN_CADENCE` window
/// - `None` -> keep accumulating
pub fn should_flush_cadence_window(
    now_us: u64,
    win_start_us: u64,
    first_idr_us: Option<u64>,
    early_emitted: bool,
    sample_count: usize,
) -> Option<bool> {
    if !early_emitted
        && let Some(idr_us) = first_idr_us
        && now_us.saturating_sub(idr_us) >= SCREEN_EARLY_CADENCE_WINDOW_US
        && sample_count >= SCREEN_EARLY_CADENCE_MIN_FRAMES
    {
        return Some(true);
    }
    if now_us.saturating_sub(win_start_us) >= SCREEN_STEADY_CADENCE_WINDOW_US {
        return Some(false);
    }
    None
}

/// Binds the Screen H.264 TCP listener and spawns the zero-alloc NEON decrypt -> VPU worker.
#[allow(clippy::too_many_arguments)]
pub fn spawn_screen_receiver<FAttach, FAccept, FIdr, FCad, FKf, FAct, FClose, FErr>(
    cfg: ScreenStreamConfig,
    pll: Arc<VideoFramePll>,
    on_vpu_attached: FAttach,
    on_accepted: FAccept,
    on_first_idr: FIdr,
    on_cadence: FCad,
    on_need_keyframe: FKf,
    on_activity: FAct,
    on_closed: FClose,
    on_error: FErr,
) -> io::Result<(u16, ScreenStreamHandle)>
where
    FAttach: Fn(&str) + Send + 'static,
    FAccept: Fn(String) + Send + 'static,
    FIdr: Fn(usize) + Send + 'static,
    FCad: Fn(bool, String) + Send + 'static,
    FKf: Fn() + Send + 'static,
    FAct: Fn() + Send + 'static,
    FClose: Fn(&str) + Send + 'static,
    FErr: Fn(String) + Send + 'static,
{
    let listener = bind_screen_listener()?;
    let bind_at = Instant::now();
    let port = listener.local_addr()?.port();
    listener.set_nonblocking(true)?;

    let stop = Arc::new(AtomicBool::new(false));
    let expect_teardown = Arc::new(AtomicBool::new(false));
    let frames_decoded = Arc::new(AtomicU32::new(0));
    let force_sps_pps = Arc::new(AtomicBool::new(true));

    let handle = ScreenStreamHandle {
        stop: Arc::clone(&stop),
        expect_teardown: Arc::clone(&expect_teardown),
        frames_decoded: Arc::clone(&frames_decoded),
        force_sps_pps: Arc::clone(&force_sps_pps),
    };

    thread::Builder::new()
        .name("cprx-screen".into())
        .spawn(move || {
            // Gently elevate video decrypt/VPU-handoff thread priority on Linux if permitted
            // (below ALSA mixer -15, above background tasks on dual-core embedded CPUs).
            #[cfg(target_os = "linux")]
            unsafe {
                libc::setpriority(libc::PRIO_PROCESS, 0, -10);
            }

            // Pre-open the VPU Unix stream socket BEFORE waiting on iPhone's Screen TCP SYN-ACK
            // so VPU attach overlaps completely with the TCP handshake (`-10 to -25 ms`).
            // If the VPU daemon is not listening yet, fall back to opening right after accept().
            let mut vpu_sink = match VpuSink::open(&cfg.vpu_stream_sock) {
                Ok(s) => {
                    on_vpu_attached("direct");
                    Some(s)
                }
                Err(_) => None,
            };

            let mut stream = loop {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                match listener.accept() {
                    Ok((s, _)) => break s,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        let mut pfd = libc::pollfd {
                            fd: listener.as_raw_fd(),
                            events: libc::POLLIN,
                            revents: 0,
                        };
                        let _ = unsafe { libc::poll(&mut pfd, 1, 50) };
                    }
                    Err(e) => {
                        on_error(format!("screen accept failed: {e}"));
                        return;
                    }
                }
            };

            let _ = stream.set_nonblocking(false);
            let _ = stream.set_nodelay(true);
            let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
            tune_screen_socket(stream.as_raw_fd(), cfg.screen_rcvbuf);
            let accept_ms = bind_at.elapsed().as_millis().min(u128::from(u32::MAX)) as u32;
            on_accepted(format_screen_accepted(
                accept_ms,
                query_screen_tcp_metrics(stream.as_raw_fd()),
            ));

            let keys = derive_data_stream_keys(&cfg.shared_secret, cfg.stream_connection_id);
            let decrypt_key = keys.server_read_key;

            // Pre-allocated reusable buffers -> ZERO per-frame heap allocations!
            let mut hdr = [0u8; SCREEN_HDR_LEN];
            let mut rx_buf: Vec<u8> = Vec::with_capacity(256 * 1024);
            let mut vpu_buf: Vec<u8> = Vec::with_capacity(256 * 1024);
            let mut cadence_dts: Vec<u32> = Vec::with_capacity(2048);
            let mut pts_dts: Vec<u32> = Vec::with_capacity(2048);
            let mut cadence_win_start_us: u64 = mono_us();
            let mut prev_frame_us: u64 = 0;
            let mut prev_pts_ntp: u64 = 0;
            let mut gt25: u32 = 0;
            let mut gt35: u32 = 0;
            let mut gt50: u32 = 0;
            let mut clump_lt4: u32 = 0;
            let mut win_active_us: u64 = 0;
            let mut win_active_bytes: u64 = 0;
            let mut win_max_bytes: u32 = 0;
            let mut win_vpu_max_us: u32 = 0;
            let mut avcc_cfg: Option<AvccConfig> = None;
            let mut frame_counter: u64 = 0;
            let mut first_idr_seen = false;
            let mut first_idr_us: Option<u64> = None;
            let mut early_cadence_emitted = false;
            let mut last_activity_us: u64 = 0;
            let mut maybe_report_activity = |now_us: u64| {
                if now_us.saturating_sub(last_activity_us) >= 500_000 {
                    last_activity_us = now_us;
                    on_activity();
                }
            };

            if vpu_sink.is_none() {
                vpu_sink = match VpuSink::open(&cfg.vpu_stream_sock) {
                    Ok(s) => {
                        on_vpu_attached("direct");
                        Some(s)
                    }
                    Err(e) => {
                        on_error(format!("VPU attach failed: {e}"));
                        None
                    }
                };
            }

            let mut clean_close_reason: Option<&'static str> = None;
            let mut saw_error = false;

            while !stop.load(Ordering::Relaxed) {
                match read_exact_stoppable(&mut stream, &mut hdr, &stop) {
                    Ok(ReadExactOutcome::Complete) => {}
                    Ok(ReadExactOutcome::Stopped) => {
                        clean_close_reason = Some("teardown");
                        break;
                    }
                    Ok(ReadExactOutcome::CleanEof) => {
                        // Immediately drop VPU socket BEFORE waiting so no frozen frame stalls!
                        drop(vpu_sink.take());
                        pll.reset();
                        // iOS frequently closes the Screen TCP socket milliseconds before sending
                        // RTSP `TEARDOWN streams:[110]` on normal Home<->CarPlay mode switches.
                        // Wait briefly (up to 150 ms) for the matching RTSP TEARDOWN/ChangeModes
                        // signal so normal screen yields classify cleanly without false SCREEN_ERROR.
                        for _ in 0..15 {
                            if stop.load(Ordering::Acquire)
                                || expect_teardown.load(Ordering::Acquire)
                            {
                                break;
                            }
                            thread::sleep(Duration::from_millis(10));
                        }
                        let reason = if stop.load(Ordering::Acquire)
                            || expect_teardown.load(Ordering::Acquire)
                        {
                            "teardown"
                        } else {
                            "peer_eof"
                        };
                        clean_close_reason = Some(reason);
                        break;
                    }
                    Err(e) => {
                        saw_error = true;
                        on_error(format!("screen hdr read: {e}"));
                        break;
                    }
                }

                let body_size = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
                let opcode = hdr[4];

                if body_size > MAX_VPU_FRAME_BYTES {
                    saw_error = true;
                    on_error(format!("screen body_size {body_size} exceeds 4 MiB"));
                    break;
                }

                match opcode {
                    OPCODE_VIDEO_CONFIG => {
                        rx_buf.resize(body_size, 0);
                        match read_exact_stoppable(&mut stream, &mut rx_buf[..body_size], &stop) {
                            Ok(ReadExactOutcome::Complete) => {
                                quickack(stream.as_raw_fd());
                                if let Some(parsed) = parse_avcc_config(&rx_buf[..body_size]) {
                                    avcc_cfg = Some(parsed);
                                    force_sps_pps.store(true, Ordering::Relaxed);
                                }
                            }
                            Ok(ReadExactOutcome::Stopped) => {
                                clean_close_reason = Some("teardown");
                                break;
                            }
                            Ok(ReadExactOutcome::CleanEof) => {
                                if !stop.load(Ordering::Relaxed) {
                                    saw_error = true;
                                    on_error("screen TCP peer closed mid-config body".into());
                                }
                                break;
                            }
                            Err(e) => {
                                saw_error = true;
                                on_error(format!("screen config read: {e}"));
                                break;
                            }
                        }
                    }
                    OPCODE_VIDEO_FRAME => {
                        if body_size < TAG_LEN {
                            saw_error = true;
                            on_error(format!(
                                "screen encrypted VideoFrame body_size {body_size} < 16"
                            ));
                            break;
                        }
                        rx_buf.resize(body_size, 0);
                        match read_exact_stoppable(&mut stream, &mut rx_buf[..body_size], &stop) {
                            Ok(ReadExactOutcome::Complete) => {}
                            Ok(ReadExactOutcome::Stopped) => {
                                clean_close_reason = Some("teardown");
                                break;
                            }
                            Ok(ReadExactOutcome::CleanEof) => {
                                if !stop.load(Ordering::Relaxed) {
                                    saw_error = true;
                                    on_error("screen TCP peer closed mid-frame body".into());
                                }
                                break;
                            }
                            Err(e) => {
                                saw_error = true;
                                on_error(format!("screen frame read: {e}"));
                                break;
                            }
                        }
                        // Arm one-shot `TCP_QUICKACK` ONCE per completed video frame (not per
                        // partial `read()` segment) so Linux ACKs every 2*MSS normally without
                        // flooding half-duplex 2.4 GHz airtime, while immediately ACKing the
                        // trailing segment of each frame with zero 40 ms delayed-ACK stall.
                        quickack(stream.as_raw_fd());

                        let ct_len = body_size - TAG_LEN;
                        let (payload, tag_slice) = rx_buf[..body_size].split_at_mut(ct_len);
                        let tag: [u8; TAG_LEN] = tag_slice.try_into().unwrap();
                        let nonce = hap_counter_nonce(frame_counter);
                        if aead::open_in_place(&decrypt_key, &nonce, &hdr, payload, &tag).is_err() {
                            saw_error = true;
                            on_error(format!(
                                "screen ChaCha20-Poly1305 auth failed at frame {frame_counter} (body_size={body_size})"
                            ));
                            break;
                        }
                        frame_counter = frame_counter.wrapping_add(1);
                        let now_us = mono_us();
                        let cur_pts_ntp = screen_hdr_pts_ntp(&hdr);
                        pll.observe_frame(now_us);
                        maybe_report_activity(now_us);
                        if prev_frame_us > 0 {
                            let dt_us = now_us.saturating_sub(prev_frame_us);
                            // Track active-motion inter-frame cadence & bitrate (ignore idle gaps > 250 ms)
                            if dt_us <= SCREEN_ACTIVE_MAX_DT_US && cadence_dts.len() < 2048 {
                                cadence_dts.push(dt_us as u32);
                                win_active_us = win_active_us.saturating_add(dt_us);
                                win_active_bytes = win_active_bytes.saturating_add(ct_len as u64);
                                win_max_bytes =
                                    win_max_bytes.max(ct_len.min(u32::MAX as usize) as u32);
                                if dt_us < SCREEN_CLUMP_US {
                                    clump_lt4 += 1;
                                }
                                if dt_us > 25_000 {
                                    gt25 += 1;
                                }
                                if dt_us > 35_000 {
                                    gt35 += 1;
                                }
                                if dt_us > 50_000 {
                                    gt50 += 1;
                                }
                                if pts_dts.len() < 2048
                                    && let Some(pts_dt) = ntp_pts_delta_us(prev_pts_ntp, cur_pts_ntp)
                                {
                                    pts_dts.push(pts_dt);
                                }
                            }
                        }
                        prev_frame_us = now_us;
                        prev_pts_ntp = cur_pts_ntp;
                        if let Some(is_early) = should_flush_cadence_window(
                            now_us,
                            cadence_win_start_us,
                            first_idr_us,
                            early_cadence_emitted,
                            cadence_dts.len(),
                        ) {
                            early_cadence_emitted = true;
                            if !cadence_dts.is_empty() {
                                let tcp_metrics = query_screen_tcp_metrics(stream.as_raw_fd());
                                on_cadence(
                                    is_early,
                                    format_cadence_summary(
                                        &mut cadence_dts,
                                        &mut pts_dts,
                                        gt25,
                                        gt35,
                                        gt50,
                                        clump_lt4,
                                        win_active_us,
                                        win_active_bytes,
                                        win_max_bytes,
                                        win_vpu_max_us,
                                        tcp_metrics,
                                    ),
                                );
                                cadence_dts.clear();
                                pts_dts.clear();
                                gt25 = 0;
                                gt35 = 0;
                                gt50 = 0;
                                clump_lt4 = 0;
                                win_active_us = 0;
                                win_active_bytes = 0;
                                win_max_bytes = 0;
                                win_vpu_max_us = 0;
                            }
                            cadence_win_start_us = now_us;
                        }

                        let want_sps = force_sps_pps.swap(false, Ordering::Relaxed);
                        if let Some(is_idr) = encode_avcc_to_vpu_frame(
                            payload,
                            avcc_cfg.as_ref(),
                            want_sps,
                            &mut vpu_buf,
                        ) {
                            if vpu_sink.is_none()
                                && let Ok(s) = VpuSink::open(&cfg.vpu_stream_sock)
                            {
                                on_vpu_attached("reconnect");
                                vpu_sink = Some(s);
                            }
                            if let Some(ref mut sink) = vpu_sink {
                                let vpu_t0 = mono_us();
                                let write_res = sink.write_frame(&vpu_buf);
                                let vpu_us = mono_us().saturating_sub(vpu_t0);
                                win_vpu_max_us =
                                    win_vpu_max_us.max(vpu_us.min(u32::MAX as u64) as u32);
                                if let Err(e) = write_res {
                                    on_error(format!("VPU write failed ({e}); reconnecting"));
                                    vpu_sink = None;
                                    force_sps_pps.store(true, Ordering::Relaxed);
                                    on_need_keyframe();
                                } else if is_idr && !first_idr_seen {
                                    first_idr_seen = true;
                                    first_idr_us = Some(now_us);
                                    on_first_idr(vpu_buf.len() - 4);
                                }
                            }
                            frames_decoded.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    OPCODE_KEEPALIVE | OPCODE_KEEPALIVE_BODY => {
                        if body_size > 0 {
                            rx_buf.resize(body_size, 0);
                            match read_exact_stoppable(&mut stream, &mut rx_buf[..body_size], &stop)
                            {
                                Ok(ReadExactOutcome::Complete) => {}
                                Ok(ReadExactOutcome::Stopped) => {
                                    clean_close_reason = Some("teardown");
                                    break;
                                }
                                Ok(ReadExactOutcome::CleanEof) => {
                                    if !stop.load(Ordering::Relaxed) {
                                        saw_error = true;
                                        on_error(
                                            "screen TCP peer closed mid-keepalive body".into(),
                                        );
                                    }
                                    break;
                                }
                                Err(e) => {
                                    saw_error = true;
                                    on_error(format!("screen keepalive read: {e}"));
                                    break;
                                }
                            }
                        }
                        quickack(stream.as_raw_fd());
                        maybe_report_activity(mono_us());
                    }
                    _ => {
                        if body_size > 0 {
                            rx_buf.resize(body_size, 0);
                            match read_exact_stoppable(&mut stream, &mut rx_buf[..body_size], &stop)
                            {
                                Ok(ReadExactOutcome::Complete) => {}
                                Ok(ReadExactOutcome::Stopped) => {
                                    clean_close_reason = Some("teardown");
                                    break;
                                }
                                Ok(ReadExactOutcome::CleanEof) => {
                                    if !stop.load(Ordering::Relaxed) {
                                        saw_error = true;
                                        on_error("screen TCP peer closed mid-opcode body".into());
                                    }
                                    break;
                                }
                                Err(e) => {
                                    saw_error = true;
                                    on_error(format!("screen opcode read: {e}"));
                                    break;
                                }
                            }
                        }
                    }
                }
            }

            // Immediately close VPU stream socket (EOF) so no frozen frame remains on screen!
            drop(vpu_sink);
            pll.reset();
            if !saw_error {
                let reason = clean_close_reason.unwrap_or("teardown");
                on_closed(reason);
            }
        })?;

    Ok((port, handle))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vector_6_screen_header_decrypt_and_avcc_to_annex_b_with_sps_pps() {
        // Minimal AVCC config record with 4-byte NAL length, 1 SPS (4 B), 1 PPS (4 B)
        let sps = [0x67, 0x42, 0xC0, 0x1F];
        let pps = [0x68, 0xCE, 0x3C, 0x80];
        let mut avcc_rec = vec![
            1, 0x42, 0xC0, 0x1F, 0xFF, // lengthSizeMinusOne = 3 -> 4 bytes
            0xE1, // 1 SPS
            0x00, 0x04,
        ];
        avcc_rec.extend_from_slice(&sps);
        avcc_rec.push(1); // 1 PPS
        avcc_rec.extend_from_slice(&[0x00, 0x04]);
        avcc_rec.extend_from_slice(&pps);

        let cfg = parse_avcc_config(&avcc_rec).expect("parse avcc config");
        assert_eq!(cfg.nal_size_len, 4);

        // Vector 6 exact AVCC IDR frame: 00 00 00 06 65 88 84 01 02 03 (10 B + 16 B tag = 26 B)
        let mut pt = [0x00, 0x00, 0x00, 0x06, 0x65, 0x88, 0x84, 0x01, 0x02, 0x03];
        let mut hdr = [0u8; 128];
        hdr[0..4].copy_from_slice(&((pt.len() + TAG_LEN) as u32).to_le_bytes());
        hdr[4] = OPCODE_VIDEO_FRAME;
        hdr[5] = 0x04;

        let shared = [0x42u8; 32];
        let ds_key = derive_data_stream_keys(&shared, 12345).server_read_key;
        let nonce = hap_counter_nonce(0);
        let tag = aead::seal_in_place(&ds_key, &nonce, &hdr, &mut pt);
        aead::open_in_place(&ds_key, &nonce, &hdr, &mut pt, &tag).expect("decrypt Vector 6");

        let mut vpu_out = Vec::new();
        let is_idr = encode_avcc_to_vpu_frame(&pt, Some(&cfg), false, &mut vpu_out).unwrap();
        assert!(is_idr);

        let body_len = u32::from_le_bytes(vpu_out[0..4].try_into().unwrap()) as usize;
        assert_eq!(body_len, vpu_out.len() - 4);
        // Must contain [00 00 00 01 SPS][00 00 00 01 PPS][00 00 00 01 65 88 84 01 02 03]
        let mut expected = Vec::new();
        expected.extend_from_slice(&ANNEX_B_SC);
        expected.extend_from_slice(&sps);
        expected.extend_from_slice(&ANNEX_B_SC);
        expected.extend_from_slice(&pps);
        expected.extend_from_slice(&ANNEX_B_SC);
        expected.extend_from_slice(&[0x65, 0x88, 0x84, 0x01, 0x02, 0x03]);
        assert_eq!(&vpu_out[4..], expected.as_slice());
    }

    #[test]
    fn avcc_rejects_u32_max_nal_len_without_wraparound_panic() {
        // 4-byte NAL length 0xFFFF_FFFF would wrap `off + nal_len` on 32-bit ARMv7 usize!
        let crafted = [0xFF, 0xFF, 0xFF, 0xFF, 0x65, 0x88];
        let mut out = Vec::new();
        assert!(encode_avcc_to_vpu_frame(&crafted, None, false, &mut out).is_none());

        let crafted2 = [0xFF, 0xFF, 0xFF, 0xFC, 0x65, 0x88];
        assert!(encode_avcc_to_vpu_frame(&crafted2, None, false, &mut out).is_none());
    }

    #[test]
    fn format_cadence_summary_reports_exact_bitrate_frame_sizes_and_tcp_info() {
        // 60 fps over 1 s: 60 frames @ 16,667 us each, 20,000 B avg (1,200,000 B total -> 9600 kbps)
        let mut dts = vec![16_667u32; 60];
        let mut pts = vec![16_667u32; 60];
        let line = format_cadence_summary(
            &mut dts,
            &mut pts,
            0,
            0,
            0,
            0,
            1_000_000,
            1_200_000,
            48_500,
            420,
            Some(ScreenTcpMetrics {
                rtt_us: 12_340,
                rttvar_us: 3_450,
                rcv_rtt_us: 8_910,
                rcv_space: 65_536,
                retrans: 2,
                rcv_ooopack: Some(3),
            }),
        );
        assert!(line.contains("frames=60 "), "got: {line}");
        assert!(line.contains("effective_fps=60.0 "), "got: {line}");
        assert!(line.contains("stutter25_pct=0.0 "), "got: {line}");
        assert!(line.contains("stutter50_pct=0.0 "), "got: {line}");
        assert!(line.contains("dt_p50_ms=16.6 "), "got: {line}");
        assert!(line.contains("gt50=0 clump4=0 "), "got: {line}");
        assert!(
            line.contains("pts_p50_ms=16.6 pts_p95_ms=16.6 "),
            "got: {line}"
        );
        assert!(line.contains("kbps=9600 "), "got: {line}");
        assert!(line.contains("avg_bytes=20000 "), "got: {line}");
        assert!(line.contains("max_bytes=48500 "), "got: {line}");
        assert!(line.contains("vpu_max_ms=0.4 "), "got: {line}");
        assert!(
            line.ends_with(
                "rtt_ms=12.3 rttvar_ms=3.4 rcv_rtt_ms=8.9 rcv_space=65536 retrans=2 ooo=3"
            ),
            "got: {line}"
        );

        // Stuttery session with median 16.5 ms MUST expose honest lower effective_fps & stutter %!
        // 85 frames @ 16.5 ms (1,402.5 ms) + 10 @ 40 ms (400 ms) + 5 @ 150 ms (750 ms) = 2,552.5 ms
        // -> effective_fps = 100 / 2.5525 = 39.1 fps, stutter25_pct = 15.0%, stutter50_pct = 5.0%!
        let mut stutter = Vec::with_capacity(100);
        stutter.resize(85, 16_500);
        stutter.extend(std::iter::repeat_n(40_000, 10));
        stutter.extend(std::iter::repeat_n(150_000, 5));
        let active_us: u64 = stutter.iter().map(|&d| u64::from(d)).sum();
        let line_stut = format_cadence_summary(
            &mut stutter,
            &mut [],
            15,
            15,
            5,
            0,
            active_us,
            1_000_000,
            25_000,
            1_250,
            None,
        );
        assert!(
            line_stut.contains("effective_fps=39.1 "),
            "got: {line_stut}"
        );
        assert!(
            line_stut.contains("stutter25_pct=15.0 "),
            "got: {line_stut}"
        );
        assert!(line_stut.contains("stutter50_pct=5.0 "), "got: {line_stut}");
        assert!(line_stut.contains("dt_p50_ms=16.5 "), "got: {line_stut}");
        assert!(line_stut.contains("clump4=0 "), "got: {line_stut}");
        assert!(
            !line_stut.contains("pts_p50_ms=") && !line_stut.contains("pts_p95_ms="),
            "zero-PTS peer must omit pts_p50/pts_p95 cleanly: {line_stut}"
        );
        assert!(line_stut.ends_with("vpu_max_ms=1.2"), "got: {line_stut}");

        // Tiny sub-frame burst duration (500 us) is clamped to 16,667 us so kbps does not explode
        let mut tiny = vec![500u32];
        let line2 =
            format_cadence_summary(&mut tiny, &mut [], 0, 0, 0, 1, 500, 10_000, 10_000, 0, None);
        assert!(line2.contains("clump4=1 "), "got: {line2}");
        assert!(line2.contains("kbps=4799 "), "got: {line2}");
        assert!(!line2.contains("rtt_ms="), "got: {line2}");
    }

    #[test]
    fn screen_pts_ntp_decoding_and_burst_clump_vs_30fps_cadence_xray() {
        let step_60fps_ntp: u64 = ((1u64 << 32) + 30) / 60; // ~16.667 ms in 32.32 NTP
        let step_30fps_ntp: u64 = ((1u64 << 32) + 15) / 30; // ~33.333 ms in 32.32 NTP

        // 1) Exact NTP 32.32 delta conversion, 128 B header extraction, rollover, and rejection rules
        let base_ntp: u64 = (3_980_000_000u64 << 32) | 0x1000_0000;
        let mut hdr = [0u8; SCREEN_HDR_LEN];
        hdr[8..16].copy_from_slice(&base_ntp.to_le_bytes());
        assert_eq!(screen_hdr_pts_ntp(&hdr), base_ntp);
        assert_eq!(
            ntp_pts_delta_us(base_ntp, base_ntp.wrapping_add(step_60fps_ntp)),
            Some(16_667)
        );
        assert_eq!(
            ntp_pts_delta_us(base_ntp, base_ntp.wrapping_add(step_30fps_ntp)),
            Some(33_333)
        );
        // 32-bit NTP second rollover (`0xFFFF_FFFF` -> `0x0000_0000`) stays exact
        let pre_wrap: u64 = (u64::from(u32::MAX) << 32) | 0xFD00_0000;
        let post_wrap = pre_wrap.wrapping_add(step_60fps_ntp);
        assert_eq!(post_wrap >> 32, 0);
        assert_eq!(ntp_pts_delta_us(pre_wrap, post_wrap), Some(16_667));
        // Zero, duplicate, backward, and >250 ms idle gaps are ignored cleanly
        assert_eq!(ntp_pts_delta_us(0, base_ntp), None);
        assert_eq!(ntp_pts_delta_us(base_ntp, 0), None);
        assert_eq!(ntp_pts_delta_us(base_ntp, base_ntp), None);
        assert_eq!(
            ntp_pts_delta_us(base_ntp, base_ntp.wrapping_sub(step_60fps_ntp)),
            None
        );
        assert_eq!(
            ntp_pts_delta_us(base_ntp, base_ntp + (1u64 << 30)),
            Some(250_000)
        ); // exact 250 ms boundary
        assert_eq!(
            ntp_pts_delta_us(base_ntp, base_ntp + (1u64 << 30) + 4_295),
            None
        ); // 250,001 us > 250 ms
        assert_eq!(ntp_pts_delta_us(base_ntp, base_ntp + (1u64 << 32)), None); // 1.0 s idle gap

        // 2) Burst-clumped 60 fps peer: encoder PTS stays smooth 16.6 ms while TCP dumps 5-frame
        //    clumps (83.3 ms gap followed by four 500 us bursts) -> pts_p50/p95=16.6, dt_p95=83.3, clump4=48!
        let mut rx_clumped = Vec::with_capacity(60);
        let mut pts_smooth = Vec::with_capacity(60);
        let mut clump_lt4 = 0u32;
        let mut gt50 = 0u32;
        let mut cur_ntp = base_ntp;
        for i in 0..60 {
            let rx_dt = if i % 5 == 0 { 83_333u32 } else { 500u32 };
            if u64::from(rx_dt) < SCREEN_CLUMP_US {
                clump_lt4 += 1;
            }
            if rx_dt > 50_000 {
                gt50 += 1;
            }
            rx_clumped.push(rx_dt);
            let next_ntp = cur_ntp.wrapping_add(step_60fps_ntp);
            pts_smooth.push(ntp_pts_delta_us(cur_ntp, next_ntp).unwrap());
            cur_ntp = next_ntp;
        }
        let active_us: u64 = rx_clumped.iter().map(|&d| u64::from(d)).sum();
        let line_clump = format_cadence_summary(
            &mut rx_clumped,
            &mut pts_smooth,
            gt50,
            gt50,
            gt50,
            clump_lt4,
            active_us,
            600_000,
            20_000,
            500,
            None,
        );
        assert!(
            line_clump.contains("dt_p95_ms=83.3 ") && line_clump.contains("clump4=48 "),
            "expected burst clumping signature in arrival metrics: {line_clump}"
        );
        assert!(
            line_clump.contains("pts_p50_ms=16.6 pts_p95_ms=16.6 "),
            "expected smooth 60 fps encoder PTS cadence alongside clumped arrivals: {line_clump}"
        );

        // 3) True 30 fps peer: both arrival and PTS cadence show 33.3 ms with clump4=0
        let mut rx_30 = vec![33_333u32; 30];
        let mut pts_30 = vec![33_333u32; 30];
        let line_30 = format_cadence_summary(
            &mut rx_30,
            &mut pts_30,
            30,
            0,
            0,
            0,
            1_000_000,
            500_000,
            22_000,
            400,
            None,
        );
        assert!(
            line_30.contains("dt_p50_ms=33.3 ")
                && line_30.contains("clump4=0 pts_p50_ms=33.3 pts_p95_ms=33.3 "),
            "expected 30 fps signature in both arrival and PTS: {line_30}"
        );
    }

    #[test]
    fn screen_frame_boundary_eof_reports_clean_close_while_mid_frame_truncation_errors() {
        use std::os::unix::net::UnixListener;
        use std::sync::Mutex;

        let dir = std::env::temp_dir().join(format!("cprx-scr-eof-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let vpu_path = dir.join("vpu.sock");
        let _vpu_srv = UnixListener::bind(&vpu_path).unwrap();

        // 1) Clean frame-boundary EOF right before RTSP TEARDOWN (`mark_expect_teardown`) -> on_closed("teardown"), 0 errors
        let closed_reasons: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let errors: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let cr1 = Arc::clone(&closed_reasons);
        let er1 = Arc::clone(&errors);
        let accepted_lines: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let acc1 = Arc::clone(&accepted_lines);
        let (port, handle) = spawn_screen_receiver(
            ScreenStreamConfig {
                shared_secret: [0x11u8; 32],
                stream_connection_id: 7,
                vpu_stream_sock: vpu_path.clone(),
                screen_rcvbuf: 0,
            },
            Arc::new(VideoFramePll::new()),
            |_| {},
            move |acc| {
                acc1.lock().unwrap().push(acc);
            },
            |_| {},
            |_, _| {},
            || {},
            || {},
            move |reason| {
                cr1.lock().unwrap().push(reason.to_string());
            },
            move |err| {
                er1.lock().unwrap().push(err);
            },
        )
        .unwrap();

        let peer = TcpStream::connect(("127.0.0.1", port)).unwrap();
        drop(peer); // Clean EOF on frame boundary
        thread::sleep(Duration::from_millis(20));
        handle.mark_expect_teardown();
        for _ in 0..40 {
            if !closed_reasons.lock().unwrap().is_empty() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(closed_reasons.lock().unwrap().as_slice(), &["teardown"]);
        assert!(
            accepted_lines
                .lock()
                .unwrap()
                .first()
                .is_some_and(|l| l.starts_with("accept_ms=")),
            "expected SCREEN_ACCEPTED callback on peer connect"
        );
        assert!(
            errors.lock().unwrap().is_empty(),
            "clean teardown EOF must not emit SCREEN_ERROR: {:?}",
            errors.lock().unwrap()
        );

        // 2) Truncated mid-header EOF (12 bytes instead of 128 B) -> MUST emit SCREEN_ERROR!
        let closed2: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let errors2: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let cr2 = Arc::clone(&closed2);
        let er2 = Arc::clone(&errors2);
        let (port2, _handle2) = spawn_screen_receiver(
            ScreenStreamConfig {
                shared_secret: [0x22u8; 32],
                stream_connection_id: 8,
                vpu_stream_sock: vpu_path,
                screen_rcvbuf: 0,
            },
            Arc::new(VideoFramePll::new()),
            |_| {},
            |_| {},
            |_| {},
            |_, _| {},
            || {},
            || {},
            move |reason| {
                cr2.lock().unwrap().push(reason.to_string());
            },
            move |err| {
                er2.lock().unwrap().push(err);
            },
        )
        .unwrap();

        let mut peer2 = TcpStream::connect(("127.0.0.1", port2)).unwrap();
        peer2.write_all(&[0u8; 12]).unwrap();
        drop(peer2);
        for _ in 0..50 {
            if !errors2.lock().unwrap().is_empty() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(
            !errors2.lock().unwrap().is_empty(),
            "mid-header truncation MUST emit SCREEN_ERROR"
        );
        assert!(closed2.lock().unwrap().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn screen_socket_tuning_sets_ac_vi_priority_and_reads_live_tcp_info() {
        let listener = bind_screen_listener().expect("bind dual-stack screen listener");
        let port = listener.local_addr().unwrap().port();
        let client = TcpStream::connect(("127.0.0.1", port)).expect("connect loopback");
        let (server, _) = listener.accept().expect("accept loopback");
        tune_screen_socket(server.as_raw_fd(), 0);

        let mut prio: libc::c_int = -1;
        let mut prio_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let rc = unsafe {
            libc::getsockopt(
                server.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PRIORITY,
                (&mut prio as *mut libc::c_int).cast::<libc::c_void>(),
                &mut prio_len,
            )
        };
        assert_eq!(rc, 0);
        assert_eq!(
            prio, 5,
            "Screen TCP socket must set SO_PRIORITY=5 (WMM AC_VI)"
        );

        let mut tclass: libc::c_int = -1;
        let mut tclass_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        let rc_tc = unsafe {
            libc::getsockopt(
                server.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_TCLASS,
                (&mut tclass as *mut libc::c_int).cast::<libc::c_void>(),
                &mut tclass_len,
            )
        };
        assert_eq!(rc_tc, 0);
        assert_eq!(
            tclass, 0x80,
            "Screen TCP socket must set IPV6_TCLASS=0x80 (AC_VI)"
        );

        let metrics = query_screen_tcp_metrics(server.as_raw_fd())
            .expect("TCP_INFO must succeed on live Linux TCP socket");
        assert!(metrics.rcv_space > 0);
        drop(client);
    }

    #[test]
    fn screen_listener_sets_ac_vi_qos_and_nodelay_before_listen_and_early_cadence_window_rules() {
        let listener = bind_screen_listener().expect("bind screen listener");
        let fd = listener.as_raw_fd();

        let mut nodelay: libc::c_int = 0;
        let mut nlen = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        assert_eq!(
            unsafe {
                libc::getsockopt(
                    fd,
                    libc::IPPROTO_TCP,
                    libc::TCP_NODELAY,
                    (&mut nodelay as *mut libc::c_int).cast::<libc::c_void>(),
                    &mut nlen,
                )
            },
            0
        );
        assert_ne!(nodelay, 0, "TCP_NODELAY must be set before listen()");

        let mut tclass: libc::c_int = -1;
        let mut tlen = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        assert_eq!(
            unsafe {
                libc::getsockopt(
                    fd,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_TCLASS,
                    (&mut tclass as *mut libc::c_int).cast::<libc::c_void>(),
                    &mut tlen,
                )
            },
            0
        );
        assert_eq!(tclass, 0x80, "IPV6_TCLASS must be 0x80 before listen()");

        #[cfg(target_os = "linux")]
        {
            let mut ip_tos: libc::c_int = -1;
            let mut ilen = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            assert_eq!(
                unsafe {
                    libc::getsockopt(
                        fd,
                        libc::IPPROTO_IP,
                        libc::IP_TOS,
                        (&mut ip_tos as *mut libc::c_int).cast::<libc::c_void>(),
                        &mut ilen,
                    )
                },
                0
            );
            assert_eq!(ip_tos, 0x80, "IP_TOS must be 0x80 before listen()");

            let mut prio: libc::c_int = -1;
            let mut plen = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            assert_eq!(
                unsafe {
                    libc::getsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        libc::SO_PRIORITY,
                        (&mut prio as *mut libc::c_int).cast::<libc::c_void>(),
                        &mut plen,
                    )
                },
                0
            );
            assert_eq!(prio, 5, "SO_PRIORITY must be 5 before listen()");
        }

        // Verify SCREEN_ACCEPTED formatting with & without Linux TCP_INFO
        assert_eq!(format_screen_accepted(12, None), "accept_ms=12");
        assert_eq!(
            format_screen_accepted(
                18,
                Some(ScreenTcpMetrics {
                    rtt_us: 7_700,
                    rttvar_us: 1_900,
                    rcv_rtt_us: 0,
                    rcv_space: 14_600,
                    retrans: 0,
                    rcv_ooopack: Some(0),
                })
            ),
            "accept_ms=18 rtt_ms=7.7 rttvar_ms=1.9 rcv_space=14600"
        );

        // Verify non-overlapping 0..5 s SCREEN_CADENCE_EARLY + 5..35 s SCREEN_CADENCE gating
        assert_eq!(
            should_flush_cadence_window(4_999_999, 0, Some(0), false, 300),
            None
        );
        assert_eq!(
            should_flush_cadence_window(5_000_000, 0, Some(0), false, 9),
            None,
            "need >= 10 frames before SCREEN_CADENCE_EARLY"
        );
        assert_eq!(
            should_flush_cadence_window(5_000_000, 0, Some(0), false, 10),
            Some(true)
        );
        assert_eq!(
            should_flush_cadence_window(34_999_999, 5_000_000, Some(0), true, 1800),
            None
        );
        assert_eq!(
            should_flush_cadence_window(35_000_000, 5_000_000, Some(0), true, 1800),
            Some(false)
        );
    }
}
