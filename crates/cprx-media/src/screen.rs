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
use std::time::Duration;

pub const SCREEN_HDR_LEN: usize = 128;
pub const MAX_VPU_FRAME_BYTES: usize = 4 * 1024 * 1024;
pub const VPU_SOCK_SNDBUF: libc::c_int = 1_048_576;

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
    frames_decoded: Arc<AtomicU32>,
    force_sps_pps: Arc<AtomicBool>,
}

impl ScreenStreamHandle {
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }

    pub fn request_sps_pps_prepend(&self) {
        self.force_sps_pps.store(true, Ordering::SeqCst);
    }

    pub fn frames_decoded(&self) -> u32 {
        self.frames_decoded.load(Ordering::Relaxed)
    }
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
    if unsafe { libc::listen(fd, 2) } < 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err);
    }
    Ok(unsafe { TcpListener::from_raw_fd(fd) })
}

fn tune_screen_socket(fd: RawFd, rcvbuf: u32) {
    let tos: libc::c_int = 0x80; // WMM AC_VI (DSCP CS4)
    let one: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_TCLASS,
            &tos as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_TOS,
            &tos as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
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

fn read_exact_stoppable(
    stream: &mut TcpStream,
    buf: &mut [u8],
    stop: &AtomicBool,
) -> io::Result<bool> {
    let fd = stream.as_raw_fd();
    let mut off = 0usize;
    let mut stalled_ticks = 0u8;
    while off < buf.len() {
        if stop.load(Ordering::Relaxed) {
            return Ok(false);
        }
        match stream.read(&mut buf[off..]) {
            Ok(0) => return Ok(false),
            Ok(n) => {
                off += n;
                stalled_ticks = 0;
                // Linux `TCP_QUICKACK` is one-shot; re-arm per segment during multi-packet
                // 20-60 KB video frames so the kernel never falls back to 40 ms delayed-ACK!
                quickack(fd);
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
    Ok(true)
}

/// Formats one 30 s `SCREEN_CADENCE` summary line including inter-frame percentiles, stall counts,
/// and active-motion H.264 payload bitrate/size telemetry (`kbps`, `avg_bytes`, `max_bytes`).
pub fn format_cadence_summary(
    dts: &mut [u32],
    gt25: u32,
    gt35: u32,
    gt50: u32,
    active_us: u64,
    active_bytes: u64,
    max_bytes: u32,
) -> String {
    let n = dts.len();
    debug_assert!(n > 0);
    // Compact shellsort (~80 B codegen vs ~8 KiB driftsort; <0.1 ms once/30s)
    let mut gap = n / 2;
    while gap > 0 {
        for i in gap..n {
            let v = dts[i];
            let mut j = i;
            while j >= gap && dts[j - gap] > v {
                dts[j] = dts[j - gap];
                j -= gap;
            }
            dts[j] = v;
        }
        gap /= 2;
    }
    let pct_tenths = |num: usize| -> (u32, u32) {
        let idx = ((n - 1) * num / 100).min(n - 1);
        let tenths = dts[idx] / 100;
        (tenths / 10, tenths % 10)
    };
    let (p50_i, p50_f) = pct_tenths(50);
    let (p95_i, p95_f) = pct_tenths(95);
    let (p99_i, p99_f) = pct_tenths(99);
    let max_t = dts[n - 1] / 100;
    let avg_bytes = active_bytes / (n as u64);
    // Clamp sub-frame burst durations (>= 1 frame @ 60 fps = 16,667 us) so tiny 2-frame TCP clumps
    // never report artificially inflated burst drain rates.
    let denom_us = active_us.max(16_667);
    let kbps = active_bytes.saturating_mul(8_000) / denom_us;
    format!(
        "frames={n} dt_p50_ms={p50_i}.{p50_f} dt_p95_ms={p95_i}.{p95_f} dt_p99_ms={p99_i}.{p99_f} dt_max_ms={}.{} gt25={gt25} gt35={gt35} gt50={gt50} kbps={kbps} avg_bytes={avg_bytes} max_bytes={max_bytes}",
        max_t / 10,
        max_t % 10
    )
}

/// Binds the Screen H.264 TCP listener and spawns the zero-alloc NEON decrypt -> VPU worker.
#[allow(clippy::too_many_arguments)]
pub fn spawn_screen_receiver<FAttach, FIdr, FCad, FKf, FAct, FErr>(
    cfg: ScreenStreamConfig,
    pll: Arc<VideoFramePll>,
    on_vpu_attached: FAttach,
    on_first_idr: FIdr,
    on_cadence: FCad,
    on_need_keyframe: FKf,
    on_activity: FAct,
    on_error: FErr,
) -> io::Result<(u16, ScreenStreamHandle)>
where
    FAttach: Fn(&str) + Send + 'static,
    FIdr: Fn(usize) + Send + 'static,
    FCad: Fn(String) + Send + 'static,
    FKf: Fn() + Send + 'static,
    FAct: Fn() + Send + 'static,
    FErr: Fn(String) + Send + 'static,
{
    let listener = bind_screen_listener()?;
    let port = listener.local_addr()?.port();
    listener.set_nonblocking(true)?;

    let stop = Arc::new(AtomicBool::new(false));
    let frames_decoded = Arc::new(AtomicU32::new(0));
    let force_sps_pps = Arc::new(AtomicBool::new(true));

    let handle = ScreenStreamHandle {
        stop: Arc::clone(&stop),
        frames_decoded: Arc::clone(&frames_decoded),
        force_sps_pps: Arc::clone(&force_sps_pps),
    };

    thread::Builder::new()
        .name("cprx-screen".into())
        .spawn(move || {
            let mut stream = loop {
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                match listener.accept() {
                    Ok((s, _)) => break s,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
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

            let keys = derive_data_stream_keys(&cfg.shared_secret, cfg.stream_connection_id);
            let decrypt_key = keys.server_read_key;

            // Pre-allocated reusable buffers -> ZERO per-frame heap allocations!
            let mut hdr = [0u8; SCREEN_HDR_LEN];
            let mut rx_buf: Vec<u8> = Vec::with_capacity(256 * 1024);
            let mut vpu_buf: Vec<u8> = Vec::with_capacity(256 * 1024);
            let mut cadence_dts: Vec<u32> = Vec::with_capacity(2048);
            let mut cadence_win_start_us: u64 = mono_us();
            let mut prev_frame_us: u64 = 0;
            let mut gt25: u32 = 0;
            let mut gt35: u32 = 0;
            let mut gt50: u32 = 0;
            let mut win_active_us: u64 = 0;
            let mut win_active_bytes: u64 = 0;
            let mut win_max_bytes: u32 = 0;
            let mut avcc_cfg: Option<AvccConfig> = None;
            let mut frame_counter: u64 = 0;
            let mut first_idr_seen = false;
            let mut last_activity_us: u64 = 0;
            let mut maybe_report_activity = |now_us: u64| {
                if now_us.saturating_sub(last_activity_us) >= 500_000 {
                    last_activity_us = now_us;
                    on_activity();
                }
            };

            let mut vpu_sink = match VpuSink::open(&cfg.vpu_stream_sock) {
                Ok(s) => {
                    on_vpu_attached("direct");
                    Some(s)
                }
                Err(e) => {
                    on_error(format!("VPU attach failed: {e}"));
                    None
                }
            };

            while !stop.load(Ordering::Relaxed) {
                match read_exact_stoppable(&mut stream, &mut hdr, &stop) {
                    Ok(true) => {}
                    Ok(false) => {
                        if !stop.load(Ordering::Relaxed) {
                            on_error("screen TCP peer closed unexpectedly".into());
                        }
                        break;
                    }
                    Err(e) => {
                        on_error(format!("screen hdr read: {e}"));
                        break;
                    }
                }
                quickack(stream.as_raw_fd());

                let body_size = u32::from_le_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
                let opcode = hdr[4];

                if body_size > MAX_VPU_FRAME_BYTES {
                    on_error(format!("screen body_size {body_size} exceeds 4 MiB"));
                    break;
                }

                match opcode {
                    OPCODE_VIDEO_CONFIG => {
                        rx_buf.resize(body_size, 0);
                        match read_exact_stoppable(&mut stream, &mut rx_buf[..body_size], &stop) {
                            Ok(true) => {
                                if let Some(parsed) = parse_avcc_config(&rx_buf[..body_size]) {
                                    avcc_cfg = Some(parsed);
                                    force_sps_pps.store(true, Ordering::Relaxed);
                                }
                            }
                            Ok(false) => break,
                            Err(e) => {
                                on_error(format!("screen config read: {e}"));
                                break;
                            }
                        }
                    }
                    OPCODE_VIDEO_FRAME => {
                        if body_size < TAG_LEN {
                            on_error(format!(
                                "screen encrypted VideoFrame body_size {body_size} < 16"
                            ));
                            break;
                        }
                        rx_buf.resize(body_size, 0);
                        match read_exact_stoppable(&mut stream, &mut rx_buf[..body_size], &stop) {
                            Ok(true) => {}
                            Ok(false) => break,
                            Err(e) => {
                                on_error(format!("screen frame read: {e}"));
                                break;
                            }
                        }
                        quickack(stream.as_raw_fd());

                        let ct_len = body_size - TAG_LEN;
                        let (payload, tag_slice) = rx_buf[..body_size].split_at_mut(ct_len);
                        let tag: [u8; TAG_LEN] = tag_slice.try_into().unwrap();
                        let nonce = hap_counter_nonce(frame_counter);
                        if aead::open_in_place(&decrypt_key, &nonce, &hdr, payload, &tag).is_err() {
                            on_error(format!(
                                "screen ChaCha20-Poly1305 auth failed at frame {frame_counter} (body_size={body_size})"
                            ));
                            break;
                        }
                        frame_counter = frame_counter.wrapping_add(1);
                        let now_us = mono_us();
                        pll.observe_frame(now_us);
                        maybe_report_activity(now_us);
                        if prev_frame_us > 0 {
                            let dt_us = now_us.saturating_sub(prev_frame_us);
                            // Track active-motion inter-frame cadence & bitrate (ignore idle gaps > 250 ms)
                            if dt_us <= 250_000 {
                                if cadence_dts.len() < 2048 {
                                    cadence_dts.push(dt_us as u32);
                                    win_active_us = win_active_us.saturating_add(dt_us);
                                    win_active_bytes =
                                        win_active_bytes.saturating_add(ct_len as u64);
                                    win_max_bytes =
                                        win_max_bytes.max(ct_len.min(u32::MAX as usize) as u32);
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
                            }
                        }
                        prev_frame_us = now_us;
                        if now_us.saturating_sub(cadence_win_start_us) >= 30_000_000 {
                            if !cadence_dts.is_empty() {
                                on_cadence(format_cadence_summary(
                                    &mut cadence_dts,
                                    gt25,
                                    gt35,
                                    gt50,
                                    win_active_us,
                                    win_active_bytes,
                                    win_max_bytes,
                                ));
                                cadence_dts.clear();
                                gt25 = 0;
                                gt35 = 0;
                                gt50 = 0;
                                win_active_us = 0;
                                win_active_bytes = 0;
                                win_max_bytes = 0;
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
                                if let Err(e) = sink.write_frame(&vpu_buf) {
                                    on_error(format!("VPU write failed ({e}); reconnecting"));
                                    vpu_sink = None;
                                    force_sps_pps.store(true, Ordering::Relaxed);
                                    on_need_keyframe();
                                } else if is_idr && !first_idr_seen {
                                    first_idr_seen = true;
                                    on_first_idr(vpu_buf.len() - 4);
                                }
                            }
                            frames_decoded.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    OPCODE_KEEPALIVE | OPCODE_KEEPALIVE_BODY => {
                        if body_size > 0 {
                            rx_buf.resize(body_size, 0);
                            if !matches!(
                                read_exact_stoppable(&mut stream, &mut rx_buf[..body_size], &stop),
                                Ok(true)
                            ) {
                                break;
                            }
                        }
                        maybe_report_activity(mono_us());
                    }
                    _ => {
                        if body_size > 0 {
                            rx_buf.resize(body_size, 0);
                            if !matches!(
                                read_exact_stoppable(&mut stream, &mut rx_buf[..body_size], &stop),
                                Ok(true)
                            ) {
                                break;
                            }
                        }
                    }
                }
            }

            // Immediately close VPU stream socket (EOF) so no frozen frame remains on screen!
            drop(vpu_sink);
            pll.reset();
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
    fn format_cadence_summary_reports_exact_bitrate_and_frame_sizes() {
        // 60 fps over 1 s: 60 frames @ 16,667 us each, 20,000 B avg (1,200,000 B total -> 9600 kbps)
        let mut dts = vec![16_667u32; 60];
        let line = format_cadence_summary(&mut dts, 0, 0, 0, 1_000_000, 1_200_000, 48_500);
        assert!(line.contains("frames=60 "), "got: {line}");
        assert!(line.contains("dt_p50_ms=16.6 "), "got: {line}");
        assert!(line.contains("kbps=9600 "), "got: {line}");
        assert!(line.contains("avg_bytes=20000 "), "got: {line}");
        assert!(line.ends_with("max_bytes=48500"), "got: {line}");

        // Tiny sub-frame burst duration (500 us) is clamped to 16,667 us so kbps does not explode
        let mut tiny = vec![500u32];
        let line2 = format_cadence_summary(&mut tiny, 0, 0, 0, 500, 10_000, 10_000);
        assert!(line2.contains("kbps=4799 "), "got: {line2}");
    }
}
