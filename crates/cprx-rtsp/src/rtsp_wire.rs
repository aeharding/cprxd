// SPDX-License-Identifier: GPL-3.0-or-later
//! Clean-room RTSP/1.0 message framing (plaintext & HAP encrypted) + socket QoS helpers.

use cprx_hap::HapError;
use cprx_hap::stream::HapStreamCipher;
use std::io::{self, Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::time::{Duration, Instant};

pub const MAX_RTSP_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_RTSP_BODY_BYTES: usize = 4 * 1024 * 1024;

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

/// First-writer-wins session termination reason shared across RTSP, Reverse Event, TimeSync,
/// and external IPC disconnect threads (strictly 8-bit atomic — zero 64-bit atomics on ARMv7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum StopReason {
    None = 0,
    IpcDisconnect = 1,
    SessionReplaced = 2,
    TimesyncTimeout = 3,
    EventAcceptTimeout = 4,
    EventAcceptError = 5,
    EventWriteError = 6,
    EventReadTimeout = 7,
    EventReadError = 8,
    EventEof = 9,
    DaemonShutdown = 10,
}

impl StopReason {
    pub fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::IpcDisconnect,
            2 => Self::SessionReplaced,
            3 => Self::TimesyncTimeout,
            4 => Self::EventAcceptTimeout,
            5 => Self::EventAcceptError,
            6 => Self::EventWriteError,
            7 => Self::EventReadTimeout,
            8 => Self::EventReadError,
            9 => Self::EventEof,
            10 => Self::DaemonShutdown,
            _ => Self::None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "stopped",
            Self::IpcDisconnect => "ipc_disconnect",
            Self::SessionReplaced => "session_replaced",
            Self::TimesyncTimeout => "timesync_timeout",
            Self::EventAcceptTimeout => "event_accept_timeout",
            Self::EventAcceptError => "event_accept_error",
            Self::EventWriteError => "event_write_error",
            Self::EventReadTimeout => "event_read_timeout",
            Self::EventReadError => "event_read_error",
            Self::EventEof => "event_eof",
            Self::DaemonShutdown => "daemon_shutdown",
        }
    }
}

/// Lock-free stop flag + first-writer-wins root-cause latch for a single RTSP session.
#[derive(Default)]
pub struct SessionStopSignal {
    stopped: AtomicBool,
    reason: AtomicU8,
}

impl SessionStopSignal {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn trigger(&self, reason: StopReason) {
        if reason != StopReason::None {
            let _ = self.reason.compare_exchange(
                StopReason::None as u8,
                reason as u8,
                Ordering::SeqCst,
                Ordering::SeqCst,
            );
        }
        self.stopped.store(true, Ordering::SeqCst);
    }

    pub fn is_stopped(&self) -> bool {
        self.stopped.load(Ordering::Relaxed)
    }

    pub fn reason(&self) -> StopReason {
        StopReason::from_u8(self.reason.load(Ordering::Acquire))
    }
}

struct SessionLivenessInner {
    started_at: Instant,
    last_rtsp: Instant,
    last_keepalive: Option<Instant>,
    last_timesync: Option<Instant>,
    last_screen: Option<Instant>,
    last_event: Option<Instant>,
    rtsp_rx: u32,
    keepalive_rx: u32,
    timesync_rx: u32,
    last_ts_rtt_us: Option<u32>,
    win_ts_rtt_sum_us: u64,
    win_ts_rtt_max_us: u32,
    win_ts_rtt_count: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionLivenessSnapshot {
    pub uptime_ms: u64,
    pub rtsp_idle_ms: u64,
    pub kplv_idle_ms: Option<u64>,
    pub ts_idle_ms: Option<u64>,
    pub screen_idle_ms: Option<u64>,
    pub event_idle_ms: Option<u64>,
    pub rtsp_rx: u32,
    pub keepalive_rx: u32,
    pub timesync_rx: u32,
    pub ts_rtt_us: Option<u32>,
}

/// Multi-channel liveness tracker shared across RTSP Control, `keepAlivePort` UDP (`carplay-kplv`),
/// RTCP TimeSync UDP, Screen Video TCP, and Reverse Event TCP.
pub struct SessionLiveness {
    inner: Mutex<SessionLivenessInner>,
}

impl SessionLiveness {
    pub fn new(now: Instant) -> Self {
        Self {
            inner: Mutex::new(SessionLivenessInner {
                started_at: now,
                last_rtsp: now,
                last_keepalive: None,
                last_timesync: None,
                last_screen: None,
                last_event: None,
                rtsp_rx: 0,
                keepalive_rx: 0,
                timesync_rx: 0,
                last_ts_rtt_us: None,
                win_ts_rtt_sum_us: 0,
                win_ts_rtt_max_us: 0,
                win_ts_rtt_count: 0,
            }),
        }
    }

    pub fn record_rtsp(&self, now: Instant) {
        if let Ok(mut g) = self.inner.lock() {
            g.last_rtsp = now;
            g.rtsp_rx = g.rtsp_rx.saturating_add(1);
        }
    }

    pub fn record_keepalive(&self, now: Instant) {
        if let Ok(mut g) = self.inner.lock() {
            g.last_keepalive = Some(now);
            g.keepalive_rx = g.keepalive_rx.saturating_add(1);
        }
    }

    pub fn record_timesync(&self, now: Instant) {
        if let Ok(mut g) = self.inner.lock() {
            g.last_timesync = Some(now);
            g.timesync_rx = g.timesync_rx.saturating_add(1);
        }
    }

    /// Records a measured RTCP TimeSync round-trip time sample (in microseconds) for
    /// `SCREEN_CADENCE` and `SESSION_LIVENESS` latency telemetry.
    pub fn record_timesync_rtt_us(&self, rtt_us: u32) {
        if let Ok(mut g) = self.inner.lock() {
            g.last_ts_rtt_us = Some(rtt_us);
            g.win_ts_rtt_sum_us = g.win_ts_rtt_sum_us.saturating_add(u64::from(rtt_us));
            g.win_ts_rtt_max_us = g.win_ts_rtt_max_us.max(rtt_us);
            g.win_ts_rtt_count = g.win_ts_rtt_count.saturating_add(1);
        }
    }

    /// Drains the accumulated TimeSync RTT window as `(avg_us, max_us)` and resets the window.
    pub fn take_timesync_rtt_window(&self) -> Option<(u32, u32)> {
        let mut g = self.inner.lock().ok()?;
        if g.win_ts_rtt_count == 0 {
            return None;
        }
        let avg =
            (g.win_ts_rtt_sum_us / u64::from(g.win_ts_rtt_count)).min(u64::from(u32::MAX)) as u32;
        let max = g.win_ts_rtt_max_us;
        g.win_ts_rtt_sum_us = 0;
        g.win_ts_rtt_max_us = 0;
        g.win_ts_rtt_count = 0;
        Some((avg, max))
    }

    pub fn record_screen(&self, now: Instant) {
        if let Ok(mut g) = self.inner.lock() {
            g.last_screen = Some(now);
        }
    }

    pub fn record_event_ack(&self, now: Instant) {
        if let Ok(mut g) = self.inner.lock() {
            g.last_event = Some(now);
        }
    }

    /// Elapsed time since the most recent inbound RTSP Control request alone.
    pub fn rtsp_idle(&self, now: Instant) -> Duration {
        self.inner
            .lock()
            .map(|g| now.saturating_duration_since(g.last_rtsp))
            .unwrap_or(Duration::ZERO)
    }

    /// Elapsed time since the most recent activity on ANY live session channel
    /// (RTSP Control, `keepAlivePort`, TimeSync, Screen TCP, or Event TCP ACK).
    pub fn idle_since_any(&self, now: Instant) -> Duration {
        let Ok(g) = self.inner.lock() else {
            return Duration::ZERO;
        };
        let mut latest = g.last_rtsp;
        for opt in [
            g.last_keepalive,
            g.last_timesync,
            g.last_screen,
            g.last_event,
        ] {
            if let Some(t) = opt
                && t > latest
            {
                latest = t;
            }
        }
        now.saturating_duration_since(latest)
    }

    /// Returns `true` if any non-TimeSync channel (RTSP Control, `keepAlivePort`, Screen TCP,
    /// or Reverse Event ACK) observed peer activity within `max_age`.
    pub fn is_other_channel_fresh(&self, now: Instant, max_age: Duration) -> bool {
        let Ok(g) = self.inner.lock() else {
            return false;
        };
        if now.saturating_duration_since(g.last_rtsp) < max_age {
            return true;
        }
        for opt in [g.last_keepalive, g.last_screen, g.last_event] {
            if let Some(t) = opt
                && now.saturating_duration_since(t) < max_age
            {
                return true;
            }
        }
        false
    }

    pub fn snapshot(&self, now: Instant) -> SessionLivenessSnapshot {
        let g = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let ms = |t: Instant| now.saturating_duration_since(t).as_millis() as u64;
        SessionLivenessSnapshot {
            uptime_ms: ms(g.started_at),
            rtsp_idle_ms: ms(g.last_rtsp),
            kplv_idle_ms: g.last_keepalive.map(ms),
            ts_idle_ms: g.last_timesync.map(ms),
            screen_idle_ms: g.last_screen.map(ms),
            event_idle_ms: g.last_event.map(ms),
            rtsp_rx: g.rtsp_rx,
            keepalive_rx: g.keepalive_rx,
            timesync_rx: g.timesync_rx,
            ts_rtt_us: g.last_ts_rtt_us,
        }
    }
}

type ParsedRtspHeaders = (usize, String, Vec<(String, String)>, usize);

#[derive(Debug, Clone)]
pub struct RtspRequest {
    pub method: String,
    pub uri: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl RtspRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn cseq(&self) -> &str {
        self.header("CSeq").unwrap_or("0")
    }
}

#[derive(Debug, Clone)]
pub struct RtspResponse {
    pub status_code: u16,
    pub reason: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl RtspResponse {
    pub fn ok(cseq: &str, content_type: Option<&str>, body: Vec<u8>) -> Self {
        let mut headers = vec![
            ("CSeq".to_string(), cseq.to_string()),
            ("Server".to_string(), "AirTunes/320.20".to_string()),
        ];
        if let Some(ct) = content_type {
            headers.push(("Content-Type".to_string(), ct.to_string()));
        }
        if !body.is_empty() {
            headers.push(("Content-Length".to_string(), body.len().to_string()));
        }
        Self {
            status_code: 200,
            reason: "OK".to_string(),
            headers,
            body,
        }
    }

    pub fn status(code: u16, reason: &str, cseq: &str) -> Self {
        Self {
            status_code: code,
            reason: reason.to_string(),
            headers: vec![
                ("CSeq".to_string(), cseq.to_string()),
                ("Server".to_string(), "AirTunes/320.20".to_string()),
            ],
            body: Vec::new(),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(128 + self.body.len());
        let _ = write!(out, "RTSP/1.0 {} {}\r\n", self.status_code, self.reason);
        for (k, v) in &self.headers {
            let _ = write!(out, "{k}: {v}\r\n");
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&self.body);
        out
    }

    /// Encodes a `200 OK` RTSP response directly from a borrowed body slice (avoids an
    /// intermediate body `Vec<u8>` clone on hot cached responses like `GET /info`).
    pub fn encode_ok_slice(cseq: &str, content_type: Option<&str>, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(128 + body.len());
        let _ = write!(
            out,
            "RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nServer: AirTunes/320.20\r\n"
        );
        if let Some(ct) = content_type {
            let _ = write!(out, "Content-Type: {ct}\r\n");
        }
        if !body.is_empty() {
            let _ = write!(out, "Content-Length: {}\r\n", body.len());
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(body);
        out
    }
}

pub fn encode_rtsp_request(
    method: &str,
    uri: &str,
    cseq: u32,
    content_type: Option<&str>,
    body: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(160 + body.len());
    let _ = write!(out, "{method} {uri} RTSP/1.0\r\n");
    let _ = write!(out, "CSeq: {cseq}\r\n");
    if let Some(ct) = content_type {
        let _ = write!(out, "Content-Type: {ct}\r\n");
    }
    if !body.is_empty() {
        let _ = write!(out, "Content-Length: {}\r\n", body.len());
    }
    out.extend_from_slice(b"\r\n");
    out.extend_from_slice(body);
    out
}

/// Transparent plaintext / HAP-encrypted RTSP TCP stream with internal read-ahead buffer.
pub struct RtspConn {
    stream: TcpStream,
    cipher: Option<HapStreamCipher>,
    rx_buf: Vec<u8>,
}

impl RtspConn {
    pub fn new(stream: TcpStream) -> Self {
        let _ = stream.set_nodelay(true);
        Self {
            stream,
            cipher: None,
            rx_buf: Vec::with_capacity(2048),
        }
    }

    pub fn stream(&self) -> &TcpStream {
        &self.stream
    }

    pub fn upgrade_hap(&mut self, cipher: HapStreamCipher) {
        self.cipher = Some(cipher);
    }

    pub fn is_encrypted(&self) -> bool {
        self.cipher.is_some()
    }

    pub fn has_buffered_data(&self) -> bool {
        !self.rx_buf.is_empty()
    }

    pub fn raw_fd(&self) -> RawFd {
        self.stream.as_raw_fd()
    }

    pub fn write_all_rtsp(&mut self, bytes: &[u8]) -> Result<(), HapError> {
        if let Some(ref mut c) = self.cipher {
            c.write_encrypted(&mut self.stream, bytes)?;
        } else {
            self.stream.write_all(bytes)?;
            self.stream.flush()?;
        }
        Ok(())
    }

    fn fill_more(&mut self) -> Result<usize, HapError> {
        let n = if let Some(ref mut c) = self.cipher {
            c.read_frame_into(&mut self.stream, &mut self.rx_buf)?
        } else {
            let mut tmp = [0u8; 4096];
            loop {
                match self.stream.read(&mut tmp) {
                    Ok(0) => break 0,
                    Ok(k) => {
                        self.rx_buf.extend_from_slice(&tmp[..k]);
                        break k;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(HapError::Io(e)),
                }
            }
        };
        if n > 0 {
            set_tcp_quickack(self.stream.as_raw_fd());
        }
        Ok(n)
    }

    /// Reads one complete RTSP request atomically; returns `Ok(None)` on clean EOF.
    pub fn read_request(&mut self) -> Result<Option<RtspRequest>, HapError> {
        let Some((header_end, first_line, headers, content_len)) = self.read_headers()? else {
            return Ok(None);
        };
        let mut parts = first_line.split_whitespace();
        let method = parts
            .next()
            .ok_or_else(|| HapError::InvalidFormat("empty RTSP request line".into()))?
            .to_string();
        let uri = parts
            .next()
            .ok_or_else(|| HapError::InvalidFormat("missing RTSP URI".into()))?
            .to_string();

        self.ensure_buffered(header_end + content_len)?;
        self.rx_buf.drain(..header_end);
        let body: Vec<u8> = self.rx_buf.drain(..content_len).collect();
        Ok(Some(RtspRequest {
            method,
            uri,
            headers,
            body,
        }))
    }

    /// Reads one complete RTSP response atomically; returns `Ok(None)` on clean EOF.
    pub fn read_response(&mut self) -> Result<Option<RtspResponse>, HapError> {
        let Some((header_end, first_line, headers, content_len)) = self.read_headers()? else {
            return Ok(None);
        };
        let mut parts = first_line.splitn(3, ' ');
        let _proto = parts.next().unwrap_or("");
        let status_code = parts
            .next()
            .and_then(|s| s.parse::<u16>().ok())
            .ok_or_else(|| HapError::InvalidFormat(format!("bad RTSP status: {first_line}")))?;
        let reason = parts.next().unwrap_or("").to_string();

        self.ensure_buffered(header_end + content_len)?;
        self.rx_buf.drain(..header_end);
        let body: Vec<u8> = self.rx_buf.drain(..content_len).collect();
        Ok(Some(RtspResponse {
            status_code,
            reason,
            headers,
            body,
        }))
    }

    fn read_headers(&mut self) -> Result<Option<ParsedRtspHeaders>, HapError> {
        loop {
            if let Some(pos) = find_crlf_crlf(&self.rx_buf) {
                let header_end = pos + 4;
                let hdr_str = std::str::from_utf8(&self.rx_buf[..pos])
                    .map_err(|_| HapError::InvalidFormat("non-utf8 RTSP headers".into()))?;
                let mut lines = hdr_str.split("\r\n");
                let first_line = lines.next().unwrap_or("").to_string();
                let mut headers = Vec::new();
                let mut content_len = 0usize;
                for line in lines {
                    if let Some((k, v)) = line.split_once(':') {
                        let key = k.trim().to_string();
                        let val = v.trim().to_string();
                        if key.eq_ignore_ascii_case("Content-Length") {
                            content_len = val.parse::<usize>().map_err(|_| {
                                HapError::InvalidFormat("invalid Content-Length".into())
                            })?;
                            if content_len > MAX_RTSP_BODY_BYTES {
                                return Err(HapError::InvalidFormat(
                                    "RTSP body exceeds 4 MiB".into(),
                                ));
                            }
                        }
                        headers.push((key, val));
                    }
                }
                return Ok(Some((header_end, first_line, headers, content_len)));
            }
            if self.rx_buf.len() > MAX_RTSP_HEADER_BYTES {
                return Err(HapError::InvalidFormat("RTSP header exceeds 16 KiB".into()));
            }
            let n = self.fill_more()?;
            if n == 0 {
                return if self.rx_buf.is_empty() {
                    Ok(None)
                } else {
                    Err(HapError::Io(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "EOF mid RTSP header",
                    )))
                };
            }
        }
    }

    fn ensure_buffered(&mut self, needed: usize) -> Result<(), HapError> {
        while self.rx_buf.len() < needed {
            let n = self.fill_more()?;
            if n == 0 {
                return Err(HapError::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "EOF mid RTSP body",
                )));
            }
        }
        Ok(())
    }
}

fn find_crlf_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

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

// ── Socket QoS & Dual-Stack Helpers ───────────────────────────────────────────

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

/// Binds a dual-stack IPv6+IPv4 TCP listener (`[::]:port` with `IPV6_V6ONLY = 0`), setting
/// `TCP_NODELAY = 1` and optional WMM QoS (`IP_TOS` / `IPV6_TCLASS` / Linux `SO_PRIORITY`)
/// strictly BEFORE `listen()` so kernel-generated `SYN-ACK` packets inherit QoS on frame 0.
pub fn bind_dual_stack_tcp_qos(port: u16, tos: Option<i32>) -> io::Result<TcpListener> {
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
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_NODELAY,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    if let Some(t) = tos {
        set_socket_qos(fd, t);
    }

    let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
    addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
    addr.sin6_port = port.to_be();
    let rc = unsafe {
        libc::bind(
            fd,
            &addr as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err);
    }
    if unsafe { libc::listen(fd, 8) } < 0 {
        let err = io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(err);
    }
    Ok(unsafe { TcpListener::from_raw_fd(fd) })
}

/// Binds a dual-stack IPv6+IPv4 TCP listener (`[::]:port` with `IPV6_V6ONLY = 0`).
pub fn bind_dual_stack_tcp(port: u16) -> io::Result<TcpListener> {
    bind_dual_stack_tcp_qos(port, None)
}

/// Applies `IP_TOS` and/or `IPV6_TCLASS` WMM DSCP marking (`0xC0` AC_VO, `0x80` AC_VI, `0x00` AC_BE),
/// plus best-effort Linux `SO_PRIORITY` (`6` for `AC_VO` `0xC0`, `5` for `AC_VI` `0x80`) so wireless
/// qdisc/driver queues classify IPv4 and IPv6 sockets reliably even if DSCP mapping varies.
pub fn set_socket_qos(fd: RawFd, tos: i32) {
    let val: libc::c_int = tos;
    unsafe {
        // Set both IPV6_TCLASS (for IPv6/dual-stack) and IP_TOS (for IPv4/v4-mapped)
        libc::setsockopt(
            fd,
            libc::IPPROTO_IPV6,
            libc::IPV6_TCLASS,
            &val as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        libc::setsockopt(
            fd,
            libc::IPPROTO_IP,
            libc::IP_TOS,
            &val as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        #[cfg(target_os = "linux")]
        if let Some(prio) = match tos {
            0xC0 => Some(6 as libc::c_int),
            0x80 => Some(5 as libc::c_int),
            _ => None,
        } {
            let _ = libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_PRIORITY,
                &prio as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
}

/// Re-arms Linux one-shot `TCP_QUICKACK` to avoid 40 ms delayed-ACK stalls.
pub fn set_tcp_quickack(fd: RawFd) {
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

/// Enables kernel TCP keepalive (`10 s` idle + `5 x 3 s` probes = `25 s`) and Linux
/// `TCP_USER_TIMEOUT = 20 s` so transient 2.4 GHz Wi-Fi congestion bursts never drop live
/// sessions while genuinely dead half-open Wi-Fi blackholes still tear down cleanly.
pub fn set_tcp_keepalive(fd: RawFd) {
    unsafe {
        let one: libc::c_int = 1;
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_KEEPALIVE,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        #[cfg(target_os = "linux")]
        {
            let idle: libc::c_int = TCP_KEEPIDLE_SECS;
            let intvl: libc::c_int = TCP_KEEPINTVL_SECS;
            let cnt: libc::c_int = TCP_KEEPCNT_PROBES;
            let user_to_ms: libc::c_uint = TCP_USER_TIMEOUT_MS;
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
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn tcp_keepalive_user_timeout_exceeds_probe_window() {
        let probe_window_ms = (TCP_KEEPINTVL_SECS as u32) * (TCP_KEEPCNT_PROBES as u32) * 1000;
        assert!(
            TCP_USER_TIMEOUT_MS >= probe_window_ms,
            "TCP_USER_TIMEOUT must not cut short the keepalive probe sequence"
        );
    }

    #[test]
    fn normalize_ip_maps_ipv4_mapped_v6_to_v4() {
        let v4 = Ipv4Addr::new(192, 168, 100, 10);
        let mapped = IpAddr::V6(v4.to_ipv6_mapped());
        assert_eq!(normalize_ip(mapped), IpAddr::V4(v4));
        assert_eq!(normalize_ip(IpAddr::V4(v4)), IpAddr::V4(v4));
        let ll = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 1, 2, 3, 4));
        assert_eq!(normalize_ip(ll), ll);
    }

    #[test]
    fn stop_signal_is_first_writer_wins() {
        let sig = SessionStopSignal::new();
        assert!(!sig.is_stopped());
        assert_eq!(sig.reason(), StopReason::None);

        sig.trigger(StopReason::EventReadTimeout);
        sig.trigger(StopReason::IpcDisconnect);
        assert!(sig.is_stopped());
        assert_eq!(sig.reason(), StopReason::EventReadTimeout);
        assert_eq!(sig.reason().as_str(), "event_read_timeout");
    }

    #[test]
    fn session_liveness_tracks_multichannel_heartbeats_and_detects_total_silence() {
        let t0 = Instant::now();
        let live = SessionLiveness::new(t0);

        // At t0 + 18 s with ONLY keepAlivePort UDP heartbeat at t0 + 16 s:
        // RTSP is quiet >15 s, yet multi-channel idle is only 2 s and other channel is fresh!
        live.record_keepalive(t0 + Duration::from_secs(16));
        let t18 = t0 + Duration::from_secs(18);
        assert_eq!(live.rtsp_idle(t18), Duration::from_secs(18));
        assert_eq!(live.idle_since_any(t18), Duration::from_secs(2));
        assert!(live.is_other_channel_fresh(t18, Duration::from_secs(25)));

        // Screen TCP activity at t0 + 28 s keeps session alive even if RTSP & kplv pause
        live.record_screen(t0 + Duration::from_secs(28));
        let t35 = t0 + Duration::from_secs(35);
        assert_eq!(live.idle_since_any(t35), Duration::from_secs(7));
        assert!(live.is_other_channel_fresh(t35, Duration::from_secs(25)));

        // TimeSync alone does NOT count as "other_channel_fresh"
        live.record_timesync(t0 + Duration::from_secs(55));
        let t60 = t0 + Duration::from_secs(60);
        assert_eq!(live.idle_since_any(t60), Duration::from_secs(5));
        assert!(!live.is_other_channel_fresh(t60, Duration::from_secs(25)));

        // Total silence across all channels after t0 + 55 s exceeds 30 s at t0 + 86 s
        let t86 = t0 + Duration::from_secs(86);
        assert_eq!(live.idle_since_any(t86), Duration::from_secs(31));
        assert!(!live.is_other_channel_fresh(t86, Duration::from_secs(25)));

        let snap = live.snapshot(t86);
        assert_eq!(snap.keepalive_rx, 1);
        assert_eq!(snap.timesync_rx, 1);
        assert_eq!(snap.rtsp_rx, 0);
        assert_eq!(snap.ts_rtt_us, None);

        // TimeSync RTT window tracks avg/max and resets cleanly on drain
        assert_eq!(live.take_timesync_rtt_window(), None);
        live.record_timesync_rtt_us(2_000);
        live.record_timesync_rtt_us(6_000);
        live.record_timesync_rtt_us(160_000);
        assert_eq!(live.snapshot(t86).ts_rtt_us, Some(160_000));
        assert_eq!(live.take_timesync_rtt_window(), Some((56_000, 160_000)));
        assert_eq!(live.take_timesync_rtt_window(), None);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn event_tcp_info_reads_live_loopback_socket_metrics() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        client.set_nodelay(true).unwrap();
        client.write_all(b"ping-event-tcp!").unwrap();
        let mut buf = [0u8; 15];
        server.read_exact(&mut buf).unwrap();

        let info = query_event_tcp_info(client.as_raw_fd())
            .expect("query_event_tcp_info must succeed on live Linux TCP socket");
        assert!(
            info.snd_cwnd > 0,
            "expected positive snd_cwnd, got {info:?}"
        );
        assert_eq!(info.total_retrans, 0);
        assert_eq!(query_event_tcp_info(-1), None);
    }

    #[test]
    fn bind_dual_stack_tcp_qos_sets_nodelay_and_wmm_before_listen() {
        for (tos, expected_prio) in [(0xC0, 6), (0x80, 5)] {
            let listener = bind_dual_stack_tcp_qos(0, Some(tos)).unwrap();
            let fd = listener.as_raw_fd();

            let mut nodelay: libc::c_int = 0;
            let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            let rc_nd = unsafe {
                libc::getsockopt(
                    fd,
                    libc::IPPROTO_TCP,
                    libc::TCP_NODELAY,
                    (&mut nodelay as *mut libc::c_int).cast::<libc::c_void>(),
                    &mut len,
                )
            };
            assert_eq!(rc_nd, 0);
            assert_ne!(nodelay, 0, "TCP_NODELAY must be set before listen()");

            let mut tclass: libc::c_int = -1;
            let mut tlen = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            let rc_tc = unsafe {
                libc::getsockopt(
                    fd,
                    libc::IPPROTO_IPV6,
                    libc::IPV6_TCLASS,
                    (&mut tclass as *mut libc::c_int).cast::<libc::c_void>(),
                    &mut tlen,
                )
            };
            assert_eq!(rc_tc, 0);
            assert_eq!(tclass, tos, "IPV6_TCLASS must be set before listen()");

            #[cfg(target_os = "linux")]
            {
                let mut ip_tos: libc::c_int = -1;
                let mut ilen = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                let rc_tos = unsafe {
                    libc::getsockopt(
                        fd,
                        libc::IPPROTO_IP,
                        libc::IP_TOS,
                        (&mut ip_tos as *mut libc::c_int).cast::<libc::c_void>(),
                        &mut ilen,
                    )
                };
                assert_eq!(rc_tos, 0);
                assert_eq!(ip_tos, tos, "IP_TOS must be set before listen()");

                let mut prio: libc::c_int = -1;
                let mut plen = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
                let rc_pr = unsafe {
                    libc::getsockopt(
                        fd,
                        libc::SOL_SOCKET,
                        libc::SO_PRIORITY,
                        (&mut prio as *mut libc::c_int).cast::<libc::c_void>(),
                        &mut plen,
                    )
                };
                assert_eq!(rc_pr, 0);
                assert_eq!(
                    prio, expected_prio,
                    "SO_PRIORITY must be set before listen()"
                );
            }
            #[cfg(not(target_os = "linux"))]
            let _ = expected_prio;
        }
    }
}
