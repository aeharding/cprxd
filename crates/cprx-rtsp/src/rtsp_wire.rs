// SPDX-License-Identifier: GPL-3.0-or-later
//! Clean-room RTSP/1.0 message framing (plaintext & HAP encrypted) + socket QoS helpers.

use cprx_hap::HapError;
use cprx_hap::stream::HapStreamCipher;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};

pub const MAX_RTSP_HEADER_BYTES: usize = 16 * 1024;
pub const MAX_RTSP_BODY_BYTES: usize = 4 * 1024 * 1024;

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

/// Binds a dual-stack IPv6+IPv4 TCP listener (`[::]:port` with `IPV6_V6ONLY = 0`).
pub fn bind_dual_stack_tcp(port: u16) -> io::Result<TcpListener> {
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

/// Applies `IP_TOS` and/or `IPV6_TCLASS` WMM DSCP marking (`0xC0` AC_VO, `0x80` AC_VI, `0x00` AC_BE).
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

/// Enables kernel TCP keepalive (`5 s` idle + `3 x 2 s` probes = `11 s`) and Linux
/// `TCP_USER_TIMEOUT = 10 s` so silent half-open Wi-Fi blackholes tear down cleanly.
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
            let idle: libc::c_int = 5;
            let intvl: libc::c_int = 2;
            let cnt: libc::c_int = 3;
            let user_to_ms: libc::c_uint = 10_000;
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
