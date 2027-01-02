// SPDX-License-Identifier: GPL-3.0-or-later
//! Symlink-safe Unix socket servers (`control.sock` NDJSON stream and `gps.sock` NMEA datagrams).

use super::wire::{
    ContinuityCommand, ContinuityEnvelope, ContinuityEvent, ContinuityMessage, MAX_CONTROL_CLIENTS,
    MAX_IPC_LINE_BYTES, hello_event,
};
use crate::cprx_err;
use cprx_os::socket::{SocketPathGuard, setsockopt_val};
pub use cprx_os::socket::{
    bind_unix_dgram_safe, bind_unix_stream_safe, ensure_dir_safe as ensure_run_dir,
};
use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::path::Path;
use std::time::{Duration, Instant};

pub(super) const IPC_ERR_LOG_INTERVAL: Duration = Duration::from_secs(1);

/// Touches `<run_dir>/carplay-incoming` (best-effort, symlink-safe) so external video decoders
/// can prewarm ~1.5 s ahead of `SCREEN_SETUP` without impacting idle no-phone boot latency.
pub fn touch_carplay_incoming(run_dir: &Path) {
    let p = run_dir.join("carplay-incoming");
    if fs::symlink_metadata(&p).is_ok() {
        return;
    }
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o644);
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    let _ = opts.open(&p);
}

/// Removes `<run_dir>/carplay-incoming` iff it is a regular file (symlink-safe).
pub fn clear_carplay_incoming(run_dir: &Path) {
    let p = run_dir.join("carplay-incoming");
    if fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_file()) {
        let _ = fs::remove_file(&p);
    }
}

struct ControlPeer {
    stream: UnixStream,
    read_buf: Vec<u8>,
}

enum PeerReadOutcome {
    Command(ContinuityCommand),
    InvalidLine(String),
    WouldBlock,
    Disconnect,
}

impl ControlPeer {
    fn new(stream: UnixStream) -> io::Result<Self> {
        // Ensure the Unix stream send buffer comfortably exceeds `MAX_IPC_LINE_BYTES` (16 KiB)
        // on platforms like macOS where default AF_UNIX SO_SNDBUF is only 8 KiB.
        let sndbuf: libc::c_int = 65_536;
        setsockopt_val(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            &sndbuf,
        )?;
        stream.set_nonblocking(true)?;
        Ok(Self {
            stream,
            read_buf: Vec::with_capacity(1024),
        })
    }

    fn write_line(&mut self, line: &str) -> io::Result<()> {
        self.stream.write_all(line.as_bytes())?;
        self.stream.flush()
    }

    fn poll_next(&mut self) -> PeerReadOutcome {
        loop {
            if let Some(nl) = self.read_buf.iter().position(|&b| b == b'\n') {
                let len = nl + 1;
                if len > MAX_IPC_LINE_BYTES {
                    self.read_buf.clear();
                    return PeerReadOutcome::Disconnect;
                }
                let raw: Vec<u8> = self.read_buf.drain(..len).collect();
                let Ok(s) = std::str::from_utf8(&raw) else {
                    return PeerReadOutcome::Disconnect;
                };
                match ContinuityEnvelope::from_ndjson_line(s) {
                    Ok(env) => {
                        if let ContinuityMessage::Command(cmd) = env.body {
                            return PeerReadOutcome::Command(cmd);
                        }
                        continue;
                    }
                    Err(e) => return PeerReadOutcome::InvalidLine(e.to_string()),
                }
            }
            if self.read_buf.len() >= MAX_IPC_LINE_BYTES {
                self.read_buf.clear();
                return PeerReadOutcome::Disconnect;
            }
            let mut tmp = [0u8; 4096];
            match self.stream.read(&mut tmp) {
                Ok(0) => return PeerReadOutcome::Disconnect,
                Ok(n) => {
                    if self.read_buf.len() + n > MAX_IPC_LINE_BYTES && !tmp[..n].contains(&b'\n') {
                        self.read_buf.clear();
                        return PeerReadOutcome::Disconnect;
                    }
                    self.read_buf.extend_from_slice(&tmp[..n]);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    return PeerReadOutcome::WouldBlock;
                }
                Err(_) => return PeerReadOutcome::Disconnect,
            }
        }
    }
}

#[derive(Default)]
pub(super) struct LogRateLimiter {
    last: Option<Instant>,
    suppressed: u32,
}

impl LogRateLimiter {
    pub(super) fn record(&mut self, now: Instant, interval: Duration) -> Option<u32> {
        if self
            .last
            .is_some_and(|t| now.saturating_duration_since(t) < interval)
        {
            self.suppressed = self.suppressed.saturating_add(1);
            None
        } else {
            self.last = Some(now);
            Some(std::mem::take(&mut self.suppressed))
        }
    }
}

/// Bounded streaming Unix NDJSON Control server bound by `cprxd` at `/run/cprxd/control.sock`.
pub struct ControlServer {
    _sock_guard: SocketPathGuard,
    listener: UnixListener,
    clients: Vec<ControlPeer>,
    invalid_cmd_log: LogRateLimiter,
    accept_err_log: LogRateLimiter,
}

impl ControlServer {
    pub fn bind(path: &Path) -> io::Result<Self> {
        let listener = bind_unix_stream_safe(path)?;
        Ok(Self {
            _sock_guard: SocketPathGuard::new(path.to_path_buf()),
            listener,
            clients: Vec::with_capacity(MAX_CONTROL_CLIENTS),
            invalid_cmd_log: LogRateLimiter::default(),
            accept_err_log: LogRateLimiter::default(),
        })
    }

    pub fn client_count(&self) -> usize {
        self.clients.len()
    }

    /// Appends the listener fd and all connected peer fds into `out` for event-driven `poll(2)`.
    pub fn collect_poll_fds(&self, out: &mut Vec<libc::pollfd>) {
        out.push(libc::pollfd {
            fd: self.listener.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
        for peer in &self.clients {
            out.push(libc::pollfd {
                fd: peer.stream.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }
    }

    /// Accepts pending non-blocking connections up to `MAX_CONTROL_CLIENTS`, invoking
    /// `initial_events_fn` lazily ONLY after a connection is accepted with a free slot, and
    /// immediately sending `Hello` plus those initial events.
    pub fn accept_pending(
        &mut self,
        ts_ms: u64,
        mut initial_events_fn: impl FnMut() -> Vec<ContinuityEvent>,
    ) -> usize {
        let mut accepted = 0usize;
        loop {
            match self.listener.accept() {
                Ok((stream, _)) => {
                    if self.accept_client_stream(stream, ts_ms, &mut initial_events_fn) {
                        accepted += 1;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    if let Some(suppressed) = self
                        .accept_err_log
                        .record(Instant::now(), IPC_ERR_LOG_INTERVAL)
                    {
                        cprx_err!(
                            "CONTROL_IPC_ERR: listener accept failed: {e} suppressed={suppressed}"
                        );
                    }
                    break;
                }
            }
        }
        accepted
    }

    fn accept_client_stream(
        &mut self,
        stream: UnixStream,
        ts_ms: u64,
        initial_events_fn: &mut impl FnMut() -> Vec<ContinuityEvent>,
    ) -> bool {
        if self.clients.len() >= MAX_CONTROL_CLIENTS {
            if let Some(suppressed) = self
                .accept_err_log
                .record(Instant::now(), IPC_ERR_LOG_INTERVAL)
            {
                cprx_err!(
                    "CONTROL_IPC_REJECT: max_clients={MAX_CONTROL_CLIENTS} reached; dropping incoming client suppressed={suppressed}"
                );
            }
            drop(stream);
            return false;
        }
        let mut peer = match ControlPeer::new(stream) {
            Ok(p) => p,
            Err(e) => {
                if let Some(suppressed) = self
                    .accept_err_log
                    .record(Instant::now(), IPC_ERR_LOG_INTERVAL)
                {
                    cprx_err!(
                        "CONTROL_IPC_ERR: peer socket setup failed: {e} suppressed={suppressed}"
                    );
                }
                return false;
            }
        };
        let mut ok = ContinuityEnvelope::event(ts_ms, hello_event())
            .to_ndjson_line()
            .and_then(|line| peer.write_line(&line))
            .is_ok();
        if ok {
            for ev in initial_events_fn() {
                if ContinuityEnvelope::event(ts_ms, ev)
                    .to_ndjson_line()
                    .and_then(|line| peer.write_line(&line))
                    .is_err()
                {
                    ok = false;
                    break;
                }
            }
        }
        if ok {
            self.clients.push(peer);
        }
        ok
    }

    /// Serializes `evt` once and broadcasts it to every connected client, dropping dead peers.
    pub fn broadcast_event(&mut self, ts_ms: u64, evt: &ContinuityEvent) {
        if self.clients.is_empty() {
            return;
        }
        let line = match ContinuityEnvelope::event(ts_ms, evt.clone()).to_ndjson_line() {
            Ok(l) => l,
            Err(e) => {
                cprx_err!("CONTROL_IPC_ERR: outbound event serialization failed: {e}");
                return;
            }
        };
        self.clients
            .retain_mut(|peer| peer.write_line(&line).is_ok());
    }

    /// Drains all queued valid commands from connected clients, rejecting invalid lines fail-closed
    /// and removing disconnected or misbehaving (>16 KiB) peers.
    pub fn poll_commands(&mut self) -> Vec<ContinuityCommand> {
        let mut out = Vec::new();
        let Self {
            clients,
            invalid_cmd_log,
            ..
        } = self;
        clients.retain_mut(|peer| {
            loop {
                match peer.poll_next() {
                    PeerReadOutcome::Command(cmd) => out.push(cmd),
                    PeerReadOutcome::InvalidLine(err) => {
                        if let Some(suppressed) =
                            invalid_cmd_log.record(Instant::now(), IPC_ERR_LOG_INTERVAL)
                        {
                            cprx_err!("CONTROL_IPC_INVALID_CMD: {err} suppressed={suppressed}");
                        }
                        continue;
                    }
                    PeerReadOutcome::WouldBlock => return true,
                    PeerReadOutcome::Disconnect => return false,
                }
            }
        });
        out
    }
}

/// Head-unit-agnostic Unix `SOCK_DGRAM` ingress socket bound by `cprxd` at `/run/cprxd/gps.sock`
/// (`0660`, symlink-safe unlink) for raw NMEA-0183 datagrams. Polled directly inside `cprx-control`
/// with zero extra threads and zero idle CPU wakeups.
pub struct GpsDgramServer {
    _sock_guard: SocketPathGuard,
    sock: UnixDatagram,
    recv_err_log: LogRateLimiter,
}

impl GpsDgramServer {
    pub fn bind(path: &Path) -> io::Result<Self> {
        let sock = bind_unix_dgram_safe(path)?;
        Ok(Self {
            _sock_guard: SocketPathGuard::new(path.to_path_buf()),
            sock,
            recv_err_log: LogRateLimiter::default(),
        })
    }

    pub fn raw_fd(&self) -> RawFd {
        self.sock.as_raw_fd()
    }

    /// Drains up to `max_batch` pending NMEA datagrams without blocking.
    /// Reads into a `MAX_GPS_DATAGRAM_BYTES + 1` buffer so any oversized (`> 1,024 B`) datagram
    /// preserves its oversized length and fails closed cleanly instead of being silently truncated.
    pub fn drain_datagrams(&mut self, max_batch: usize) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut buf = [0u8; cprx_iap2::nmea::MAX_GPS_DATAGRAM_BYTES + 1];
        while out.len() < max_batch {
            match self.sock.recv(&mut buf) {
                Ok(0) => continue,
                Ok(n) => out.push(buf[..n].to_vec()),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    if let Some(suppressed) = self
                        .recv_err_log
                        .record(Instant::now(), IPC_ERR_LOG_INTERVAL)
                    {
                        cprx_err!("GPS_DGRAM_ERR: recv failed: {e} suppressed={suppressed}");
                    }
                    break;
                }
            }
        }
        out
    }
}
