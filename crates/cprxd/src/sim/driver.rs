// SPDX-License-Identifier: GPL-3.0-or-later
//! Simulator HID datagram socket wrapper and script / interactive-fd command driver.

use super::dsl::{SimAction, parse_sim_line};
use crate::cprx_err;
use cprx_os::socket::{SocketPathGuard, bind_unix_dgram_safe};
use std::collections::VecDeque;
use std::io;
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::net::UnixDatagram;
use std::path::Path;

pub(crate) const MAX_STDIN_LINE_BYTES: usize = 4096;

pub(super) struct SimHidDgram {
    _sock_guard: SocketPathGuard,
    sock: UnixDatagram,
}

impl SimHidDgram {
    pub(super) fn bind(path: &Path) -> io::Result<Self> {
        let sock = bind_unix_dgram_safe(path)?;
        Ok(Self {
            _sock_guard: SocketPathGuard::new(path.to_path_buf()),
            sock,
        })
    }

    pub(super) fn sock(&self) -> &UnixDatagram {
        &self.sock
    }

    pub(super) fn as_raw_fd(&self) -> RawFd {
        self.sock.as_raw_fd()
    }
}

pub(crate) enum SimDriver {
    Script(VecDeque<SimAction>),
    /// Pollable line-oriented fd (`STDIN_FILENO` in CLI mode, or pipe read fd in tests).
    InteractiveFd {
        fd: Option<RawFd>,
        buf: Vec<u8>,
        oversized: bool,
        pending_lines: VecDeque<String>,
    },
}

impl SimDriver {
    pub(crate) fn interactive_fd(fd: RawFd) -> Self {
        Self::InteractiveFd {
            fd: Some(fd),
            buf: Vec::with_capacity(256),
            oversized: false,
            pending_lines: VecDeque::new(),
        }
    }

    pub(super) fn interactive_raw_fd(&self) -> Option<RawFd> {
        match self {
            Self::InteractiveFd { fd, .. } => *fd,
            Self::Script(_) => None,
        }
    }

    pub(super) fn next_action(&mut self) -> Option<SimAction> {
        match self {
            Self::Script(q) => q.pop_front(),
            Self::InteractiveFd { pending_lines, .. } => loop {
                let line = pending_lines.pop_front()?;
                match parse_sim_line(&line) {
                    Ok(Some(act)) => return Some(act),
                    Ok(None) => continue,
                    Err(e) => cprx_err!("SIM_CMD_ERR: {e}"),
                }
            },
        }
    }

    pub(super) fn read_interactive_if_ready(&mut self, revents: libc::c_short) {
        let Self::InteractiveFd {
            fd,
            buf,
            oversized,
            pending_lines,
        } = self
        else {
            return;
        };
        let Some(raw_fd) = *fd else {
            return;
        };
        if revents == 0 {
            return;
        }
        if (revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
            *fd = None;
            return;
        }
        let mut tmp = [0u8; 512];
        // SAFETY: `raw_fd` is a valid open readable descriptor owned by the caller for the
        // lifetime of `run_sim_loop`, and `tmp` is a valid mutable byte buffer of length `tmp.len()`.
        let rc = unsafe { libc::read(raw_fd, tmp.as_mut_ptr().cast::<libc::c_void>(), tmp.len()) };
        if rc == 0 {
            // EOF (e.g. `</dev/null`): stop polling fd, keep daemon alive until SIGINT/SIGTERM.
            flush_eof_line(buf, oversized, pending_lines);
            *fd = None;
            return;
        }
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::WouldBlock && err.kind() != io::ErrorKind::Interrupted {
                *fd = None;
            }
            return;
        }
        ingest_interactive_bytes(&tmp[..rc as usize], buf, oversized, pending_lines);
    }
}

fn flush_eof_line(buf: &mut Vec<u8>, oversized: &mut bool, pending_lines: &mut VecDeque<String>) {
    if *oversized {
        cprx_err!("SIM_CMD_ERR: line exceeds {MAX_STDIN_LINE_BYTES} bytes");
        *oversized = false;
        buf.clear();
    } else if !buf.is_empty() {
        if let Ok(s) = std::str::from_utf8(buf) {
            pending_lines.push_back(s.to_string());
        } else {
            cprx_err!("SIM_CMD_ERR: non-utf8 input line");
        }
        buf.clear();
    }
}

fn ingest_interactive_bytes(
    bytes: &[u8],
    buf: &mut Vec<u8>,
    oversized: &mut bool,
    pending_lines: &mut VecDeque<String>,
) {
    for &b in bytes {
        if b == b'\n' {
            if *oversized {
                cprx_err!("SIM_CMD_ERR: line exceeds {MAX_STDIN_LINE_BYTES} bytes");
                *oversized = false;
            } else if let Ok(s) = std::str::from_utf8(buf) {
                pending_lines.push_back(s.to_string());
            } else {
                cprx_err!("SIM_CMD_ERR: non-utf8 input line");
            }
            buf.clear();
        } else if *oversized {
            continue;
        } else if buf.len() >= MAX_STDIN_LINE_BYTES {
            *oversized = true;
            buf.clear();
        } else {
            buf.push(b);
        }
    }
}
