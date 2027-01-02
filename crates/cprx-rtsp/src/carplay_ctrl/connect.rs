// SPDX-License-Identifier: GPL-3.0-or-later
//! Non-blocking Happy-Eyeballs TCP connect race and HTTP/1.1 `/ctrl-int/1/connect` transport.

pub(super) use super::socket::{InviteErr, start_nonblocking_tcp_connect};
use super::socket::{
    PendingConnect, finalize_connected_stream, is_refused_errno, is_refused_io_err,
    is_unreachable_errno, is_unreachable_io_err,
};
use super::{CTRL_HAPPY_EYEBALLS_DELAY, build_connect_invite_http};
use crate::rtsp_wire::{set_socket_qos, set_tcp_quickack};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::io::{AsRawFd, RawFd};
use std::time::{Duration, Instant};

pub(super) enum RaceConnectOutcome {
    Connected {
        addr: SocketAddr,
        stream: TcpStream,
        failures: Vec<(SocketAddr, InviteErr)>,
    },
    AllFailed {
        failures: Vec<(SocketAddr, InviteErr)>,
    },
    Aborted {
        failures: Vec<(SocketAddr, InviteErr)>,
    },
}

struct RaceLoopState<'a> {
    batch: &'a [SocketAddr],
    timeout: Duration,
    stagger: Duration,
    deadline: Instant,
    next_idx: usize,
    next_dial_at: Option<Instant>,
    pending: Vec<PendingConnect>,
    failures: Vec<(SocketAddr, InviteErr)>,
}

impl<'a> RaceLoopState<'a> {
    fn new(batch: &'a [SocketAddr], timeout: Duration, stagger: Duration) -> Self {
        Self {
            batch,
            timeout,
            stagger,
            deadline: Instant::now() + timeout,
            next_idx: 0,
            next_dial_at: None,
            pending: Vec::with_capacity(batch.len()),
            failures: Vec::new(),
        }
    }

    fn dial_due<FStart, FAbort>(
        &mut self,
        start_connect: &mut FStart,
        should_abort: &FAbort,
    ) -> Option<RaceConnectOutcome>
    where
        FStart: FnMut(SocketAddr) -> Result<(RawFd, bool), InviteErr>,
        FAbort: Fn() -> bool,
    {
        while self.next_idx < self.batch.len()
            && (self.pending.is_empty() || self.next_dial_at.is_none_or(|at| Instant::now() >= at))
        {
            if should_abort() {
                return Some(RaceConnectOutcome::Aborted {
                    failures: std::mem::take(&mut self.failures),
                });
            }
            if self.next_idx > 0 && Instant::now() >= self.deadline {
                break;
            }
            let addr = self.batch[self.next_idx];
            self.next_idx += 1;
            match start_connect(addr) {
                Ok((fd, true)) => {
                    // Immediate connect winner: close any previously opened pending sockets.
                    self.pending.clear();
                    return Some(RaceConnectOutcome::Connected {
                        addr,
                        stream: finalize_connected_stream(fd),
                        failures: std::mem::take(&mut self.failures),
                    });
                }
                Ok((fd, false)) => {
                    self.pending.push(PendingConnect { addr, fd });
                    self.next_dial_at =
                        (self.next_idx < self.batch.len()).then(|| Instant::now() + self.stagger);
                }
                Err(err) => {
                    self.failures.push((addr, err));
                }
            }
        }
        None
    }

    fn poll_wait_ms(&self, now: Instant, rem: Duration) -> libc::c_int {
        let mut wait_dur = rem.min(Duration::from_millis(50));
        if self.next_idx < self.batch.len()
            && let Some(dial_at) = self.next_dial_at
        {
            wait_dur = wait_dur.min(dial_at.saturating_duration_since(now));
        }
        let ms = wait_dur.as_millis().min(libc::c_int::MAX as u128) as libc::c_int;
        if ms == 0 && !wait_dur.is_zero() {
            1
        } else {
            ms
        }
    }

    fn fail_all_pending(&mut self, msg_fn: impl Fn(SocketAddr) -> String) {
        for p in self.pending.drain(..) {
            self.failures.push((
                p.addr,
                InviteErr {
                    message: msg_fn(p.addr),
                    unreachable: false,
                    refused: false,
                },
            ));
        }
    }
}

fn check_ready_sockets(
    pending: &mut Vec<PendingConnect>,
    pfds: &mut Vec<libc::pollfd>,
    failures: &mut Vec<(SocketAddr, InviteErr)>,
) -> Option<(SocketAddr, TcpStream)> {
    // Check completed sockets in priority order; first `SO_ERROR == 0` wins.
    let mut idx = 0usize;
    while idx < pending.len() {
        let revents = pfds[idx].revents;
        if revents == 0 {
            idx += 1;
            continue;
        }
        let fd = pending[idx].fd;
        let addr = pending[idx].addr;
        let mut so_err: libc::c_int = 0;
        let mut opt_len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: `fd` is an open socket FD owned by `pending[idx]`, `so_err` is valid writable
        // memory of size `opt_len`, and `opt_len` is valid writable storage for the output length.
        let grc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&raw mut so_err).cast::<libc::c_void>(),
                &raw mut opt_len,
            )
        };
        if grc == 0 && so_err == 0 && (revents & (libc::POLLERR | libc::POLLNVAL)) == 0 {
            let mut winner = pending.remove(idx);
            let win_fd = winner.fd;
            winner.fd = -1; // transfer ownership to TcpStream
            drop(winner);
            // Close all losing pending sockets immediately.
            pending.clear();
            return Some((addr, finalize_connected_stream(win_fd)));
        }
        let err_code = if grc != 0 {
            std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO)
        } else if so_err != 0 {
            so_err
        } else {
            libc::ECONNREFUSED
        };
        let io_e = std::io::Error::from_raw_os_error(err_code);
        failures.push((
            addr,
            InviteErr {
                message: format!("connect {addr}: {io_e}"),
                unreachable: is_unreachable_errno(err_code),
                refused: grc == 0 && is_refused_errno(so_err),
            },
        ));
        pending.remove(idx);
        pfds.remove(idx);
    }
    None
}

/// RFC 8305 Happy-Eyeballs TCP connect race over up to 2 addresses in a single `libc::poll()`
/// loop (zero extra threads): dials `batch[0]` first and grants it [`CTRL_HAPPY_EYEBALLS_DELAY`]
/// (`75 ms`) before dialing `batch[1]` in parallel. If `batch[0]` fails early (synchronously or
/// asynchronously), `batch[1]` is dialed immediately with `0 ms` extra wait. The first `POLLOUT`
/// with `SO_ERROR == 0` wins and immediately closes any losing socket.
pub(super) fn connect_parallel_race<F>(
    batch: &[SocketAddr],
    timeout: Duration,
    should_abort: &F,
) -> RaceConnectOutcome
where
    F: Fn() -> bool,
{
    connect_parallel_race_with(
        batch,
        timeout,
        CTRL_HAPPY_EYEBALLS_DELAY,
        start_nonblocking_tcp_connect,
        should_abort,
    )
}

pub(super) fn connect_parallel_race_with<FStart, FAbort>(
    batch: &[SocketAddr],
    timeout: Duration,
    stagger: Duration,
    mut start_connect: FStart,
    should_abort: &FAbort,
) -> RaceConnectOutcome
where
    FStart: FnMut(SocketAddr) -> Result<(RawFd, bool), InviteErr>,
    FAbort: Fn() -> bool,
{
    let mut state = RaceLoopState::new(batch, timeout, stagger);

    loop {
        if let Some(outcome) = state.dial_due(&mut start_connect, should_abort) {
            return outcome;
        }
        if state.pending.is_empty() {
            break;
        }
        if should_abort() {
            return RaceConnectOutcome::Aborted {
                failures: state.failures,
            };
        }
        let now = Instant::now();
        let rem = state.deadline.saturating_duration_since(now);
        if rem.is_zero() {
            let timeout_ms = state.timeout.as_millis();
            state.fail_all_pending(|addr| format!("connect {addr}: timed out ({timeout_ms} ms)"));
            break;
        }

        let mut pfds: Vec<libc::pollfd> = state
            .pending
            .iter()
            .map(|p| libc::pollfd {
                fd: p.fd,
                events: libc::POLLOUT,
                revents: 0,
            })
            .collect();
        let wait_ms = state.poll_wait_ms(now, rem);
        // SAFETY: `pfds` is a valid contiguous buffer of `pfds.len()` initialized `pollfd`
        // entries whose descriptors remain open for the duration of this syscall.
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, wait_ms) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            state.fail_all_pending(|addr| format!("poll {addr}: {err}"));
            break;
        }
        if rc == 0 {
            continue;
        }

        if let Some((addr, stream)) =
            check_ready_sockets(&mut state.pending, &mut pfds, &mut state.failures)
        {
            return RaceConnectOutcome::Connected {
                addr,
                stream,
                failures: state.failures,
            };
        }
    }

    RaceConnectOutcome::AllFailed {
        failures: state.failures,
    }
}

pub(super) fn send_invite_on_stream(
    mut stream: TcpStream,
    addr: SocketAddr,
    port: u16,
    receiver_mac: [u8; 6],
) -> Result<String, InviteErr> {
    let map_opt_err = |opt: &str, e: std::io::Error| InviteErr {
        message: format!("sockopt {opt} {addr}: {e}"),
        unreachable: is_unreachable_io_err(&e),
        refused: is_refused_io_err(&e),
    };
    stream
        .set_nodelay(true)
        .map_err(|e| map_opt_err("nodelay", e))?;
    set_tcp_quickack(stream.as_raw_fd()).map_err(|e| map_opt_err("quickack", e))?;
    // WMM AC_VO (DSCP CS6)
    set_socket_qos(stream.as_raw_fd(), 0xC0).map_err(|e| map_opt_err("qos", e))?;
    stream
        .set_read_timeout(Some(Duration::from_millis(1500)))
        .map_err(|e| map_opt_err("read_timeout", e))?;
    stream
        .set_write_timeout(Some(Duration::from_millis(1000)))
        .map_err(|e| map_opt_err("write_timeout", e))?;

    let req = build_connect_invite_http(port, receiver_mac);
    stream.write_all(&req).map_err(|e| InviteErr {
        message: format!("write invite {addr}: {e}"),
        unreachable: is_unreachable_io_err(&e),
        refused: is_refused_io_err(&e),
    })?;
    stream.flush().map_err(|e| InviteErr {
        message: format!("flush invite {addr}: {e}"),
        unreachable: is_unreachable_io_err(&e),
        refused: is_refused_io_err(&e),
    })?;

    let mut resp = Vec::with_capacity(256);
    let mut buf = [0u8; 256];
    let mut read_err: Option<std::io::Error> = None;
    while resp.len() < 2048 {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                set_tcp_quickack(stream.as_raw_fd()).map_err(|e| map_opt_err("quickack", e))?;
                resp.extend_from_slice(&buf[..n]);
                // Return immediately once HTTP response headers finish (never stall waiting for EOF).
                if resp.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                read_err = Some(e);
                break;
            }
        }
    }

    if resp.is_empty() {
        return Err(match read_err {
            Some(e) => InviteErr {
                message: format!("read invite {addr}: {e}"),
                unreachable: is_unreachable_io_err(&e),
                refused: is_refused_io_err(&e),
            },
            None => InviteErr {
                message: format!("empty invite response {addr}"),
                unreachable: false,
                refused: false,
            },
        });
    }

    let line_end = resp.iter().position(|&b| b == b'\n').unwrap_or(resp.len());
    let raw_first_line = resp[..line_end]
        .strip_suffix(b"\r")
        .unwrap_or(&resp[..line_end]);
    let first_line = std::str::from_utf8(raw_first_line)
        .map_err(|_| InviteErr {
            message: format!("non-utf8 invite response {addr}"),
            unreachable: false,
            refused: false,
        })?
        .trim()
        .to_string();
    if first_line.is_empty() {
        return Err(InviteErr {
            message: format!("blank invite response {addr}"),
            unreachable: false,
            refused: false,
        });
    }
    Ok(first_line)
}
