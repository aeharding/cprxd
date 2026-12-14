// SPDX-License-Identifier: GPL-3.0-or-later
//! Lock-free, pollable cross-thread wakeup handle (`eventfd` on Linux, self-pipe on other Unix).

use std::io;
use std::os::unix::io::RawFd;

/// Non-blocking, pollable cross-thread wakeup primitive safe to share inside `Arc<WakeNotifier>`:
/// - **Linux:** `eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)` (1 fd, zero heap allocations).
/// - **Other Unix (macOS/BSD):** non-blocking `O_CLOEXEC` self-pipe (2 fds).
pub struct WakeNotifier {
    read_fd: RawFd,
    #[cfg(not(target_os = "linux"))]
    write_fd: RawFd,
}

impl WakeNotifier {
    pub fn new() -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self { read_fd: fd })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let mut fds = [-1 as libc::c_int; 2];
            if unsafe { libc::pipe(fds.as_mut_ptr()) } < 0 {
                return Err(io::Error::last_os_error());
            }
            let configure = |fd: RawFd| -> io::Result<()> {
                let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
                if fd_flags < 0
                    || unsafe { libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) } < 0
                {
                    return Err(io::Error::last_os_error());
                }
                let fl_flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
                if fl_flags < 0
                    || unsafe { libc::fcntl(fd, libc::F_SETFL, fl_flags | libc::O_NONBLOCK) } < 0
                {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            };
            if let Err(e) = configure(fds[0]).and_then(|()| configure(fds[1])) {
                unsafe {
                    libc::close(fds[0]);
                    libc::close(fds[1]);
                }
                return Err(e);
            }
            Ok(Self {
                read_fd: fds[0],
                write_fd: fds[1],
            })
        }
    }

    /// Raw file descriptor to include in `poll(2)` / `ppoll(2)` with `POLLIN`.
    #[inline]
    pub fn read_raw_fd(&self) -> RawFd {
        self.read_fd
    }

    /// Wakes any thread currently blocked in `poll`/`ppoll` on `read_raw_fd()`.
    /// Lock-free, non-blocking, and idempotent (coalesces repeated signals cleanly).
    pub fn signal(&self) {
        #[cfg(target_os = "linux")]
        {
            let val: [u8; 8] = 1u64.to_ne_bytes();
            loop {
                let rc = unsafe {
                    libc::write(self.read_fd, val.as_ptr() as *const libc::c_void, val.len())
                };
                if rc >= 0 {
                    return;
                }
                if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                    // EAGAIN means the 64-bit eventfd counter is already saturated (wakeup pending).
                    return;
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let b: [u8; 1] = [1];
            loop {
                let rc = unsafe {
                    libc::write(self.write_fd, b.as_ptr() as *const libc::c_void, b.len())
                };
                if rc >= 0 {
                    return;
                }
                if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                    // EAGAIN means pipe buffer already holds pending wake bytes.
                    return;
                }
            }
        }
    }

    /// Drains all pending wakeup signals so the next `poll`/`ppoll` blocks until a fresh `signal()`.
    /// Call strictly BEFORE re-checking shared atomic/queue state to prevent lost wakeups.
    pub fn drain(&self) {
        #[cfg(target_os = "linux")]
        {
            let mut val = [0u8; 8];
            loop {
                let rc = unsafe {
                    libc::read(
                        self.read_fd,
                        val.as_mut_ptr() as *mut libc::c_void,
                        val.len(),
                    )
                };
                if rc < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if rc <= 0 {
                    return;
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let mut buf = [0u8; 64];
            loop {
                let rc = unsafe {
                    libc::read(
                        self.read_fd,
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len(),
                    )
                };
                if rc < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if rc <= 0 {
                    return;
                }
            }
        }
    }
}

impl Drop for WakeNotifier {
    fn drop(&mut self) {
        unsafe {
            libc::close(self.read_fd);
            #[cfg(not(target_os = "linux"))]
            libc::close(self.write_fd);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::thread;
    use std::time::{Duration, Instant};

    #[test]
    fn wake_notifier_signals_poll_immediately_and_drains_cleanly() {
        let wake = Arc::new(WakeNotifier::new().expect("create WakeNotifier"));
        let mut pfd = libc::pollfd {
            fd: wake.read_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // Initially non-readable (0 ms poll returns 0)
        assert_eq!(unsafe { libc::poll(&mut pfd, 1, 0) }, 0);

        // Coalesced repeated signals make fd readable immediately
        wake.signal();
        wake.signal();
        assert_eq!(unsafe { libc::poll(&mut pfd, 1, 0) }, 1);
        assert_ne!(pfd.revents & libc::POLLIN, 0);

        // Drain clears readability
        wake.drain();
        pfd.revents = 0;
        assert_eq!(unsafe { libc::poll(&mut pfd, 1, 0) }, 0);

        // Cross-thread wakeup wakes a long poll(500ms) well under 100ms
        let w2 = Arc::clone(&wake);
        let t0 = Instant::now();
        let handle = thread::spawn(move || {
            thread::sleep(Duration::from_millis(15));
            w2.signal();
        });
        let rc = unsafe { libc::poll(&mut pfd, 1, 500) };
        let elapsed = t0.elapsed();
        handle.join().unwrap();
        assert_eq!(rc, 1);
        assert!(
            elapsed < Duration::from_millis(200),
            "expected prompt cross-thread wakeup, took {elapsed:?}"
        );
        wake.drain();
    }
}
