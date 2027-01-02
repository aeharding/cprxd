// SPDX-License-Identifier: GPL-3.0-or-later
//! Lock-free, pollable cross-thread wakeup handle (`eventfd` on Linux, self-pipe on other Unix).

use std::io;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd, RawFd};

/// Non-blocking, pollable cross-thread wakeup primitive safe to share inside `Arc<WakeNotifier>`:
/// - **Linux:** `eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)` (1 fd, zero heap allocations).
/// - **Other Unix (macOS/BSD):** non-blocking `O_CLOEXEC` self-pipe (2 fds).
pub struct WakeNotifier {
    read_fd: OwnedFd,
    #[cfg(not(target_os = "linux"))]
    write_fd: OwnedFd,
}

impl WakeNotifier {
    pub fn new() -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            // SAFETY: `eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)` takes only integer arguments and
            // returns a fresh owned fd or `-1` on error.
            let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `fd` is a freshly created, uniquely owned eventfd descriptor.
            let read_fd = unsafe { OwnedFd::from_raw_fd(fd) };
            Ok(Self { read_fd })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let mut fds = [-1 as libc::c_int; 2];
            // SAFETY: `fds` is a valid writable 2-element `c_int` array for `pipe(2)`.
            if unsafe { libc::pipe(fds.as_mut_ptr()) } < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `fds[0]` and `fds[1]` are freshly created, uniquely owned pipe descriptors.
            let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
            // SAFETY: `fds[1]` is distinct from `fds[0]` and uniquely owned here.
            let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
            let configure = |fd: RawFd| -> io::Result<()> {
                // SAFETY: `fd` is an open pipe descriptor owned by this constructor.
                let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
                if fd_flags < 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: `fd` is an open pipe descriptor and `fd_flags >= 0`.
                if unsafe { libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) } < 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: `fd` is an open pipe descriptor owned by this constructor.
                let fl_flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
                if fl_flags < 0 {
                    return Err(io::Error::last_os_error());
                }
                // SAFETY: `fd` is an open pipe descriptor and `fl_flags >= 0`.
                if unsafe { libc::fcntl(fd, libc::F_SETFL, fl_flags | libc::O_NONBLOCK) } < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            };
            configure(read_fd.as_raw_fd())?;
            configure(write_fd.as_raw_fd())?;
            Ok(Self { read_fd, write_fd })
        }
    }

    /// Raw file descriptor to include in `poll(2)` / `ppoll(2)` with `POLLIN`.
    #[inline]
    pub fn read_raw_fd(&self) -> RawFd {
        self.read_fd.as_raw_fd()
    }

    /// Wakes any thread currently blocked in `poll`/`ppoll` on `read_raw_fd()`.
    /// Lock-free, non-blocking, and idempotent (coalesces repeated signals cleanly).
    pub fn signal(&self) {
        #[cfg(target_os = "linux")]
        let (fd, bytes) = (self.read_fd.as_raw_fd(), 1u64.to_ne_bytes());
        #[cfg(not(target_os = "linux"))]
        let (fd, bytes) = (self.write_fd.as_raw_fd(), [1u8; 1]);
        loop {
            // SAFETY: `fd` is an open non-blocking eventfd/pipe write end owned by `self` and
            // `bytes` is a valid stack buffer.
            let rc = unsafe { libc::write(fd, bytes.as_ptr().cast::<libc::c_void>(), bytes.len()) };
            if rc >= 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                // EAGAIN means the eventfd counter or pipe buffer already has a pending wakeup.
                return;
            }
        }
    }

    /// Drains all pending wakeup signals so the next `poll`/`ppoll` blocks until a fresh `signal()`.
    /// Call strictly BEFORE re-checking shared atomic/queue state to prevent lost wakeups.
    pub fn drain(&self) {
        #[cfg(target_os = "linux")]
        let mut buf = [0u8; 8];
        #[cfg(not(target_os = "linux"))]
        let mut buf = [0u8; 64];
        let fd = self.read_fd.as_raw_fd();
        loop {
            // SAFETY: `fd` is an open non-blocking eventfd/pipe read end owned by `self` and
            // `buf` is a valid writable stack buffer.
            let rc = unsafe { libc::read(fd, buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
            if rc < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if rc <= 0 {
                return;
            }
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
        // SAFETY: `&mut pfd` points to one valid `pollfd` for the live `wake` descriptor.
        assert_eq!(unsafe { libc::poll(&mut pfd, 1, 0) }, 0);

        wake.signal();
        wake.signal();
        // SAFETY: `&mut pfd` points to one valid `pollfd` for the live `wake` descriptor.
        assert_eq!(unsafe { libc::poll(&mut pfd, 1, 0) }, 1);
        assert_ne!(pfd.revents & libc::POLLIN, 0);

        wake.drain();
        pfd.revents = 0;
        // SAFETY: `&mut pfd` points to one valid `pollfd` for the live `wake` descriptor.
        assert_eq!(unsafe { libc::poll(&mut pfd, 1, 0) }, 0);

        let w2 = Arc::clone(&wake);
        let t0 = Instant::now();
        let handle = thread::spawn(move || {
            thread::sleep(Duration::from_millis(15));
            w2.signal();
        });
        // SAFETY: `&mut pfd` points to one valid `pollfd` for the live `wake` descriptor.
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
