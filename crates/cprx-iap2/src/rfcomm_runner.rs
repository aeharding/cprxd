// SPDX-License-Identifier: GPL-3.0-or-later
//! Blocking poll-driven iAP2 RFCOMM session runner (zero busy-spin).

use crate::control::{Iap2ControlSession, Iap2Event, Iap2SessionConfig};
use crate::link::{Iap2Link, LinkPhase, LinkStreamParser};
use cprx_mfi::MfiProvider;
use std::io;
use std::os::unix::io::RawFd;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

fn write_all_fd(fd: RawFd, mut data: &[u8]) -> io::Result<()> {
    while !data.is_empty() {
        let n = unsafe { libc::write(fd, data.as_ptr() as *const libc::c_void, data.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                unsafe { libc::poll(&mut pfd, 1, 250) };
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "RFCOMM write 0"));
        }
        data = &data[n as usize..];
    }
    Ok(())
}

/// Runs a complete Bluetooth RFCOMM iAP2 bootstrap session on `fd` (takes ownership and closes `fd` on return).
pub fn run_rfcomm_session<F>(
    fd: RawFd,
    cfg: Iap2SessionConfig,
    mfi: Arc<dyn MfiProvider>,
    stop: Arc<AtomicBool>,
    mut on_event: F,
) -> Result<(), String>
where
    F: FnMut(Iap2Event),
{
    struct FdGuard(RawFd);
    impl Drop for FdGuard {
        fn drop(&mut self) {
            unsafe {
                libc::close(self.0);
            }
        }
    }
    let _guard = FdGuard(fd);

    // Ensure non-blocking mode for safe poll loop
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags >= 0 {
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }

    let mut link = Iap2Link::new(0x01);
    let mut parser = LinkStreamParser::default();
    let mut ctrl = Iap2ControlSession::new(cfg);

    let detect = link.start_detect();
    write_all_fd(fd, &detect).map_err(|e| format!("send iAP2 detect: {e}"))?;

    let mut buf = [0u8; 4096];
    let mut last_detect = Instant::now();
    let mut wifi_sent_at: Option<Instant> = None;

    while !stop.load(Ordering::Relaxed) && link.phase() != LinkPhase::Closed {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, 200) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("RFCOMM poll: {err}"));
        }

        if rc > 0 {
            if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0
                && (pfd.revents & libc::POLLIN) == 0
            {
                break;
            }
            if (pfd.revents & libc::POLLIN) != 0 {
                let n =
                    unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
                if n == 0 {
                    break;
                }
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() != io::ErrorKind::WouldBlock
                        && err.kind() != io::ErrorKind::Interrupted
                    {
                        return Err(format!("RFCOMM read: {err}"));
                    }
                } else {
                    parser.push(&buf[..n as usize]);
                    while let Some(item) = parser.next_item() {
                        let (link_tx, csm_opt) = link.on_item(item);
                        for raw in link_tx {
                            write_all_fd(fd, &raw).map_err(|e| format!("RFCOMM link tx: {e}"))?;
                        }
                        if let Some(csm_bytes) = csm_opt {
                            let (csm_replies, events) = ctrl.handle_message(&csm_bytes, mfi.as_ref())?;
                            for reply in csm_replies {
                                let framed = link.send_control_payload(&reply);
                                write_all_fd(fd, &framed)
                                    .map_err(|e| format!("RFCOMM csm tx: {e}"))?;
                            }
                            for ev in events {
                                if ev == Iap2Event::WifiCredentialsSent {
                                    wifi_sent_at = Some(Instant::now());
                                }
                                let fatal = matches!(
                                    ev,
                                    Iap2Event::AuthFailed | Iap2Event::IdentificationRejected
                                );
                                on_event(ev);
                                if fatal {
                                    return Err("iAP2 auth/identification rejected by peer".into());
                                }
                            }
                        }
                    }
                }
            }
        }

        // Retry iAP2 detect every 1 s if peer hasn't echoed yet
        if link.phase() == LinkPhase::Detecting && last_detect.elapsed() >= Duration::from_secs(1) {
            let det = link.start_detect();
            write_all_fd(fd, &det).map_err(|e| format!("retry iAP2 detect: {e}"))?;
            last_detect = Instant::now();
        }

        for resend in link.poll_retransmits() {
            write_all_fd(fd, &resend).map_err(|e| format!("RFCOMM resend: {e}"))?;
        }

        // Stay alive briefly after Wi-Fi credentials are sent so iOS receives final ACK cleanly
        if let Some(t) = wifi_sent_at
            && t.elapsed() >= Duration::from_secs(15)
        {
            break;
        }
    }

    Ok(())
}
