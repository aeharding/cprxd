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

const RFCOMM_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// Grace after `WifiCredentialsSent` once the peer has explicitly ACKed `0x5703` at the iAP2
/// link layer (`unacked_count == 0`), allowing iOS `carkitd` local handoff before RFCOMM close
/// and immediate `MGMT_OP_DISCONNECT`.
pub const POST_WIFI_CREDS_ACKED_CLOSE_DELAY: Duration = Duration::from_millis(15);
/// Hard upper bound to close RFCOMM after `WifiCredentialsSent` even if the final link ACK is lost.
pub const POST_WIFI_CREDS_MAX_CLOSE_DELAY: Duration = Duration::from_millis(450);
/// Safety cap for the post-`WifiCredentialsSent` handoff thread awaiting RFCOMM close before
/// calling `MGMT_OP_DISCONNECT` / BlueZ `Device1.Disconnect()` (slightly above `POST_WIFI_CREDS_MAX_CLOSE_DELAY`).
pub const POST_WIFI_CREDS_CLOSE_WAIT_CAP: Duration = Duration::from_millis(550);
/// Initial cadence for re-sending the 6-byte `IAP2_DETECT` probe during the first 500 ms.
/// Spaced to `180 ms` (only ~4 probes across a 750 ms peer wakeup window) so we never queue a
/// 15-frame Detect backlog in the peer's RFCOMM RX buffer that delays `iAP2_LINK SYNC+ACK`.
pub const IAP2_DETECT_FAST_RETRY_INTERVAL: Duration = Duration::from_millis(180);
/// Window during which [`IAP2_DETECT_FAST_RETRY_INTERVAL`] applies before relaxing to 200 ms.
pub const IAP2_DETECT_FAST_WINDOW: Duration = Duration::from_millis(500);
/// Steady cadence for re-sending `IAP2_DETECT` after [`IAP2_DETECT_FAST_WINDOW`].
pub const IAP2_DETECT_RETRY_INTERVAL: Duration = Duration::from_millis(200);

/// Returns the active `IAP2_DETECT` retry interval for `elapsed_since_detect_start`.
#[inline]
pub fn detect_retry_interval(elapsed_since_detect_start: Duration) -> Duration {
    if elapsed_since_detect_start < IAP2_DETECT_FAST_WINDOW {
        IAP2_DETECT_FAST_RETRY_INTERVAL
    } else {
        IAP2_DETECT_RETRY_INTERVAL
    }
}

/// Returns `true` when the bootstrap RFCOMM channel should close cleanly after `WifiCredentialsSent`.
pub fn should_close_after_wifi_creds(elapsed: Duration, unacked_count: usize) -> bool {
    (unacked_count == 0 && elapsed >= POST_WIFI_CREDS_ACKED_CLOSE_DELAY)
        || elapsed >= POST_WIFI_CREDS_MAX_CLOSE_DELAY
}

fn write_all_fd(fd: RawFd, mut data: &[u8], stop: &AtomicBool) -> io::Result<()> {
    let deadline = Instant::now() + RFCOMM_WRITE_TIMEOUT;
    while !data.is_empty() {
        if stop.load(Ordering::Relaxed) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "RFCOMM write stopped",
            ));
        }
        let n = unsafe { libc::write(fd, data.as_ptr() as *const libc::c_void, data.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                let now = Instant::now();
                if now >= deadline {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "RFCOMM write deadline exceeded",
                    ));
                }
                let rem_ms =
                    deadline.saturating_duration_since(now).as_millis().min(250) as libc::c_int;
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                let prc = unsafe { libc::poll(&mut pfd, 1, rem_ms) };
                if prc < 0 {
                    let perr = io::Error::last_os_error();
                    if perr.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(perr);
                }
                if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "RFCOMM peer disconnected during write",
                    ));
                }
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
    write_all_fd(fd, &detect, &stop).map_err(|e| format!("send iAP2 detect: {e}"))?;

    let mut buf = [0u8; 4096];
    let detect_started_at = Instant::now();
    let mut last_detect = detect_started_at;
    let mut wifi_sent_at: Option<Instant> = None;

    while !stop.load(Ordering::Relaxed) && link.phase() != LinkPhase::Closed {
        let poll_ms = if wifi_sent_at.is_some() {
            5
        } else if link.phase() == LinkPhase::Detecting {
            20
        } else {
            200
        };
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let rc = unsafe { libc::poll(&mut pfd, 1, poll_ms) };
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
                let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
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
                            write_all_fd(fd, &raw, &stop)
                                .map_err(|e| format!("RFCOMM link tx: {e}"))?;
                        }
                        if let Some(csm_bytes) = csm_opt {
                            let (csm_replies, events) =
                                ctrl.handle_message(&csm_bytes, mfi.as_ref())?;
                            for reply in csm_replies {
                                let framed = link.send_control_payload(&reply);
                                write_all_fd(fd, &framed, &stop)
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

        // Retry iAP2 detect calmly (180 ms for first 500 ms, then 200 ms) so we never flood the
        // peer's RFCOMM RX queue while waiting for `IAP2_DETECT` echo.
        if link.phase() == LinkPhase::Detecting
            && last_detect.elapsed() >= detect_retry_interval(detect_started_at.elapsed())
        {
            let det = link.start_detect();
            write_all_fd(fd, &det, &stop).map_err(|e| format!("retry iAP2 detect: {e}"))?;
            last_detect = Instant::now();
        }

        for resend in link.poll_retransmits() {
            write_all_fd(fd, &resend, &stop).map_err(|e| format!("RFCOMM resend: {e}"))?;
        }

        // Close RFCOMM promptly once iOS ACKs `0x5703` (15 ms acked / 450 ms hard cap) so the
        // subsequent synchronous BT ACL `MGMT_OP_DISCONNECT` finishes `LMP_DETACH` cleanly while
        // `bt_coex_state=1` is still enabled.
        if let Some(t) = wifi_sent_at
            && should_close_after_wifi_creds(t.elapsed(), link.unacked_count())
        {
            break;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn post_wifi_creds_rfcomm_close_waits_for_ack_and_bounds_timeout() {
        assert_eq!(POST_WIFI_CREDS_ACKED_CLOSE_DELAY, Duration::from_millis(15));
        assert_eq!(POST_WIFI_CREDS_MAX_CLOSE_DELAY, Duration::from_millis(450));
        assert_eq!(IAP2_DETECT_FAST_RETRY_INTERVAL, Duration::from_millis(180));
        assert_eq!(IAP2_DETECT_RETRY_INTERVAL, Duration::from_millis(200));
        assert_eq!(
            detect_retry_interval(Duration::from_millis(100)),
            Duration::from_millis(180)
        );
        assert_eq!(
            detect_retry_interval(Duration::from_millis(499)),
            Duration::from_millis(180)
        );
        assert_eq!(
            detect_retry_interval(Duration::from_millis(500)),
            Duration::from_millis(200)
        );

        // Simulate a 750 ms peer wakeup window: 1 immediate probe at t=0 + <= 4 retries (<= 5
        // total frames, preventing the 15-frame RFCOMM RX queue storm that delayed SYNC+ACK).
        let mut sent = 1usize; // t = 0
        let mut last_ms = 0u64;
        for now_ms in (20..=750).step_by(20) {
            let iv_ms = detect_retry_interval(Duration::from_millis(now_ms)).as_millis() as u64;
            if now_ms - last_ms >= iv_ms {
                sent += 1;
                last_ms = now_ms;
            }
        }
        assert!(
            (4..=5).contains(&sent),
            "expected 4..=5 non-flooding IAP2_DETECT probes over 750 ms, got {sent}"
        );
        // Before 15 ms: stay open briefly even if ACKed so iOS absorbs 0x5703 cleanly.
        assert!(!should_close_after_wifi_creds(Duration::from_millis(10), 0));
        // At 15 ms with ACK received: close promptly before synchronous MGMT_OP_DISCONNECT.
        assert!(should_close_after_wifi_creds(Duration::from_millis(15), 0));
        // At 250 ms with unacked frame still in flight: wait until 450 ms cap.
        assert!(!should_close_after_wifi_creds(
            Duration::from_millis(250),
            1
        ));
        // At 450 ms cap: always close even if peer dropped ACK.
        assert!(should_close_after_wifi_creds(Duration::from_millis(450), 1));
    }
}
