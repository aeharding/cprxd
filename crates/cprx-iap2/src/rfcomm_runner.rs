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

/// Terminal reason why [`run_rfcomm_session`] closed the Bluetooth RFCOMM iAP2 channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RfcommCloseReason {
    Acked,
    Timeout,
    PeerEof,
    Stop,
    Error,
}

impl RfcommCloseReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Acked => "acked",
            Self::Timeout => "timeout",
            Self::PeerEof => "peer_eof",
            Self::Stop => "stop",
            Self::Error => "error",
        }
    }
}

/// Summary reported when an RFCOMM iAP2 bootstrap session exits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RfcommSessionOutcome {
    pub close_reason: RfcommCloseReason,
    /// Milliseconds elapsed since `WifiCredentialsSent` (`0` if credentials were never sent).
    pub elapsed_ms: u64,
    /// Number of unacknowledged outbound iAP2 link frames remaining at close.
    pub unacked: usize,
}

/// Classifies whether the bootstrap RFCOMM channel should close cleanly after `WifiCredentialsSent`.
pub fn post_wifi_creds_close_reason(
    elapsed: Duration,
    unacked_count: usize,
) -> Option<RfcommCloseReason> {
    if unacked_count == 0 && elapsed >= POST_WIFI_CREDS_ACKED_CLOSE_DELAY {
        Some(RfcommCloseReason::Acked)
    } else if elapsed >= POST_WIFI_CREDS_MAX_CLOSE_DELAY {
        Some(RfcommCloseReason::Timeout)
    } else {
        None
    }
}

/// Returns `true` when the bootstrap RFCOMM channel should close cleanly after `WifiCredentialsSent`.
pub fn should_close_after_wifi_creds(elapsed: Duration, unacked_count: usize) -> bool {
    post_wifi_creds_close_reason(elapsed, unacked_count).is_some()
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

/// Runs a complete Bluetooth RFCOMM iAP2 bootstrap session on `fd` (takes ownership and closes
/// `fd` on return), assuming host audio output is ready (`0 ms` fast path).
pub fn run_rfcomm_session<F>(
    fd: RawFd,
    cfg: Iap2SessionConfig,
    mfi: Arc<dyn MfiProvider>,
    stop: Arc<AtomicBool>,
    on_event: F,
) -> Result<RfcommSessionOutcome, (RfcommSessionOutcome, String)>
where
    F: FnMut(Iap2Event),
{
    run_rfcomm_session_with_readiness(
        fd,
        cfg,
        mfi,
        stop,
        Arc::new(AtomicBool::new(true)),
        on_event,
    )
}

/// Runs a complete Bluetooth RFCOMM iAP2 bootstrap session on `fd` (takes ownership and closes
/// `fd` on return) with live `audio_output_ready` gating so active phone calls during pre-wake
/// defer `0x5703` until either `audio_output_ready` becomes `true` or `0x4155` transitions to
/// `Disconnected`.
pub fn run_rfcomm_session_with_readiness<F>(
    fd: RawFd,
    cfg: Iap2SessionConfig,
    mfi: Arc<dyn MfiProvider>,
    stop: Arc<AtomicBool>,
    audio_output_ready: Arc<AtomicBool>,
    mut on_event: F,
) -> Result<RfcommSessionOutcome, (RfcommSessionOutcome, String)>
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

    let make_outcome = |reason: RfcommCloseReason,
                        wifi_sent_at: Option<Instant>,
                        unacked: usize|
     -> RfcommSessionOutcome {
        RfcommSessionOutcome {
            close_reason: reason,
            elapsed_ms: wifi_sent_at.map_or(0, |t| t.elapsed().as_millis() as u64),
            unacked,
        }
    };

    let detect = link.start_detect();
    if let Err(e) = write_all_fd(fd, &detect, &stop) {
        let reason = if stop.load(Ordering::Relaxed) {
            RfcommCloseReason::Stop
        } else {
            RfcommCloseReason::Error
        };
        let out = make_outcome(reason, None, link.unacked_count());
        return if reason == RfcommCloseReason::Stop {
            Ok(out)
        } else {
            Err((out, format!("send iAP2 detect: {e}")))
        };
    }

    let mut buf = [0u8; 4096];
    let detect_started_at = Instant::now();
    let mut last_detect = detect_started_at;
    let mut wifi_sent_at: Option<Instant> = None;
    let mut close_reason = RfcommCloseReason::Stop;

    let mut dispatch_csm = |replies: Vec<Vec<u8>>,
                            events: Vec<Iap2Event>,
                            link: &mut Iap2Link,
                            wifi_sent_at: &mut Option<Instant>|
     -> Result<(), (RfcommSessionOutcome, String)> {
        for reply in replies {
            let framed = link.send_control_payload(&reply);
            if let Err(e) = write_all_fd(fd, &framed, &stop) {
                return Err((
                    make_outcome(
                        RfcommCloseReason::Error,
                        *wifi_sent_at,
                        link.unacked_count(),
                    ),
                    format!("RFCOMM csm tx: {e}"),
                ));
            }
        }
        for ev in events {
            if ev == Iap2Event::WifiCredentialsSent {
                *wifi_sent_at = Some(Instant::now());
            }
            let fatal = matches!(
                ev,
                Iap2Event::AuthFailed | Iap2Event::IdentificationRejected
            );
            on_event(ev);
            if fatal {
                return Err((
                    make_outcome(
                        RfcommCloseReason::Error,
                        *wifi_sent_at,
                        link.unacked_count(),
                    ),
                    "iAP2 auth/identification rejected by peer".into(),
                ));
            }
        }
        Ok(())
    };

    loop {
        if stop.load(Ordering::Relaxed) {
            close_reason = RfcommCloseReason::Stop;
            break;
        }
        if link.phase() == LinkPhase::Closed {
            break;
        }
        let poll_ms = if wifi_sent_at.is_some() {
            5
        } else if link.phase() == LinkPhase::Detecting || ctrl.has_deferred_wifi_handoff() {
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
            return Err((
                make_outcome(RfcommCloseReason::Error, wifi_sent_at, link.unacked_count()),
                format!("RFCOMM poll: {err}"),
            ));
        }

        if rc > 0 {
            if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0
                && (pfd.revents & libc::POLLIN) == 0
            {
                close_reason = RfcommCloseReason::PeerEof;
                break;
            }
            if (pfd.revents & libc::POLLIN) != 0 {
                let n = unsafe { libc::read(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len()) };
                if n == 0 {
                    close_reason = RfcommCloseReason::PeerEof;
                    break;
                }
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() != io::ErrorKind::WouldBlock
                        && err.kind() != io::ErrorKind::Interrupted
                    {
                        return Err((
                            make_outcome(
                                RfcommCloseReason::Error,
                                wifi_sent_at,
                                link.unacked_count(),
                            ),
                            format!("RFCOMM read: {err}"),
                        ));
                    }
                } else {
                    parser.push(&buf[..n as usize]);
                    while let Some(item) = parser.next_item() {
                        let (link_tx, csm_opt) = link.on_item(item);
                        for raw in link_tx {
                            if let Err(e) = write_all_fd(fd, &raw, &stop) {
                                return Err((
                                    make_outcome(
                                        RfcommCloseReason::Error,
                                        wifi_sent_at,
                                        link.unacked_count(),
                                    ),
                                    format!("RFCOMM link tx: {e}"),
                                ));
                            }
                        }
                        if link.phase() == LinkPhase::Closed {
                            close_reason = RfcommCloseReason::PeerEof;
                            break;
                        }
                        if let Some(csm_bytes) = csm_opt {
                            let (csm_replies, events) = match ctrl.handle_message_with_readiness(
                                &csm_bytes,
                                mfi.as_ref(),
                                audio_output_ready.load(Ordering::Acquire),
                                Instant::now(),
                            ) {
                                Ok(pair) => pair,
                                Err(e) => {
                                    return Err((
                                        make_outcome(
                                            RfcommCloseReason::Error,
                                            wifi_sent_at,
                                            link.unacked_count(),
                                        ),
                                        e,
                                    ));
                                }
                            };
                            dispatch_csm(csm_replies, events, &mut link, &mut wifi_sent_at)?;
                        }
                    }
                    if link.phase() == LinkPhase::Closed {
                        break;
                    }
                }
            }
        }

        if ctrl.has_deferred_wifi_handoff() {
            let (deferred_replies, deferred_events) = ctrl
                .poll_deferred_handoff(audio_output_ready.load(Ordering::Acquire), Instant::now());
            dispatch_csm(
                deferred_replies,
                deferred_events,
                &mut link,
                &mut wifi_sent_at,
            )?;
        }

        // Retry iAP2 detect calmly (180 ms for first 500 ms, then 200 ms) so we never flood the
        // peer's RFCOMM RX queue while waiting for `IAP2_DETECT` echo.
        if link.phase() == LinkPhase::Detecting
            && last_detect.elapsed() >= detect_retry_interval(detect_started_at.elapsed())
        {
            let det = link.start_detect();
            if let Err(e) = write_all_fd(fd, &det, &stop) {
                return Err((
                    make_outcome(RfcommCloseReason::Error, wifi_sent_at, link.unacked_count()),
                    format!("retry iAP2 detect: {e}"),
                ));
            }
            last_detect = Instant::now();
        }

        for resend in link.poll_retransmits() {
            if let Err(e) = write_all_fd(fd, &resend, &stop) {
                return Err((
                    make_outcome(RfcommCloseReason::Error, wifi_sent_at, link.unacked_count()),
                    format!("RFCOMM resend: {e}"),
                ));
            }
        }
        if link.phase() == LinkPhase::Closed {
            close_reason = RfcommCloseReason::Timeout;
            break;
        }

        // Close RFCOMM promptly once iOS ACKs `0x5703` (15 ms acked / 450 ms hard cap) so the
        // subsequent synchronous BT ACL `MGMT_OP_DISCONNECT` finishes `LMP_DETACH` cleanly while
        // `bt_coex_state=1` is still enabled.
        if let Some(t) = wifi_sent_at
            && let Some(reason) = post_wifi_creds_close_reason(t.elapsed(), link.unacked_count())
        {
            close_reason = reason;
            break;
        }
    }

    Ok(make_outcome(
        close_reason,
        wifi_sent_at,
        link.unacked_count(),
    ))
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
        assert_eq!(
            post_wifi_creds_close_reason(Duration::from_millis(10), 0),
            None
        );
        assert!(!should_close_after_wifi_creds(Duration::from_millis(10), 0));
        // At 15 ms with ACK received: close promptly before synchronous MGMT_OP_DISCONNECT.
        assert_eq!(
            post_wifi_creds_close_reason(Duration::from_millis(15), 0),
            Some(RfcommCloseReason::Acked)
        );
        assert!(should_close_after_wifi_creds(Duration::from_millis(15), 0));
        // At 250 ms with unacked frame still in flight: wait until 450 ms cap.
        assert_eq!(
            post_wifi_creds_close_reason(Duration::from_millis(250), 1),
            None
        );
        assert!(!should_close_after_wifi_creds(
            Duration::from_millis(250),
            1
        ));
        // At 450 ms cap: always close as Timeout when unacked > 0 (or Acked when unacked == 0).
        assert_eq!(
            post_wifi_creds_close_reason(Duration::from_millis(450), 1),
            Some(RfcommCloseReason::Timeout)
        );
        assert_eq!(
            post_wifi_creds_close_reason(Duration::from_millis(450), 0),
            Some(RfcommCloseReason::Acked)
        );
        assert!(should_close_after_wifi_creds(Duration::from_millis(450), 1));
    }

    #[test]
    fn rfcomm_session_reports_acked_timeout_and_peer_eof_outcomes_end_to_end() {
        use crate::control::{CsmMessage, Iap2TransportMode, MSG_REQUEST_WIFI_CONFIG};
        use crate::link::{
            CTRL_ACK, CTRL_SYN, DEFAULT_CONTROL_SESSION_ID, IAP2_DETECT, LinkPacket,
            LinkSyncPayload, ParsedLinkItem,
        };
        use cprx_mfi::MockMfiProvider;
        use std::io::{Read, Write};
        use std::os::fd::IntoRawFd;
        use std::os::unix::net::UnixStream;
        use std::thread;

        let make_cfg = || Iap2SessionConfig {
            mode: Iap2TransportMode::BluetoothBootstrap,
            name: "cprxd-test".into(),
            model: "cprxd-1".into(),
            manufacturer: "cprxd".into(),
            serial: "CP11223344".into(),
            firmware_version: "0.1.0".into(),
            hardware_version: "1.0".into(),
            bt_mac: [0x02, 0x11, 0x22, 0x33, 0x44, 0x56],
            wifi_bssid: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            wifi_ssid: "TestAP".into(),
            wifi_passphrase: "test-passphrase".into(),
            wifi_channel: 11,
            enable_location: false,
            enable_route_guidance: false,
            enable_call_state: false,
        };
        let drive_wifi_handoff = |send_final_ack: bool| -> RfcommSessionOutcome {
            let (worker_sock, mut peer_sock) = UnixStream::pair().unwrap();
            peer_sock
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            peer_sock
                .set_write_timeout(Some(Duration::from_secs(2)))
                .unwrap();

            let peer_handle = thread::spawn(move || {
                let mut parser = LinkStreamParser::default();
                let mut buf = [0u8; 1024];
                let read_next = |sock: &mut UnixStream, p: &mut LinkStreamParser| {
                    let mut tmp = [0u8; 1024];
                    loop {
                        if let Some(item) = p.next_item() {
                            return item;
                        }
                        let n = sock.read(&mut tmp).expect("peer read");
                        assert!(n > 0, "unexpected peer EOF");
                        p.push(&tmp[..n]);
                    }
                };
                // 1) Detect -> echo Detect
                assert_eq!(
                    read_next(&mut peer_sock, &mut parser),
                    ParsedLinkItem::Detect
                );
                peer_sock.write_all(&IAP2_DETECT).unwrap();
                // 2) SYN -> reply SYN|ACK
                let syn = match read_next(&mut peer_sock, &mut parser) {
                    ParsedLinkItem::Packet(p) => p,
                    other => panic!("expected SYN, got {other:?}"),
                };
                assert_eq!(syn.control, CTRL_SYN);
                let syn_ack = LinkPacket {
                    control: CTRL_SYN | CTRL_ACK,
                    seq: 0x40,
                    ack: syn.seq,
                    session_id: 0,
                    payload: LinkSyncPayload::default().encode(),
                };
                peer_sock.write_all(&syn_ack.encode()).unwrap();
                // Consume accessory's pure ACK
                let _ = read_next(&mut peer_sock, &mut parser);
                // 3) Send 0x5702 RequestWiFiConfig
                let req_wifi = LinkPacket {
                    control: CTRL_ACK,
                    seq: 0x41,
                    ack: syn.seq,
                    session_id: DEFAULT_CONTROL_SESSION_ID,
                    payload: CsmMessage::new(MSG_REQUEST_WIFI_CONFIG).encode(),
                };
                peer_sock.write_all(&req_wifi.encode()).unwrap();
                // Read accessory's pure ACK for 0x5702 and 0x5703 WiFiConfigInfo data packet
                let mut wifi_pkt_seq = None;
                for _ in 0..4 {
                    if let ParsedLinkItem::Packet(p) = read_next(&mut peer_sock, &mut parser)
                        && !p.payload.is_empty()
                    {
                        wifi_pkt_seq = Some(p.seq);
                        break;
                    }
                }
                let wifi_seq = wifi_pkt_seq.expect("expected 0x5703 packet");
                if send_final_ack {
                    let final_ack = LinkPacket {
                        control: CTRL_ACK,
                        seq: 0x41,
                        ack: wifi_seq,
                        session_id: 0,
                        payload: Vec::new(),
                    };
                    peer_sock.write_all(&final_ack.encode()).unwrap();
                }
                // Wait for accessory to close cleanly
                let _ = peer_sock.read(&mut buf);
            });

            let mfi: Arc<dyn MfiProvider> =
                Arc::new(MockMfiProvider::new(vec![0x30; 64], vec![0xAA; 64]));
            let stop = Arc::new(AtomicBool::new(false));
            let mut saw_wifi = false;
            let outcome =
                run_rfcomm_session(worker_sock.into_raw_fd(), make_cfg(), mfi, stop, |ev| {
                    if ev == Iap2Event::WifiCredentialsSent {
                        saw_wifi = true;
                    }
                })
                .expect("clean rfcomm handoff");
            peer_handle.join().unwrap();
            assert!(saw_wifi);
            outcome
        };

        // 1) Peer ACKs 0x5703 -> unacked drops to 0 and closes quickly as Acked (~15-30 ms)
        let acked = drive_wifi_handoff(true);
        assert_eq!(acked.close_reason, RfcommCloseReason::Acked);
        assert_eq!(acked.close_reason.as_str(), "acked");
        assert_eq!(acked.unacked, 0);
        assert!(
            acked.elapsed_ms < 250,
            "expected prompt acked close, got {} ms",
            acked.elapsed_ms
        );

        // 2) Peer omits ACK for 0x5703 -> closes at 450 ms cap as Timeout with unacked=1
        let timed_out = drive_wifi_handoff(false);
        assert_eq!(timed_out.close_reason, RfcommCloseReason::Timeout);
        assert_eq!(timed_out.close_reason.as_str(), "timeout");
        assert_eq!(timed_out.unacked, 1);
        assert!(
            timed_out.elapsed_ms >= 440,
            "expected >=440 ms timeout close, got {} ms",
            timed_out.elapsed_ms
        );

        // 3) Peer reads initial detect then hangs up cleanly -> PeerEof with elapsed_ms=0
        let (worker_eof, mut peer_eof) = UnixStream::pair().unwrap();
        let peer_eof_h = thread::spawn(move || {
            let mut b = [0u8; 6];
            let _ = peer_eof.read_exact(&mut b);
            drop(peer_eof);
        });
        let mfi: Arc<dyn MfiProvider> =
            Arc::new(MockMfiProvider::new(vec![0x30; 64], vec![0xAA; 64]));
        let eof_out = run_rfcomm_session(
            worker_eof.into_raw_fd(),
            make_cfg(),
            Arc::clone(&mfi),
            Arc::new(AtomicBool::new(false)),
            |_| {},
        )
        .expect("peer EOF after detect should return Ok(PeerEof)");
        peer_eof_h.join().unwrap();
        assert_eq!(eof_out.close_reason, RfcommCloseReason::PeerEof);
        assert_eq!(eof_out.close_reason.as_str(), "peer_eof");
        assert_eq!(eof_out.elapsed_ms, 0);

        // 4) Peer already closed before initial detect write -> Err with close_reason=Error
        let (worker_err, peer_err) = UnixStream::pair().unwrap();
        drop(peer_err);
        let (err_out, _msg) = run_rfcomm_session(
            worker_err.into_raw_fd(),
            make_cfg(),
            Arc::clone(&mfi),
            Arc::new(AtomicBool::new(false)),
            |_| {},
        )
        .expect_err("write to closed socket should return Err");
        assert_eq!(err_out.close_reason, RfcommCloseReason::Error);
        assert_eq!(err_out.close_reason.as_str(), "error");

        // 5) Stop flag pre-set -> Ok(Stop)
        let (worker_stop, _peer_stop) = UnixStream::pair().unwrap();
        let stop_out = run_rfcomm_session(
            worker_stop.into_raw_fd(),
            make_cfg(),
            mfi,
            Arc::new(AtomicBool::new(true)),
            |_| {},
        )
        .expect("pre-stopped session should return Ok(Stop)");
        assert_eq!(stop_out.close_reason, RfcommCloseReason::Stop);
        assert_eq!(stop_out.close_reason.as_str(), "stop");
    }

    #[test]
    fn rfcomm_session_defers_wifi_creds_on_active_call_until_ready_or_hangup() {
        use crate::control::{
            CsmMessage, Iap2TransportMode, MSG_CALL_STATE_UPDATE, MSG_IDENTIFICATION_ACCEPTED,
            MSG_REQUEST_WIFI_CONFIG, MSG_START_CALL_STATE, MSG_STOP_CALL_STATE,
            MSG_WIFI_CONFIG_INFO,
        };
        use crate::link::{
            CTRL_ACK, CTRL_SYN, DEFAULT_CONTROL_SESSION_ID, IAP2_DETECT, LinkPacket,
            LinkSyncPayload, ParsedLinkItem,
        };
        use cprx_mfi::MockMfiProvider;
        use std::io::{Read, Write};
        use std::os::fd::IntoRawFd;
        use std::os::unix::net::UnixStream;
        use std::thread;

        let run_case = |release_via_ready: bool| {
            let (worker_sock, mut peer_sock) = UnixStream::pair().unwrap();
            peer_sock
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            peer_sock
                .set_write_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let audio_ready = Arc::new(AtomicBool::new(false));
            let audio_ready_peer = Arc::clone(&audio_ready);

            let peer_handle = thread::spawn(move || {
                let mut parser = LinkStreamParser::default();
                let mut buf = [0u8; 1024];
                let read_next = |sock: &mut UnixStream, p: &mut LinkStreamParser| {
                    let mut tmp = [0u8; 1024];
                    loop {
                        if let Some(item) = p.next_item() {
                            return item;
                        }
                        let n = sock.read(&mut tmp).expect("peer read");
                        assert!(n > 0, "unexpected peer EOF");
                        p.push(&tmp[..n]);
                    }
                };
                assert_eq!(
                    read_next(&mut peer_sock, &mut parser),
                    ParsedLinkItem::Detect
                );
                peer_sock.write_all(&IAP2_DETECT).unwrap();
                let syn = match read_next(&mut peer_sock, &mut parser) {
                    ParsedLinkItem::Packet(p) => p,
                    other => panic!("expected SYN, got {other:?}"),
                };
                let mut peer_seq = 0x40u8;
                let mut last_acc_seq = syn.seq;
                peer_sock
                    .write_all(
                        &LinkPacket {
                            control: CTRL_SYN | CTRL_ACK,
                            seq: peer_seq,
                            ack: last_acc_seq,
                            session_id: 0,
                            payload: LinkSyncPayload::default().encode(),
                        }
                        .encode(),
                    )
                    .unwrap();
                let _ = read_next(&mut peer_sock, &mut parser);

                // Send 0x1D02 IdentificationAccepted -> expect 0x4154 StartCallStateUpdates
                peer_seq = peer_seq.wrapping_add(1);
                peer_sock
                    .write_all(
                        &LinkPacket {
                            control: CTRL_ACK,
                            seq: peer_seq,
                            ack: last_acc_seq,
                            session_id: DEFAULT_CONTROL_SESSION_ID,
                            payload: CsmMessage::new(MSG_IDENTIFICATION_ACCEPTED).encode(),
                        }
                        .encode(),
                    )
                    .unwrap();
                let mut saw_start_call = false;
                for _ in 0..4 {
                    if let ParsedLinkItem::Packet(p) = read_next(&mut peer_sock, &mut parser)
                        && !p.payload.is_empty()
                    {
                        last_acc_seq = p.seq;
                        let csm = CsmMessage::decode(&p.payload).unwrap();
                        assert_eq!(csm.msg_id, MSG_START_CALL_STATE);
                        saw_start_call = true;
                        break;
                    }
                }
                assert!(saw_start_call, "expected 0x4154 StartCallStateUpdates");

                // Send 0x4155 CallStateUpdate(status=4 Active), then 0x5702 RequestWiFiConfig
                let mut active_call = CsmMessage::new(MSG_CALL_STATE_UPDATE);
                active_call.push_u8(0x0002, 4);
                peer_seq = peer_seq.wrapping_add(1);
                peer_sock
                    .write_all(
                        &LinkPacket {
                            control: CTRL_ACK,
                            seq: peer_seq,
                            ack: last_acc_seq,
                            session_id: DEFAULT_CONTROL_SESSION_ID,
                            payload: active_call.encode(),
                        }
                        .encode(),
                    )
                    .unwrap();
                peer_seq = peer_seq.wrapping_add(1);
                peer_sock
                    .write_all(
                        &LinkPacket {
                            control: CTRL_ACK,
                            seq: peer_seq,
                            ack: last_acc_seq,
                            session_id: DEFAULT_CONTROL_SESSION_ID,
                            payload: CsmMessage::new(MSG_REQUEST_WIFI_CONFIG).encode(),
                        }
                        .encode(),
                    )
                    .unwrap();

                // Verify NO 0x5703 arrives while deferred for 80 ms!
                peer_sock
                    .set_read_timeout(Some(Duration::from_millis(80)))
                    .unwrap();
                let mut saw_premature_csm = false;
                loop {
                    match peer_sock.read(&mut buf) {
                        Ok(0) => panic!("unexpected EOF while deferred"),
                        Ok(n) => {
                            parser.push(&buf[..n]);
                            while let Some(item) = parser.next_item() {
                                if let ParsedLinkItem::Packet(p) = item
                                    && !p.payload.is_empty()
                                {
                                    saw_premature_csm = true;
                                }
                            }
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                            ) =>
                        {
                            break;
                        }
                        Err(e) => panic!("unexpected peer read err: {e}"),
                    }
                }
                assert!(
                    !saw_premature_csm,
                    "0x5703 must stay deferred while call active and audio_output_ready=false"
                );
                peer_sock
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();

                // Release via either set_audio_output_ready(true) or 0x4155 Disconnected
                let release_t0 = Instant::now();
                if release_via_ready {
                    audio_ready_peer.store(true, Ordering::Release);
                } else {
                    let mut hangup = CsmMessage::new(MSG_CALL_STATE_UPDATE);
                    hangup.push_u8(0x0002, 0);
                    peer_seq = peer_seq.wrapping_add(1);
                    peer_sock
                        .write_all(
                            &LinkPacket {
                                control: CTRL_ACK,
                                seq: peer_seq,
                                ack: last_acc_seq,
                                session_id: DEFAULT_CONTROL_SESSION_ID,
                                payload: hangup.encode(),
                            }
                            .encode(),
                        )
                        .unwrap();
                }

                let mut rx_msgs = Vec::new();
                while rx_msgs.len() < 2 {
                    if let ParsedLinkItem::Packet(p) = read_next(&mut peer_sock, &mut parser)
                        && !p.payload.is_empty()
                    {
                        last_acc_seq = p.seq;
                        rx_msgs.push(CsmMessage::decode(&p.payload).unwrap().msg_id);
                    }
                }
                assert!(
                    release_t0.elapsed() < Duration::from_millis(250),
                    "deferred 0x5703 must release promptly, took {:?}",
                    release_t0.elapsed()
                );
                assert_eq!(rx_msgs, vec![MSG_WIFI_CONFIG_INFO, MSG_STOP_CALL_STATE]);
                // ACK both 0x5703 and 0x4156 so session closes promptly as Acked
                peer_sock
                    .write_all(
                        &LinkPacket {
                            control: CTRL_ACK,
                            seq: peer_seq,
                            ack: last_acc_seq,
                            session_id: 0,
                            payload: Vec::new(),
                        }
                        .encode(),
                    )
                    .unwrap();
                let _ = peer_sock.read(&mut buf);
            });

            let cfg = Iap2SessionConfig {
                mode: Iap2TransportMode::BluetoothBootstrap,
                name: "cprxd-test".into(),
                model: "cprxd-1".into(),
                manufacturer: "cprxd".into(),
                serial: "CP11223344".into(),
                firmware_version: "0.1.0".into(),
                hardware_version: "1.0".into(),
                bt_mac: [0x02, 0x11, 0x22, 0x33, 0x44, 0x56],
                wifi_bssid: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
                wifi_ssid: "TestAP".into(),
                wifi_passphrase: "test-passphrase".into(),
                wifi_channel: 11,
                enable_location: false,
                enable_route_guidance: false,
                enable_call_state: true,
            };
            let mfi: Arc<dyn MfiProvider> =
                Arc::new(MockMfiProvider::new(vec![0x30; 64], vec![0xAA; 64]));
            let mut events = Vec::new();
            let outcome = run_rfcomm_session_with_readiness(
                worker_sock.into_raw_fd(),
                cfg,
                mfi,
                Arc::new(AtomicBool::new(false)),
                audio_ready,
                |ev| events.push(ev),
            )
            .expect("clean deferred handoff");
            peer_handle.join().unwrap();
            assert_eq!(outcome.close_reason, RfcommCloseReason::Acked);
            assert!(events.contains(&Iap2Event::WifiCredentialsDeferred { call_active: true }));
            assert!(events.contains(&Iap2Event::WifiCredentialsSent));
        };

        run_case(true);
        run_case(false);
    }
}
