// SPDX-License-Identifier: GPL-3.0-or-later
//! Stop-and-wait `AC_VO` Reverse Event TCP Channel (`docs/WIRE_SPEC.md` §8.6).
//!
//! Strictly enforces at most 1 in-flight `POST /command` request on the encrypted Event TCP
//! channel, with 3-tier priority ordering (HID > Control > iAP2), `IP_TOS/IPV6_TCLASS=0xC0`
//! (`AC_VO`), and one-shot `TCP_QUICKACK`.

use crate::bplist::{self, Plist};
use crate::rtsp_wire::{
    RtspConn, SessionLiveness, SessionStopSignal, StopReason, bind_dual_stack_tcp,
    encode_rtsp_request, set_socket_qos, set_tcp_keepalive, set_tcp_quickack,
};
use cprx_hap::HapError;
use cprx_hap::hkdf::derive_event_keys;
use cprx_hap::stream::HapStreamCipher;
use cprx_hid::wake::WakeNotifier;
use std::collections::VecDeque;
use std::io;
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub const EVENT_READ_TIMEOUT: Duration = Duration::from_secs(10);
pub const EVENT_WRITE_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventPriority {
    Hid,
    Control,
    Iap2,
}

#[derive(Debug, Clone)]
pub struct OutboundCommand {
    pub cmd_type: String,
    pub params: Plist,
    pub priority: EventPriority,
    /// Optional touch tip-switch bitmask for in-place coalescing of identical-tip drag frames.
    pub touch_tip_mask: Option<u8>,
}

struct EventQueueState {
    hid: VecDeque<OutboundCommand>,
    control: VecDeque<OutboundCommand>,
    iap2: VecDeque<OutboundCommand>,
    closed: bool,
    connected: bool,
}

/// Thread-safe handle for enqueuing `POST /command` messages onto the Reverse Event TCP channel.
#[derive(Clone)]
pub struct ReverseEventSender {
    inner: Arc<(Mutex<EventQueueState>, Condvar)>,
    hid_acks: Arc<AtomicU32>,
    hid_ack_wake: Option<Arc<WakeNotifier>>,
}

impl ReverseEventSender {
    pub fn new() -> Self {
        Self::new_with_wake(None)
    }

    pub fn new_with_wake(hid_ack_wake: Option<Arc<WakeNotifier>>) -> Self {
        Self {
            inner: Arc::new((
                Mutex::new(EventQueueState {
                    hid: VecDeque::new(),
                    control: VecDeque::new(),
                    iap2: VecDeque::new(),
                    closed: false,
                    connected: false,
                }),
                Condvar::new(),
            )),
            hid_acks: Arc::new(AtomicU32::new(0)),
            hid_ack_wake,
        }
    }

    pub fn is_connected(&self) -> bool {
        self.inner.0.lock().map(|g| g.connected).unwrap_or(false)
    }

    pub fn hid_ack_count(&self) -> u32 {
        self.hid_acks.load(Ordering::Acquire)
    }

    pub fn send_command(&self, cmd_type: &str, params: Plist, priority: EventPriority) {
        let _ = self.send_command_inner(cmd_type, params, priority, None);
    }

    fn send_command_inner(
        &self,
        cmd_type: &str,
        params: Plist,
        priority: EventPriority,
        touch_tip_mask: Option<u8>,
    ) -> bool {
        let Ok(mut st) = self.inner.0.lock() else {
            return false;
        };
        if st.closed {
            return false;
        }
        let item = OutboundCommand {
            cmd_type: cmd_type.to_string(),
            params,
            priority,
            touch_tip_mask,
        };
        match priority {
            EventPriority::Hid => {
                if let Some(mask) = touch_tip_mask
                    && let Some(back) = st.hid.back_mut()
                    && back.touch_tip_mask == Some(mask)
                {
                    // Coalesce stale mid-drag touch frame in-place without dropping press/release edges
                    *back = item;
                    self.inner.1.notify_one();
                    return true;
                }
                if st.hid.len() >= 64 {
                    st.hid.pop_front();
                }
                st.hid.push_back(item);
            }
            EventPriority::Control => {
                if st.control.len() >= 64 {
                    st.control.pop_front();
                }
                st.control.push_back(item);
            }
            EventPriority::Iap2 => {
                if st.iap2.len() >= 32 {
                    st.iap2.pop_front();
                }
                st.iap2.push_back(item);
            }
        }
        self.inner.1.notify_one();
        true
    }

    /// Queues a `hidSendReport` onto the open reverse event channel. Returns `false` if closed.
    pub fn send_hid_report(&self, uuid: &str, report: &[u8]) -> bool {
        self.send_command_inner(
            "hidSendReport",
            Plist::dict(vec![
                ("uuid", Plist::String(uuid.to_string())),
                ("hidReport", Plist::Data(report.to_vec())),
            ]),
            EventPriority::Hid,
            None,
        )
    }

    /// Sends a touch HID report (5B single-touch or 24B 4-slot multi-touch), optionally coalescing
    /// back-to-back moves that preserve the exact same tip-switch contact bitmask.
    /// Returns `false` if the reverse event channel is closed.
    pub fn send_touch_hid_report(&self, uuid: &str, report: &[u8], coalesce: bool) -> bool {
        let tip_mask = if coalesce {
            touch_tip_bitmask(report)
        } else {
            None
        };
        self.send_command_inner(
            "hidSendReport",
            Plist::dict(vec![
                ("uuid", Plist::String(uuid.to_string())),
                ("hidReport", Plist::Data(report.to_vec())),
            ]),
            EventPriority::Hid,
            tip_mask,
        )
    }

    pub fn send_force_keyframe(&self, display_uuid: &str) {
        self.send_command(
            "forceKeyFrame",
            Plist::dict(vec![("uuid", Plist::String(display_uuid.to_string()))]),
            EventPriority::Control,
        );
    }

    pub fn send_night_mode(&self, enabled: bool) {
        self.send_command(
            "setNightMode",
            Plist::dict(vec![("nightMode", Plist::Bool(enabled))]),
            EventPriority::Control,
        );
    }

    pub fn send_request_ui(&self, url: &str) {
        let params = if url.is_empty() {
            Plist::dict(vec![])
        } else {
            Plist::dict(vec![("url", Plist::String(url.to_string()))])
        };
        self.send_command("requestUI", params, EventPriority::Control);
    }

    pub fn send_request_siri(&self, action: u8) {
        self.send_command(
            "requestSiri",
            Plist::dict(vec![("siriAction", Plist::UInt(u64::from(action)))]),
            EventPriority::Control,
        );
    }

    /// Returns `true` when the reverse event channel is open and the iAP2 queue has ample
    /// headroom (`< 16` pending items, well below the 32-item cap) so sequenced iAP2 link packets
    /// can be enqueued without risking queue-overflow drops and `tx_seq` gaps.
    pub fn can_queue_iap2(&self) -> bool {
        self.inner
            .0
            .lock()
            .map(|st| !st.closed && st.iap2.len() < 16)
            .unwrap_or(false)
    }

    pub fn send_iap2_message(&self, data: &[u8]) -> bool {
        self.send_command_inner(
            "iAPSendMessage",
            Plist::dict(vec![("data", Plist::Data(data.to_vec()))]),
            EventPriority::Iap2,
            None,
        )
    }

    pub fn close(&self) {
        if let Ok(mut st) = self.inner.0.lock() {
            st.closed = true;
            st.connected = false;
            self.inner.1.notify_all();
        }
    }

    fn pop_next(&self, stop: &SessionStopSignal) -> Option<OutboundCommand> {
        let mut st = self.inner.0.lock().ok()?;
        loop {
            if st.closed || stop.is_stopped() {
                return None;
            }
            if let Some(cmd) = st.hid.pop_front() {
                return Some(cmd);
            }
            if let Some(cmd) = st.control.pop_front() {
                return Some(cmd);
            }
            if let Some(cmd) = st.iap2.pop_front() {
                return Some(cmd);
            }
            let (guard, _) = self
                .inner
                .1
                .wait_timeout(st, Duration::from_millis(100))
                .ok()?;
            st = guard;
        }
    }
}

impl Default for ReverseEventSender {
    fn default() -> Self {
        Self::new()
    }
}

/// Binds the Reverse Event TCP listener and spawns the stop-and-wait encrypted event worker.
/// Returns `(bound_event_port, ReverseEventSender)`.
pub fn spawn_reverse_event_channel(
    shared_secret: [u8; 32],
    ac_vo_enabled: bool,
    stop: Arc<SessionStopSignal>,
    liveness: Arc<SessionLiveness>,
    hid_ack_wake: Option<Arc<WakeNotifier>>,
) -> io::Result<(u16, ReverseEventSender)> {
    let listener = bind_dual_stack_tcp(0)?;
    let port = listener.local_addr()?.port();
    listener.set_nonblocking(true)?;

    let sender = ReverseEventSender::new_with_wake(hid_ack_wake);
    let sender_t = sender.clone();

    thread::Builder::new()
        .name("cprx-events".into())
        .spawn(move || {
            // Wait up to 15 s for iPhone to connect to eventPort
            let accept_deadline = Instant::now() + Duration::from_secs(15);
            let stream = loop {
                if stop.is_stopped() {
                    sender_t.close();
                    return;
                }
                if Instant::now() >= accept_deadline {
                    sender_t.close();
                    stop.trigger(StopReason::EventAcceptTimeout);
                    return;
                }
                match listener.accept() {
                    Ok((s, _)) => break s,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        let rem_ms = accept_deadline
                            .saturating_duration_since(Instant::now())
                            .as_millis()
                            .min(100) as libc::c_int;
                        if rem_ms > 0 {
                            let mut pfd = libc::pollfd {
                                fd: listener.as_raw_fd(),
                                events: libc::POLLIN,
                                revents: 0,
                            };
                            let _ = unsafe { libc::poll(&mut pfd, 1, rem_ms) };
                        }
                    }
                    Err(_) => {
                        sender_t.close();
                        stop.trigger(StopReason::EventAcceptError);
                        return;
                    }
                }
            };

            let _ = stream.set_nonblocking(false);
            let _ = stream.set_nodelay(true);
            let _ = stream.set_read_timeout(Some(EVENT_READ_TIMEOUT));
            let _ = stream.set_write_timeout(Some(EVENT_WRITE_TIMEOUT));
            set_tcp_keepalive(stream.as_raw_fd());
            set_tcp_quickack(stream.as_raw_fd());
            if ac_vo_enabled {
                set_socket_qos(stream.as_raw_fd(), 0xC0); // WMM AC_VO (DSCP CS6)
            }

            let mut conn = RtspConn::new(stream);
            conn.upgrade_hap(HapStreamCipher::new(derive_event_keys(&shared_secret)));

            if let Ok(mut st) = sender_t.inner.0.lock() {
                st.connected = true;
            }

            let mut cseq: u32 = 1;
            let mut drop_reason: Option<StopReason> = None;
            while let Some(cmd) = sender_t.pop_next(&stop) {
                // `hidSendReport` is the sole AirPlay `/command` that is flattened at the top level
                // (NO `"params"` wrapper: `{ "type": "hidSendReport", "uuid": ..., "hidReport": ... }`).
                let body_plist = if cmd.cmd_type == "hidSendReport" {
                    let mut entries = vec![("type".to_string(), Plist::String(cmd.cmd_type))];
                    if let Plist::Dict(kv) = cmd.params {
                        entries.extend(kv);
                    }
                    Plist::Dict(entries)
                } else {
                    Plist::dict(vec![
                        ("type", Plist::String(cmd.cmd_type)),
                        ("params", cmd.params),
                    ])
                };
                let Ok(body) = bplist::encode(&body_plist) else {
                    continue;
                };
                let wire = encode_rtsp_request(
                    "POST",
                    "/command",
                    cseq,
                    Some("application/x-apple-binary-plist"),
                    &body,
                );
                cseq = cseq.wrapping_add(1).max(1);

                if conn.write_all_rtsp(&wire).is_err() {
                    drop_reason = Some(StopReason::EventWriteError);
                    break;
                }
                // Strict stop-and-wait: wait for iPhone's 200 OK before dispatching next command!
                let is_hid = cmd.priority == EventPriority::Hid;
                match conn.read_response() {
                    Ok(Some(_resp)) => {
                        liveness.record_event_ack(Instant::now());
                        if is_hid {
                            sender_t.hid_acks.fetch_add(1, Ordering::Release);
                            if let Some(ref w) = sender_t.hid_ack_wake {
                                w.signal();
                            }
                        }
                    }
                    Ok(None) => {
                        drop_reason = Some(StopReason::EventEof);
                        break;
                    }
                    Err(HapError::Io(ref e))
                        if matches!(
                            e.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) =>
                    {
                        drop_reason = Some(StopReason::EventReadTimeout);
                        break;
                    }
                    Err(_) => {
                        drop_reason = Some(StopReason::EventReadError);
                        break;
                    }
                }
            }

            sender_t.close();
            if let Some(reason) = drop_reason
                && !stop.is_stopped()
            {
                stop.trigger(reason);
            }
        })?;

    Ok((port, sender))
}

fn touch_tip_bitmask(report: &[u8]) -> Option<u8> {
    match report.len() {
        5 => Some(report[0] & 0x01),
        24 => {
            // 4-slot Multi-Touch layout: [slot_id, tip_switch, x_lo, x_hi, y_lo, y_hi] * 4
            let mut m = 0u8;
            for i in 0..4 {
                if (report[i * 6 + 1] & 0x01) != 0 {
                    m |= 1 << i;
                }
            }
            Some(m)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn touch_coalesce_collapses_same_tip_drags_but_preserves_edges() {
        let tx = ReverseEventSender::new();
        let stop = SessionStopSignal::new();

        // Down (tip=1), drag1 (tip=1), drag2 (tip=1), lift (tip=0)
        tx.send_touch_hid_report("u", &[1, 10, 0, 20, 0], true);
        tx.send_touch_hid_report("u", &[1, 30, 0, 20, 0], true);
        tx.send_touch_hid_report("u", &[1, 50, 0, 20, 0], true);
        tx.send_touch_hid_report("u", &[0, 50, 0, 20, 0], true);

        let first = tx.pop_next(&stop).unwrap();
        let second = tx.pop_next(&stop).unwrap();
        assert_eq!(
            first.params.get("hidReport").and_then(Plist::as_data),
            Some(&[1, 50, 0, 20, 0][..])
        );
        assert_eq!(
            second.params.get("hidReport").and_then(Plist::as_data),
            Some(&[0, 50, 0, 20, 0][..])
        );
    }

    #[test]
    fn event_channel_peer_eof_records_classified_event_eof_reason() {
        use std::net::TcpStream;

        let stop = Arc::new(SessionStopSignal::new());
        let liveness = Arc::new(SessionLiveness::new(Instant::now()));
        let (port, tx) = spawn_reverse_event_channel(
            [0x42u8; 32],
            false,
            Arc::clone(&stop),
            Arc::clone(&liveness),
            None,
        )
        .unwrap();

        let peer = TcpStream::connect(("127.0.0.1", port)).unwrap();
        for _ in 0..40 {
            if tx.is_connected() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(tx.is_connected());

        // Drop peer TCP socket, then send a command -> must record StopReason::EventEof
        // (or EventWriteError depending on kernel RST timing) instead of silent "eof"!
        drop(peer);
        tx.send_night_mode(true);
        for _ in 0..50 {
            if stop.is_stopped() {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(stop.is_stopped());
        assert!(
            matches!(
                stop.reason(),
                StopReason::EventEof | StopReason::EventWriteError | StopReason::EventReadError
            ),
            "unexpected event drop reason: {:?}",
            stop.reason()
        );
    }

    #[test]
    fn event_channel_signals_wake_notifier_immediately_on_hid_ack() {
        use cprx_hap::hkdf::ChannelKeys;
        use std::net::TcpStream;

        let secret = [0x5au8; 32];
        let stop = Arc::new(SessionStopSignal::new());
        let liveness = Arc::new(SessionLiveness::new(Instant::now()));
        let wake = Arc::new(WakeNotifier::new().expect("create WakeNotifier"));
        let (port, tx) = spawn_reverse_event_channel(
            secret,
            false,
            Arc::clone(&stop),
            Arc::clone(&liveness),
            Some(Arc::clone(&wake)),
        )
        .unwrap();

        let peer = TcpStream::connect(("127.0.0.1", port)).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        peer.set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        for _ in 0..40 {
            if tx.is_connected() {
                break;
            }
            thread::sleep(Duration::from_millis(5));
        }
        assert!(tx.is_connected());

        // Peer uses the swapped Event HAP keys (peer reads with server_write_key, writes with server_read_key).
        let acc_keys = derive_event_keys(&secret);
        let peer_keys = ChannelKeys {
            server_read_key: acc_keys.server_write_key,
            server_write_key: acc_keys.server_read_key,
        };
        let peer_handle = thread::spawn(move || {
            let mut peer_conn = RtspConn::new(peer);
            peer_conn.upgrade_hap(HapStreamCipher::new(peer_keys));
            let req = peer_conn
                .read_request()
                .expect("read encrypted POST /command")
                .expect("expected request");
            assert_eq!(req.method, "POST");
            assert_eq!(req.uri, "/command");
            let cseq = req.cseq();
            let resp = format!("RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nContent-Length: 0\r\n\r\n");
            peer_conn
                .write_all_rtsp(resp.as_bytes())
                .expect("write 200 OK");
            // Keep socket open briefly until test finishes reading wake
            thread::sleep(Duration::from_millis(50));
        });

        assert!(tx.send_hid_report("knob-uuid", &[0, 0, 0, 1]));

        let mut pfd = libc::pollfd {
            fd: wake.read_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let t0 = Instant::now();
        let rc = unsafe { libc::poll(&mut pfd, 1, 1000) };
        let elapsed_ms = t0.elapsed().as_millis();
        assert_eq!(rc, 1, "expected WakeNotifier fd to become readable on ACK");
        assert_ne!(pfd.revents & libc::POLLIN, 0);
        assert!(
            elapsed_ms < 250,
            "expected immediate wake on HID 200 OK, got {elapsed_ms} ms"
        );
        assert_eq!(tx.hid_ack_count(), 1);
        wake.drain();

        stop.trigger(StopReason::DaemonShutdown);
        tx.close();
        peer_handle.join().unwrap();
    }
}
