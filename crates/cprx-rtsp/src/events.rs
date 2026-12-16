// SPDX-License-Identifier: GPL-3.0-or-later
//! Pipelined / Stop-and-wait `AC_VO` Reverse Event TCP Channel (`docs/WIRE_SPEC.md` §8.6).
//!
//! Dispatches `POST /command` requests on the encrypted Event TCP channel with 3-tier priority
//! ordering (`Hid > Control > Iap2`), `IP_TOS/IPV6_TCLASS=0xC0` (`AC_VO`), one-shot `TCP_QUICKACK`,
//! and Linux `nice -10` scheduling. By default pipelines up to [`EVENT_PIPELINE_MAX_INFLIGHT`]
//! requests in strict FIFO TCP byte order (`ev_stop_wait = false`) so rapid Commander rotary
//! detents stream at hardware rate with zero RTT stall; `CPRX_EV_STOP_WAIT=1` caps inflight to `1`.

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
use std::net::Shutdown;
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

pub const EVENT_READ_TIMEOUT: Duration = Duration::from_secs(10);
pub const EVENT_WRITE_TIMEOUT: Duration = Duration::from_secs(8);
/// Default bounded in-flight `POST /command` pipeline depth (`ev_stop_wait = false`), preserving
/// strict FIFO wire order while letting fast Commander rotary spins stream at full hardware rate.
pub const EVENT_PIPELINE_MAX_INFLIGHT: usize = 6;

/// Resolves the maximum in-flight `POST /command` count for `ev_stop_wait`.
pub const fn event_max_inflight(ev_stop_wait: bool) -> usize {
    if ev_stop_wait {
        1
    } else {
        EVENT_PIPELINE_MAX_INFLIGHT
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EventCommandKind {
    Knob,
    Touch,
    OtherHid,
    ControlOrIap2,
}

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
    kind: EventCommandKind,
}

struct EventQueueState {
    hid: VecDeque<OutboundCommand>,
    control: VecDeque<OutboundCommand>,
    iap2: VecDeque<OutboundCommand>,
    closed: bool,
    connected: bool,
}

struct InflightState {
    pending: VecDeque<EventCommandKind>,
    closed: bool,
}

/// Thread-safe handle for enqueuing `POST /command` messages onto the Reverse Event TCP channel.
#[derive(Clone)]
pub struct ReverseEventSender {
    inner: Arc<(Mutex<EventQueueState>, Condvar)>,
    hid_acks: Arc<AtomicU32>,
    knob_acks: Arc<AtomicU32>,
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
            knob_acks: Arc::new(AtomicU32::new(0)),
            hid_ack_wake,
        }
    }

    pub fn is_connected(&self) -> bool {
        self.inner.0.lock().map(|g| g.connected).unwrap_or(false)
    }

    pub fn hid_ack_count(&self) -> u32 {
        self.hid_acks.load(Ordering::Acquire)
    }

    /// Returns monotonic count of acknowledged outbound rotary **knob** HID reports strictly
    /// isolated from touch ACKs (used when `CPRX_EV_STOP_WAIT=1` stop-and-wait fallback is active).
    pub fn knob_ack_count(&self) -> u32 {
        self.knob_acks.load(Ordering::Acquire)
    }

    pub fn send_command(&self, cmd_type: &str, params: Plist, priority: EventPriority) {
        let kind = if priority == EventPriority::Hid {
            EventCommandKind::OtherHid
        } else {
            EventCommandKind::ControlOrIap2
        };
        let _ = self.send_command_inner(cmd_type, params, priority, None, kind);
    }

    fn send_command_inner(
        &self,
        cmd_type: &str,
        params: Plist,
        priority: EventPriority,
        touch_tip_mask: Option<u8>,
        kind: EventCommandKind,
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
            kind,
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

    /// Queues a generic `hidSendReport` onto the open reverse event channel. Returns `false` if closed.
    pub fn send_hid_report(&self, uuid: &str, report: &[u8]) -> bool {
        self.send_command_inner(
            "hidSendReport",
            Plist::dict(vec![
                ("uuid", Plist::String(uuid.to_string())),
                ("hidReport", Plist::Data(report.to_vec())),
            ]),
            EventPriority::Hid,
            None,
            EventCommandKind::OtherHid,
        )
    }

    /// Queues a rotary Commander knob `hidSendReport` onto the open reverse event channel,
    /// tracking its `200 OK` ACK separately in [`Self::knob_ack_count`] so touch ACKs never
    /// prematurely complete a knob report in stop-and-wait mode.
    pub fn send_knob_hid_report(&self, uuid: &str, report: &[u8]) -> bool {
        self.send_command_inner(
            "hidSendReport",
            Plist::dict(vec![
                ("uuid", Plist::String(uuid.to_string())),
                ("hidReport", Plist::Data(report.to_vec())),
            ]),
            EventPriority::Hid,
            None,
            EventCommandKind::Knob,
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
            EventCommandKind::Touch,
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
            EventCommandKind::ControlOrIap2,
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

/// Binds the Reverse Event TCP listener and spawns the encrypted event writer/reader workers.
/// Returns `(bound_event_port, ReverseEventSender)`.
pub fn spawn_reverse_event_channel(
    shared_secret: [u8; 32],
    ac_vo_enabled: bool,
    ev_stop_wait: bool,
    stop: Arc<SessionStopSignal>,
    liveness: Arc<SessionLiveness>,
    hid_ack_wake: Option<Arc<WakeNotifier>>,
) -> io::Result<(u16, ReverseEventSender)> {
    let listener = bind_dual_stack_tcp(0)?;
    let port = listener.local_addr()?.port();
    listener.set_nonblocking(true)?;

    let max_inflight = event_max_inflight(ev_stop_wait);
    let sender = ReverseEventSender::new_with_wake(hid_ack_wake);
    let sender_t = sender.clone();

    thread::Builder::new()
        .name("cprx-events".into())
        .spawn(move || {
            #[cfg(target_os = "linux")]
            unsafe {
                // Match `cprx-screen` priority so interactive HID/Control commands are never
                // delayed by background tasks on dual-core embedded CPUs.
                libc::setpriority(libc::PRIO_PROCESS, 0, -10);
            }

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

            let Ok(read_stream) = stream.try_clone() else {
                sender_t.close();
                stop.trigger(StopReason::EventAcceptError);
                return;
            };

            // HAP TCP read/write directions use independent keys and nonce counters, allowing
            // concurrent full-duplex pipelining with a single writer preserving strict byte order.
            let mut write_conn = RtspConn::new(stream);
            write_conn.upgrade_hap(HapStreamCipher::new(derive_event_keys(&shared_secret)));
            let mut read_conn = RtspConn::new(read_stream);
            read_conn.upgrade_hap(HapStreamCipher::new(derive_event_keys(&shared_secret)));

            let inflight = Arc::new((
                Mutex::new(InflightState {
                    pending: VecDeque::with_capacity(max_inflight),
                    closed: false,
                }),
                Condvar::new(),
            ));

            let inflight_rx = Arc::clone(&inflight);
            let stop_rx = Arc::clone(&stop);
            let liveness_rx = Arc::clone(&liveness);
            let sender_rx = sender_t.clone();
            let Ok(reader_handle) =
                thread::Builder::new()
                    .name("cprx-events-rx".into())
                    .spawn(move || {
                        #[cfg(target_os = "linux")]
                        unsafe {
                            libc::setpriority(libc::PRIO_PROCESS, 0, -10);
                        }
                        let mut rx_drop: Option<StopReason> = None;
                        loop {
                            // Only enter `read_response()` while >= 1 command is in flight so idle
                            // CarPlay periods never trigger a spurious `EVENT_READ_TIMEOUT`.
                            let has_pending = {
                                let Ok(mut st) = inflight_rx.0.lock() else {
                                    break;
                                };
                                loop {
                                    if !st.pending.is_empty() {
                                        break true;
                                    }
                                    if st.closed || stop_rx.is_stopped() {
                                        break false;
                                    }
                                    let Ok((g, _)) =
                                        inflight_rx.1.wait_timeout(st, Duration::from_millis(100))
                                    else {
                                        break false;
                                    };
                                    st = g;
                                }
                            };
                            if !has_pending {
                                break;
                            }
                            match read_conn.read_response() {
                                Ok(Some(_resp)) => {
                                    liveness_rx.record_event_ack(Instant::now());
                                    let kind = inflight_rx.0.lock().ok().and_then(|mut st| {
                                        let k = st.pending.pop_front();
                                        inflight_rx.1.notify_all();
                                        k
                                    });
                                    if let Some(kind) = kind {
                                        match kind {
                                            EventCommandKind::Knob => {
                                                sender_rx.hid_acks.fetch_add(1, Ordering::Release);
                                                sender_rx.knob_acks.fetch_add(1, Ordering::Release);
                                                if ev_stop_wait
                                                    && let Some(ref w) = sender_rx.hid_ack_wake
                                                {
                                                    w.signal();
                                                }
                                            }
                                            EventCommandKind::Touch => {
                                                sender_rx.hid_acks.fetch_add(1, Ordering::Release);
                                            }
                                            EventCommandKind::OtherHid => {
                                                sender_rx.hid_acks.fetch_add(1, Ordering::Release);
                                                if let Some(ref w) = sender_rx.hid_ack_wake {
                                                    w.signal();
                                                }
                                            }
                                            EventCommandKind::ControlOrIap2 => {}
                                        }
                                    }
                                }
                                Ok(None) => {
                                    rx_drop = Some(StopReason::EventEof);
                                    break;
                                }
                                Err(HapError::Io(ref e))
                                    if matches!(
                                        e.kind(),
                                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                                    ) =>
                                {
                                    rx_drop = Some(StopReason::EventReadTimeout);
                                    break;
                                }
                                Err(_) => {
                                    rx_drop = Some(StopReason::EventReadError);
                                    break;
                                }
                            }
                        }
                        if let Some(reason) = rx_drop
                            && !stop_rx.is_stopped()
                        {
                            stop_rx.trigger(reason);
                        }
                        if let Ok(mut st) = inflight_rx.0.lock() {
                            st.closed = true;
                            inflight_rx.1.notify_all();
                        }
                        sender_rx.close();
                        let _ = read_conn.stream().shutdown(Shutdown::Both);
                    })
            else {
                sender_t.close();
                stop.trigger(StopReason::EventAcceptError);
                return;
            };

            if let Ok(mut st) = sender_t.inner.0.lock() {
                st.connected = true;
            }

            let mut cseq: u32 = 1;
            let mut drop_reason: Option<StopReason> = None;
            loop {
                // Wait for an open inflight slot BEFORE popping from the priority queue so
                // high-priority HID reports and in-place touch drag coalescing always win
                // while backpressured at `max_inflight`.
                let slot_ready = {
                    let Ok(mut st) = inflight.0.lock() else {
                        break;
                    };
                    loop {
                        if st.closed || stop.is_stopped() {
                            break false;
                        }
                        if st.pending.len() < max_inflight {
                            break true;
                        }
                        let Ok((g, _)) = inflight.1.wait_timeout(st, Duration::from_millis(100))
                        else {
                            break false;
                        };
                        st = g;
                    }
                };
                if !slot_ready {
                    break;
                }

                let Some(cmd) = sender_t.pop_next(&stop) else {
                    break;
                };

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

                // Register pending response BEFORE writing so a sub-10 us localhost/fast-Wi-Fi
                // 200 OK always finds its FIFO entry ready on the reader thread.
                let registered = {
                    let Ok(mut st) = inflight.0.lock() else {
                        break;
                    };
                    if st.closed || stop.is_stopped() {
                        false
                    } else {
                        st.pending.push_back(cmd.kind);
                        inflight.1.notify_all();
                        true
                    }
                };
                if !registered {
                    break;
                }

                if write_conn.write_all_rtsp(&wire).is_err() {
                    drop_reason = Some(StopReason::EventWriteError);
                    break;
                }
            }

            if let Some(reason) = drop_reason
                && !stop.is_stopped()
            {
                stop.trigger(reason);
            }
            if let Ok(mut st) = inflight.0.lock() {
                st.closed = true;
                inflight.1.notify_all();
            }
            sender_t.close();
            let _ = write_conn.stream().shutdown(Shutdown::Both);
            let _ = reader_handle.join();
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
            true,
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
            true,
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

    #[test]
    fn pipelined_event_channel_enforces_inflight_bound_fifo_order_and_splits_knob_acks() {
        use cprx_hap::hkdf::ChannelKeys;
        use std::net::TcpStream;

        assert_eq!(event_max_inflight(false), EVENT_PIPELINE_MAX_INFLIGHT);
        assert_eq!(event_max_inflight(true), 1);

        let secret = [0x6bu8; 32];
        let stop = Arc::new(SessionStopSignal::new());
        let liveness = Arc::new(SessionLiveness::new(Instant::now()));
        let (port, tx) = spawn_reverse_event_channel(
            secret,
            false,
            false, // pipelined (`max_inflight = EVENT_PIPELINE_MAX_INFLIGHT`)
            Arc::clone(&stop),
            Arc::clone(&liveness),
            None,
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

        let acc_keys = derive_event_keys(&secret);
        let peer_keys = ChannelKeys {
            server_read_key: acc_keys.server_write_key,
            server_write_key: acc_keys.server_read_key,
        };
        let peer_handle = thread::spawn(move || {
            let mut peer_conn = RtspConn::new(peer);
            peer_conn.upgrade_hap(HapStreamCipher::new(peer_keys));

            // 1) Read the first `EVENT_PIPELINE_MAX_INFLIGHT` (6) pipelined requests WITHOUT
            //    sending any `200 OK` yet — proving zero stop-and-wait RTT stall!
            let mut first_batch_cseqs = Vec::new();
            let mut first_batch_wheels = Vec::new();
            for expected_cseq in 1..=(EVENT_PIPELINE_MAX_INFLIGHT as u32) {
                let req = peer_conn
                    .read_request()
                    .expect("read pipelined req")
                    .expect("expected req");
                assert_eq!(req.cseq(), expected_cseq.to_string());
                let pl = bplist::decode(&req.body).expect("decode bplist");
                let rep = pl.get("hidReport").and_then(Plist::as_data).unwrap();
                first_batch_cseqs.push(expected_cseq);
                first_batch_wheels.push(rep[3]);
            }
            assert_eq!(first_batch_wheels, vec![1, 2, 3, 4, 5, 6]);

            // 2) Confirm inflight bound is strictly enforced: 7th request MUST NOT arrive before
            //    at least one `200 OK` is returned!
            peer_conn
                .stream()
                .set_read_timeout(Some(Duration::from_millis(60)))
                .unwrap();
            let blocked = peer_conn.read_request();
            assert!(
                matches!(
                    blocked,
                    Err(HapError::Io(ref e))
                        if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
                ),
                "expected 7th request to wait at inflight bound, got: {blocked:?}"
            );
            peer_conn
                .stream()
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();

            // 3) ACK the first 6 requests -> remaining 4 knob reports (7..=10) + 1 touch report
            //    must arrive in exact FIFO CSeq order (7..=11)!
            for cseq in first_batch_cseqs {
                let resp = format!("RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nContent-Length: 0\r\n\r\n");
                peer_conn.write_all_rtsp(resp.as_bytes()).unwrap();
            }
            let mut rest_wheels = Vec::new();
            for expected_cseq in (EVENT_PIPELINE_MAX_INFLIGHT as u32 + 1)..=11 {
                let req = peer_conn
                    .read_request()
                    .expect("read tail req")
                    .expect("expected tail req");
                assert_eq!(req.cseq(), expected_cseq.to_string());
                let pl = bplist::decode(&req.body).expect("decode tail bplist");
                let rep = pl.get("hidReport").and_then(Plist::as_data).unwrap();
                if expected_cseq <= 10 {
                    rest_wheels.push(rep[3]);
                } else {
                    assert_eq!(rep, &[1, 20, 0, 30, 0]);
                }
                let resp = format!(
                    "RTSP/1.0 200 OK\r\nCSeq: {expected_cseq}\r\nContent-Length: 0\r\n\r\n"
                );
                peer_conn.write_all_rtsp(resp.as_bytes()).unwrap();
            }
            assert_eq!(rest_wheels, vec![7, 8, 9, 10]);
            thread::sleep(Duration::from_millis(30));
        });

        for i in 1u8..=10 {
            assert!(tx.send_knob_hid_report("knob-uuid", &[0, 0, 0, i]));
        }
        assert!(tx.send_touch_hid_report("touch-uuid", &[1, 20, 0, 30, 0], false));

        let deadline = Instant::now() + Duration::from_secs(2);
        while tx.hid_ack_count() < 11 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(tx.hid_ack_count(), 11);
        // Touch ACK MUST NOT increment `knob_ack_count()`!
        assert_eq!(tx.knob_ack_count(), 10);

        stop.trigger(StopReason::DaemonShutdown);
        tx.close();
        peer_handle.join().unwrap();
    }

    #[test]
    fn stop_and_wait_fallback_strictly_bounds_inflight_to_one() {
        use cprx_hap::hkdf::ChannelKeys;
        use std::net::TcpStream;

        let secret = [0x7cu8; 32];
        let stop = Arc::new(SessionStopSignal::new());
        let liveness = Arc::new(SessionLiveness::new(Instant::now()));
        let (port, tx) = spawn_reverse_event_channel(
            secret,
            false,
            true, // strict stop-and-wait fallback (`CPRX_EV_STOP_WAIT=1`)
            Arc::clone(&stop),
            Arc::clone(&liveness),
            None,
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

        let acc_keys = derive_event_keys(&secret);
        let peer_keys = ChannelKeys {
            server_read_key: acc_keys.server_write_key,
            server_write_key: acc_keys.server_read_key,
        };
        let peer_handle = thread::spawn(move || {
            let mut peer_conn = RtspConn::new(peer);
            peer_conn.upgrade_hap(HapStreamCipher::new(peer_keys));

            // Request 1 arrives immediately
            let req1 = peer_conn.read_request().unwrap().unwrap();
            assert_eq!(req1.cseq(), "1");

            // Request 2 MUST NOT arrive until Request 1 is ACKed!
            peer_conn
                .stream()
                .set_read_timeout(Some(Duration::from_millis(60)))
                .unwrap();
            let blocked = peer_conn.read_request();
            assert!(matches!(
                blocked,
                Err(HapError::Io(ref e))
                    if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
            ));
            peer_conn
                .stream()
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();

            // ACK 1 -> Request 2 arrives -> ACK 2 -> Request 3 arrives -> ACK 3
            for cseq in 1u32..=3 {
                if cseq > 1 {
                    let req = peer_conn.read_request().unwrap().unwrap();
                    assert_eq!(req.cseq(), cseq.to_string());
                }
                let resp = format!("RTSP/1.0 200 OK\r\nCSeq: {cseq}\r\nContent-Length: 0\r\n\r\n");
                peer_conn.write_all_rtsp(resp.as_bytes()).unwrap();
            }
            thread::sleep(Duration::from_millis(30));
        });

        for i in 1u8..=3 {
            assert!(tx.send_knob_hid_report("knob-uuid", &[0, 0, 0, i]));
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        while tx.knob_ack_count() < 3 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(tx.knob_ack_count(), 3);

        stop.trigger(StopReason::DaemonShutdown);
        tx.close();
        peer_handle.join().unwrap();
    }
}
