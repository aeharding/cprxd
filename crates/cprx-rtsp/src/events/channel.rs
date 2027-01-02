// SPDX-License-Identifier: GPL-3.0-or-later
//! Reverse Event TCP accept, full-duplex encrypted writer/reader workers, and pipeline flow control.

use super::queue::ReverseEventSender;
use super::reply::{ReverseReplyInspector, cmd_tag_from_payload};
use super::telemetry::{EventTelemetry, InflightEntry, InflightState};
use super::wire::encode_outbound_command_into;
use super::{
    EVENT_PIPELINE_MAX_INFLIGHT, EVENT_READ_TIMEOUT, EVENT_TOUCH_DRAG_DEFAULT_INFLIGHT,
    EVENT_WRITE_TIMEOUT, EventCommandKind, EventTelemetryCallback, EventTelemetryKind, PacingClass,
};
use crate::rtsp_wire::{
    RtspConn, RtspResponse, SessionLiveness, SessionStopSignal, StopReason,
    bind_dual_stack_tcp_qos, query_event_tcp_info, set_socket_qos, set_tcp_keepalive,
    set_tcp_quickack,
};
use cprx_hap::HapError;
use cprx_hap::hkdf::derive_event_keys;
use cprx_hap::stream::HapStreamCipher;
use std::borrow::Cow;
use std::collections::VecDeque;
use std::io;
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::io::AsRawFd;
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

fn set_realtime_nice() {
    #[cfg(target_os = "linux")]
    // SAFETY: Standard POSIX `setpriority(2)` targeting the calling thread (`who = 0`);
    // non-fatal if unprivileged (`EACCES`).
    unsafe {
        // Match `cprx-screen` priority so interactive HID/Control commands are never
        // delayed by background tasks on dual-core embedded CPUs.
        libc::setpriority(libc::PRIO_PROCESS, 0, -10);
    }
}

fn accept_event_stream(
    listener: &TcpListener,
    stop: &SessionStopSignal,
    sender: &ReverseEventSender,
) -> Option<TcpStream> {
    // Wait up to 15 s for peer to connect to eventPort.
    let accept_deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if stop.is_stopped() {
            sender.close();
            return None;
        }
        if Instant::now() >= accept_deadline {
            sender.close();
            stop.trigger(StopReason::EventAcceptTimeout);
            return None;
        }
        match listener.accept() {
            Ok((s, _)) => return Some(s),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                let cap_ms: u128 = if stop.wake_fd().is_some() {
                    i32::MAX as u128
                } else {
                    100
                };
                let rem_ms = accept_deadline
                    .saturating_duration_since(Instant::now())
                    .as_millis()
                    .min(cap_ms) as libc::c_int;
                if rem_ms > 0 {
                    let mut pfds = [libc::pollfd {
                        fd: listener.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    }; 2];
                    let mut nfds: libc::nfds_t = 1;
                    if let Some(wfd) = stop.wake_fd() {
                        pfds[1] = libc::pollfd {
                            fd: wfd,
                            events: libc::POLLIN,
                            revents: 0,
                        };
                        nfds = 2;
                    }
                    // SAFETY: `pfds[..nfds]` holds open FDs for `listener` and `stop`.
                    let _ = unsafe { libc::poll(pfds.as_mut_ptr(), nfds, rem_ms) };
                }
            }
            Err(_) => {
                sender.close();
                stop.trigger(StopReason::EventAcceptError);
                return None;
            }
        }
    }
}

fn configure_event_stream(stream: &TcpStream, ac_vo_enabled: bool) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_nodelay(true)?;
    stream.set_read_timeout(Some(EVENT_READ_TIMEOUT))?;
    stream.set_write_timeout(Some(EVENT_WRITE_TIMEOUT))?;
    set_tcp_keepalive(stream.as_raw_fd())?;
    set_tcp_quickack(stream.as_raw_fd())?;
    if ac_vo_enabled {
        set_socket_qos(stream.as_raw_fd(), 0xC0)?; // WMM AC_VO (DSCP CS6)
    }
    Ok(())
}

enum ReaderWait {
    Pending,
    IdleFlush,
    Done,
}

struct EventReader {
    read_conn: RtspConn,
    inflight: Arc<(Mutex<InflightState>, Condvar)>,
    stop: Arc<SessionStopSignal>,
    liveness: Arc<SessionLiveness>,
    sender: ReverseEventSender,
    on_event_log: Option<EventTelemetryCallback>,
    telemetry: EventTelemetry,
    reply_inspector: ReverseReplyInspector,
}

impl EventReader {
    fn wait_for_pending(&self) -> ReaderWait {
        // Only enter `read_response()` while >= 1 command is in flight so idle
        // CarPlay periods never trigger a spurious `EVENT_READ_TIMEOUT`.
        let Ok(mut st) = self.inflight.0.lock() else {
            return ReaderWait::Done;
        };
        loop {
            if !st.pending.is_empty() {
                return ReaderWait::Pending;
            }
            if st.closed || self.stop.is_stopped() {
                return ReaderWait::Done;
            }
            let wait_dur = if self.on_event_log.is_some() {
                match self.telemetry.next_flush_delay(Instant::now()) {
                    Some(d) if d.is_zero() => return ReaderWait::IdleFlush,
                    other => other,
                }
            } else {
                None
            };
            st = match wait_dur {
                Some(dur) => match self.inflight.1.wait_timeout(st, dur) {
                    Ok((g, _)) => g,
                    Err(_) => return ReaderWait::Done,
                },
                None => match self.inflight.1.wait(st) {
                    Ok(g) => g,
                    Err(_) => return ReaderWait::Done,
                },
            };
        }
    }

    fn flush_cadence_if_logged(&mut self, now: Instant) {
        if let Some(ref log_cb) = self.on_event_log {
            let coalesced_touch = self.sender.take_coalesced_touch();
            let coalesced_knob = self.sender.take_coalesced_knob();
            let backpressure = self.sender.take_backpressure_waits();
            let tcp = query_event_tcp_info(self.read_conn.raw_fd());
            if let Some(line) = self.telemetry.flush_cadence(
                now,
                coalesced_touch,
                coalesced_knob,
                backpressure,
                tcp,
            ) {
                log_cb(EventTelemetryKind::HidEventCadence, &line);
            }
        }
    }

    fn handle_response_ack(&mut self, resp: RtspResponse) {
        let acked_at = Instant::now();
        self.liveness.record_event_ack(acked_at);
        let entry = self.inflight.0.lock().ok().and_then(|mut st| {
            let e = st.pending.pop_front();
            self.inflight.1.notify_all();
            e
        });
        let Some(entry) = entry else {
            return;
        };
        self.sender.on_inflight_acked(entry.pacing);
        #[cfg(test)]
        self.sender.record_ack(entry.kind);
        if let Some(ref log_cb) = self.on_event_log {
            if let Some((ev_kind, reply_line)) =
                self.reply_inspector.inspect(&entry, &resp, acked_at)
            {
                log_cb(ev_kind, &reply_line);
            }
            let fd = self.read_conn.raw_fd();
            if let Some(slow_line) = self
                .telemetry
                .record_ack(entry, acked_at, || query_event_tcp_info(fd))
            {
                log_cb(EventTelemetryKind::HidSlowAck, &slow_line);
            }
            if self.telemetry.should_flush(acked_at) {
                self.flush_cadence_if_logged(acked_at);
            }
        }
    }

    fn run(mut self) {
        set_realtime_nice();
        let mut rx_drop: Option<StopReason> = None;
        loop {
            match self.wait_for_pending() {
                ReaderWait::IdleFlush => {
                    self.flush_cadence_if_logged(Instant::now());
                    continue;
                }
                ReaderWait::Done => break,
                ReaderWait::Pending => {}
            }
            match self.read_conn.read_response() {
                Ok(Some(resp)) => self.handle_response_ack(resp),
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
        if self.telemetry.total_acked() > 0 {
            self.flush_cadence_if_logged(Instant::now());
        }
        if let Some(reason) = rx_drop
            && !self.stop.is_stopped()
        {
            self.stop.trigger(reason);
        }
        if let Ok(mut st) = self.inflight.0.lock() {
            st.closed = true;
            self.inflight.1.notify_all();
        }
        self.sender.close();
        let _ = self.read_conn.stream().shutdown(Shutdown::Both);
    }
}

struct EventWriter {
    write_conn: RtspConn,
    inflight: Arc<(Mutex<InflightState>, Condvar)>,
    stop: Arc<SessionStopSignal>,
    sender: ReverseEventSender,
    on_event_log: Option<EventTelemetryCallback>,
}

impl EventWriter {
    fn register_inflight(
        &self,
        cseq: u32,
        cmd: Cow<'static, str>,
        kind: EventCommandKind,
        pacing: PacingClass,
        enqueued_at: Instant,
        written_at: Instant,
    ) -> bool {
        // Register pending response BEFORE writing so a sub-10 us localhost/fast-Wi-Fi
        // 200 OK always finds its FIFO entry ready on the reader thread.
        let Ok(mut st) = self.inflight.0.lock() else {
            return false;
        };
        if st.closed || self.stop.is_stopped() {
            return false;
        }
        let inflight_depth = st.pending.len() + 1;
        st.pending.push_back(InflightEntry {
            cseq,
            cmd,
            kind,
            pacing,
            enqueued_at,
            written_at,
            inflight_depth,
        });
        self.inflight.1.notify_all();
        true
    }

    fn run(mut self, reader_handle: thread::JoinHandle<()>) {
        #[cfg(test)]
        self.sender.set_connected(true);
        let mut cseq: u32 = 1;
        let mut drop_reason: Option<StopReason> = None;
        let mut bplist_buf = Vec::with_capacity(256);
        let mut wire_buf = Vec::with_capacity(512);

        while let Some(cmd) = self.sender.pop_ready(&self.stop) {
            let req_cseq = cseq;
            let cmd_tag = cmd_tag_from_payload(&cmd.payload);
            let kind = cmd.kind;
            let pacing = cmd.pacing;
            let enqueued_at = cmd.enqueued_at;
            if !encode_outbound_command_into(cmd, req_cseq, &mut bplist_buf, &mut wire_buf) {
                if let Some(ref log_cb) = self.on_event_log {
                    log_cb(
                        EventTelemetryKind::ReverseCmdError,
                        &format!("cmd={cmd_tag} cseq={req_cseq} encode_failed"),
                    );
                }
                self.sender.on_inflight_acked(pacing);
                continue;
            }
            cseq = cseq.wrapping_add(1).max(1);

            if !self.register_inflight(req_cseq, cmd_tag, kind, pacing, enqueued_at, Instant::now())
            {
                self.sender.on_inflight_acked(pacing);
                break;
            }
            if self.write_conn.write_all_rtsp(&wire_buf).is_err() {
                drop_reason = Some(StopReason::EventWriteError);
                break;
            }
        }

        if let Some(reason) = drop_reason
            && !self.stop.is_stopped()
        {
            self.stop.trigger(reason);
        }
        if let Ok(mut st) = self.inflight.0.lock() {
            st.closed = true;
            self.inflight.1.notify_all();
        }
        self.sender.close();
        let _ = self.write_conn.stream().shutdown(Shutdown::Both);
        let _ = reader_handle.join();
    }
}

/// Binds the Reverse Event TCP listener and spawns the encrypted event writer/reader workers
/// with the default mid-drag in-flight cap ([`EVENT_TOUCH_DRAG_DEFAULT_INFLIGHT`]).
/// Returns `(bound_event_port, ReverseEventSender)`.
pub fn spawn_reverse_event_channel(
    shared_secret: [u8; 32],
    ac_vo_enabled: bool,
    stop: Arc<SessionStopSignal>,
    liveness: Arc<SessionLiveness>,
    on_event_log: Option<EventTelemetryCallback>,
) -> io::Result<(u16, ReverseEventSender)> {
    spawn_reverse_event_channel_with_drag_cap(
        shared_secret,
        ac_vo_enabled,
        EVENT_TOUCH_DRAG_DEFAULT_INFLIGHT,
        stop,
        liveness,
        on_event_log,
    )
}

/// Binds the Reverse Event TCP listener and spawns the encrypted event writer/reader workers
/// with an explicit mid-drag touch in-flight cap (clamped `1..=EVENT_PIPELINE_MAX_INFLIGHT`).
pub fn spawn_reverse_event_channel_with_drag_cap(
    shared_secret: [u8; 32],
    ac_vo_enabled: bool,
    touch_drag_max_inflight: usize,
    stop: Arc<SessionStopSignal>,
    liveness: Arc<SessionLiveness>,
    on_event_log: Option<EventTelemetryCallback>,
) -> io::Result<(u16, ReverseEventSender)> {
    let listener = bind_dual_stack_tcp_qos(0, ac_vo_enabled.then_some(0xC0))?;
    let port = listener.local_addr()?.port();
    listener.set_nonblocking(true)?;

    let sender = ReverseEventSender::with_touch_drag_max_inflight(touch_drag_max_inflight);
    let sender_t = sender.clone();

    thread::Builder::new()
        .name("cprx-events".into())
        .spawn(move || {
            set_realtime_nice();
            let Some(stream) = accept_event_stream(&listener, &stop, &sender_t) else {
                return;
            };
            if let Err(e) = configure_event_stream(&stream, ac_vo_enabled) {
                if let Some(ref log_cb) = on_event_log {
                    log_cb(
                        EventTelemetryKind::ReverseCmdError,
                        &format!("event_sockopt_failed err={e}"),
                    );
                }
                sender_t.close();
                stop.trigger(StopReason::EventAcceptError);
                return;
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
                    pending: VecDeque::with_capacity(EVENT_PIPELINE_MAX_INFLIGHT),
                    closed: false,
                }),
                Condvar::new(),
            ));

            let writer_log = on_event_log.clone();
            let reader = EventReader {
                read_conn,
                inflight: Arc::clone(&inflight),
                stop: Arc::clone(&stop),
                liveness,
                sender: sender_t.clone(),
                on_event_log,
                telemetry: EventTelemetry::new(Instant::now()),
                reply_inspector: ReverseReplyInspector::default(),
            };
            let Ok(reader_handle) = thread::Builder::new()
                .name("cprx-events-rx".into())
                .spawn(move || reader.run())
            else {
                sender_t.close();
                stop.trigger(StopReason::EventAcceptError);
                return;
            };

            let writer = EventWriter {
                write_conn,
                inflight,
                stop,
                sender: sender_t,
                on_event_log: writer_log,
            };
            writer.run(reader_handle);
        })?;

    Ok((port, sender))
}
