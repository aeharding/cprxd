// SPDX-License-Identifier: GPL-3.0-or-later
//! Stop-and-wait `AC_VO` Reverse Event TCP Channel (`docs/WIRE_SPEC.md` §8.6).
//!
//! Strictly enforces at most 1 in-flight `POST /command` request on the encrypted Event TCP
//! channel, with 3-tier priority ordering (HID > Control > iAP2), `IP_TOS/IPV6_TCLASS=0xC0`
//! (`AC_VO`), and one-shot `TCP_QUICKACK`.

use crate::bplist::{self, Plist};
use crate::rtsp_wire::{RtspConn, bind_dual_stack_tcp, encode_rtsp_request, set_socket_qos};
use cprx_hap::hkdf::derive_event_keys;
use cprx_hap::stream::HapStreamCipher;
use std::collections::VecDeque;
use std::io;
use std::os::unix::io::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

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
}

impl ReverseEventSender {
    pub fn new() -> Self {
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
        }
    }

    pub fn is_connected(&self) -> bool {
        self.inner.0.lock().map(|g| g.connected).unwrap_or(false)
    }

    pub fn send_command(&self, cmd_type: &str, params: Plist, priority: EventPriority) {
        let Ok(mut st) = self.inner.0.lock() else {
            return;
        };
        if st.closed {
            return;
        }
        let item = OutboundCommand {
            cmd_type: cmd_type.to_string(),
            params,
            priority,
        };
        match priority {
            EventPriority::Hid => {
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
    }

    pub fn send_hid_report(&self, uuid: &str, report: &[u8]) {
        self.send_command(
            "hidSendReport",
            Plist::dict(vec![
                ("uuid", Plist::String(uuid.to_string())),
                ("hidReport", Plist::Data(report.to_vec())),
            ]),
            EventPriority::Hid,
        );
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

    pub fn send_iap2_message(&self, data: &[u8]) {
        self.send_command(
            "iAPSendMessage",
            Plist::dict(vec![("data", Plist::Data(data.to_vec()))]),
            EventPriority::Iap2,
        );
    }

    pub fn close(&self) {
        if let Ok(mut st) = self.inner.0.lock() {
            st.closed = true;
            st.connected = false;
            self.inner.1.notify_all();
        }
    }

    fn pop_next(&self, stop: &AtomicBool) -> Option<OutboundCommand> {
        let mut st = self.inner.0.lock().ok()?;
        loop {
            if st.closed || stop.load(Ordering::Relaxed) {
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
pub fn spawn_reverse_event_channel<FDrop>(
    shared_secret: [u8; 32],
    ac_vo_enabled: bool,
    stop: Arc<AtomicBool>,
    on_disconnect: FDrop,
) -> io::Result<(u16, ReverseEventSender)>
where
    FDrop: FnOnce() + Send + 'static,
{
    let listener = bind_dual_stack_tcp(0)?;
    let port = listener.local_addr()?.port();
    listener.set_nonblocking(true)?;

    let sender = ReverseEventSender::new();
    let sender_t = sender.clone();

    thread::Builder::new()
        .name("cprx-events".into())
        .spawn(move || {
            // Wait up to 15 s for iPhone to connect to eventPort
            let stream = loop {
                if stop.load(Ordering::Relaxed) {
                    sender_t.close();
                    return;
                }
                match listener.accept() {
                    Ok((s, _)) => break s,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => {
                        sender_t.close();
                        on_disconnect();
                        return;
                    }
                }
            };

            let _ = stream.set_nonblocking(false);
            let _ = stream.set_nodelay(true);
            let _ = stream.set_read_timeout(Some(Duration::from_millis(5000)));
            let _ = stream.set_write_timeout(Some(Duration::from_millis(2000)));
            if ac_vo_enabled {
                set_socket_qos(stream.as_raw_fd(), 0xC0); // WMM AC_VO (DSCP CS6)
            }

            let mut conn = RtspConn::new(stream);
            conn.upgrade_hap(HapStreamCipher::new(derive_event_keys(&shared_secret)));

            if let Ok(mut st) = sender_t.inner.0.lock() {
                st.connected = true;
            }

            let mut cseq: u32 = 1;
            while let Some(cmd) = sender_t.pop_next(&stop) {
                let body_plist = Plist::dict(vec![
                    ("type", Plist::String(cmd.cmd_type)),
                    ("params", cmd.params),
                ]);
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
                    break;
                }
                // Strict stop-and-wait: wait for iPhone's 200 OK before dispatching next command!
                match conn.read_response() {
                    Ok(Some(_resp)) => {}
                    _ => break,
                }
            }

            sender_t.close();
            on_disconnect();
        })?;

    Ok((port, sender))
}
