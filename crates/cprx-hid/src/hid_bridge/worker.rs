// SPDX-License-Identifier: GPL-3.0-or-later
//! Event-driven Unix `SOCK_DGRAM` HID bridge and synthetic pulse scheduler worker thread.

use super::{HidDatagram, HidOutputSink, bind_unix_dgram_safe, parse_hid_datagram_bounds};
use crate::knob::{KnobButtons, KnobCoalescer};
use crate::pulse::HidPulseQueue;
use crate::touch::{TouchConfig, TouchContact, TouchReport, TouchTracker};
use crate::wake::WakeNotifier;
use std::fs;
use std::io;
use std::os::unix::fs::FileTypeExt;
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Instant;

fn configure_hid_thread_priority() {
    #[cfg(target_os = "linux")]
    // SAFETY: `setpriority(PRIO_PROCESS, 0, -10)` and `prctl(PR_SET_TIMERSLACK, 50_000, ...)`
    // affect only the calling thread's scheduling priority and timer slack.
    unsafe {
        // Match `cprx-screen` / `cprx-events` priority so touch, rotary, and synthetic HID
        // events are never preempted by background tasks on dual-core CPUs.
        libc::setpriority(libc::PRIO_PROCESS, 0, -10);
        // Tighten Linux timer slack to 50 us for crisp synthetic pulse release timing.
        libc::prctl(libc::PR_SET_TIMERSLACK, 50_000, 0, 0, 0);
    }
}

struct HidWorker<S: HidOutputSink> {
    sock: UnixDatagram,
    sock_path: PathBuf,
    touch_cfg: TouchConfig,
    pulses: Arc<HidPulseQueue>,
    sink: S,
    stop: Arc<AtomicBool>,
    touch: TouchTracker,
    knob: KnobCoalescer,
    wake: Option<Arc<WakeNotifier>>,
    buf: [u8; 256],
}

impl<S: HidOutputSink> HidWorker<S> {
    fn new(
        sock: UnixDatagram,
        sock_path: PathBuf,
        touch_cfg: TouchConfig,
        pulses: Arc<HidPulseQueue>,
        sink: S,
        stop: Arc<AtomicBool>,
    ) -> Self {
        let wake = sink.wake_notifier();
        Self {
            sock,
            sock_path,
            touch_cfg,
            pulses,
            sink,
            stop,
            touch: TouchTracker::new(touch_cfg),
            knob: KnobCoalescer::new(),
            wake,
            buf: [0u8; 256],
        }
    }

    fn process_pending_reset(&mut self) {
        // Drain wake fd strictly BEFORE checking session_reset and pulse deadlines so any
        // concurrent enqueue or reset leaves wake fd readable (zero lost wakeups).
        if let Some(ref w) = self.wake {
            w.drain();
        }
        if self.sink.take_session_reset() {
            // Reset strictly worker-local touch and knob trackers. Callers reset `HidPulseQueue`
            // synchronously at the session boundary before flagging `session_reset` so a delayed
            // worker wake never wipes valid pulses already enqueued for the new session.
            self.touch.reset();
            self.knob.reset();
        }
    }

    fn poll_timeout_us(&self, now: Instant) -> u64 {
        let base_timeout_us: u64 = if self.wake.is_some() {
            1_000_000
        } else {
            20_000
        };
        match self.pulses.next_deadline(now) {
            Some(deadline) => {
                let rem_us = deadline.saturating_duration_since(now).as_micros();
                u64::try_from(rem_us)
                    .unwrap_or(base_timeout_us)
                    .min(base_timeout_us)
            }
            None => base_timeout_us,
        }
    }

    fn poll_wait(&self, timeout_us: u64) {
        let mut pfds = [
            libc::pollfd {
                fd: self.sock.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: self.wake.as_ref().map_or(-1, |w| w.read_raw_fd()),
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        let nfds: libc::nfds_t = if self.wake.is_some() { 2 } else { 1 };
        #[cfg(target_os = "linux")]
        {
            let ts = libc::timespec {
                tv_sec: (timeout_us / 1_000_000) as libc::time_t,
                tv_nsec: ((timeout_us % 1_000_000) * 1_000) as libc::c_long,
            };
            // SAFETY: `pfds` has `nfds` (`1` or `2`) valid entries and `&ts` is a valid timespec.
            let _ = unsafe { libc::ppoll(pfds.as_mut_ptr(), nfds, &ts, std::ptr::null()) };
        }
        #[cfg(not(target_os = "linux"))]
        {
            let timeout_ms = timeout_us.div_ceil(1_000).min(libc::c_int::MAX as u64) as libc::c_int;
            // SAFETY: `pfds` has `nfds` (`1` or `2`) valid entries for `poll(2)`.
            let _ = unsafe { libc::poll(pfds.as_mut_ptr(), nfds, timeout_ms) };
        }
    }

    fn emit_touch_report(
        &mut self,
        pending_drag: &mut Option<TouchReport>,
        rep: TouchReport,
    ) -> bool {
        if self.touch_cfg.coalesce_drags && rep.is_coalesceable_drag() {
            if let Some(prev) = *pending_drag
                && prev.tip_mask() != rep.tip_mask()
            {
                *pending_drag = None;
                let _ = self.sink.send_touch_report_ex(&prev);
            }
            *pending_drag = Some(rep);
            return true;
        }
        if let Some(prev) = pending_drag.take() {
            // A same-tip `pre_up_move` supersedes a buffered mid-drag at the same contact mask;
            // any edge with a different mask (`Up`, multi-finger add/remove) flushes `prev` first
            // so the final drag coordinates precede the edge in strict FIFO order.
            if prev.tip_mask() != rep.tip_mask() && !self.sink.send_touch_report_ex(&prev) {
                return false;
            }
        }
        self.sink.send_touch_report_ex(&rep)
    }

    fn handle_touch(&mut self, pending_drag: &mut Option<TouchReport>, contacts: &[TouchContact]) {
        for rep in self.touch.feed(contacts) {
            if !self.emit_touch_report(pending_drag, rep) {
                break;
            }
        }
    }

    fn handle_knob(&mut self, buttons: KnobButtons, wheel: i8) {
        for rep in self.knob.feed(buttons, wheel) {
            if !self.sink.send_knob_report(&rep) {
                self.knob.reset();
                break;
            }
        }
    }

    fn drain_datagrams(&mut self) {
        // Drain queued Unix SOCK_DGRAM HID datagrams immediately (< 50 us edge latency),
        // coalescing back-to-back same-tip mid-drag moves before touching the event queue.
        const MAX_DRAIN_BATCH: usize = 64;
        let mut pending_drag: Option<TouchReport> = None;
        for _ in 0..MAX_DRAIN_BATCH {
            let Ok(n) = self.sock.recv(&mut self.buf) else {
                break;
            };
            let parsed = std::str::from_utf8(&self.buf[..n]).ok().and_then(|s| {
                parse_hid_datagram_bounds(
                    s,
                    self.touch_cfg.display_width,
                    self.touch_cfg.display_height,
                )
            });
            let Some(msg) = parsed else {
                self.sink.on_parse_error(&self.buf[..n]);
                continue;
            };
            match msg {
                HidDatagram::Touch(contacts) => self.handle_touch(&mut pending_drag, &contacts),
                HidDatagram::Knob { buttons, wheel } => {
                    if let Some(drag) = pending_drag.take() {
                        let _ = self.sink.send_touch_report_ex(&drag);
                    }
                    self.handle_knob(buttons, wheel);
                }
            }
        }
        if let Some(drag) = pending_drag.take() {
            let _ = self.sink.send_touch_report_ex(&drag);
        }
    }

    fn tick_pulses(&self) {
        let sink = &self.sink;
        self.pulses.tick(Instant::now(), |step, label, edge| {
            sink.send_pulse_step(step, label, edge)
        });
    }

    fn run(mut self) {
        configure_hid_thread_priority();
        while !self.stop.load(Ordering::Acquire) {
            self.process_pending_reset();
            if self.stop.load(Ordering::Acquire) {
                break;
            }
            self.tick_pulses();
            let timeout_us = self.poll_timeout_us(Instant::now());
            self.poll_wait(timeout_us);
            if self.stop.load(Ordering::Acquire) {
                break;
            }
            self.process_pending_reset();
            self.drain_datagrams();
            self.tick_pulses();
        }
        if fs::symlink_metadata(&self.sock_path).is_ok_and(|m| m.file_type().is_socket()) {
            let _ = fs::remove_file(&self.sock_path);
        }
    }
}

/// Spawns the Unix `SOCK_DGRAM` HID bridge (`unix_path`, mode `0660`, symlink-safe) servicing
/// direct multi-touch passthrough, pipelined rotary knob input, and ordered synthetic HID pulses.
pub fn spawn_hid_bridge<S: HidOutputSink>(
    unix_path: &Path,
    touch_cfg: TouchConfig,
    pulses: Arc<HidPulseQueue>,
    sink: S,
    stop: Arc<AtomicBool>,
) -> io::Result<thread::JoinHandle<()>> {
    let sock = bind_unix_dgram_safe(unix_path)?;
    let sock_path = unix_path.to_path_buf();

    thread::Builder::new()
        .name("cprx-hid-dgram".into())
        .spawn(move || {
            HidWorker::new(sock, sock_path, touch_cfg, pulses, sink, stop).run();
        })
}
