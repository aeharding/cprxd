// SPDX-License-Identifier: GPL-3.0-or-later
//! Unix `SOCK_DGRAM` (`/run/cprxd/hid.sock`, mode `0660`) HID bridge parser and
//! 60 Hz PLL-locked touch/knob worker (`docs/IPC_V1.md` §§4–6).

use crate::descriptors::{DISPLAY_HEIGHT, DISPLAY_WIDTH};
use crate::knob::{KnobButtons, KnobCoalescer};
use crate::pll::VideoFramePll;
use crate::resampler::{TouchContact, TouchResampler, TouchResamplerConfig};
use crate::wake::WakeNotifier;
use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

pub const MAX_HID_DATAGRAM_BYTES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HidDatagram {
    Touch(Vec<TouchContact>),
    Knob { buttons: KnobButtons, wheel: i8 },
}

fn parse_01(tok: &str) -> Option<bool> {
    match tok {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

/// Strictly parses one ASCII HID datagram bounded to `(max_x, max_y)` (fail-closed on oversized/control chars).
pub fn parse_hid_datagram_bounds(raw: &str, max_x: u16, max_y: u16) -> Option<HidDatagram> {
    if raw.len() > MAX_HID_DATAGRAM_BYTES {
        return None;
    }
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    match *parts.first()? {
        "T" => {
            if parts.len() != 4 {
                return None;
            }
            let down = parse_01(parts[1])?;
            let x = parts[2].parse::<u16>().ok()?;
            let y = parts[3].parse::<u16>().ok()?;
            if x > max_x || y > max_y {
                return None;
            }
            Some(HidDatagram::Touch(vec![TouchContact {
                slot: 0,
                down,
                x,
                y,
            }]))
        }
        "MT" => {
            if parts.len() < 6 {
                return None;
            }
            let count = parts[1].parse::<usize>().ok()?;
            if !(1..=4).contains(&count) || parts.len() != 2 + count * 4 {
                return None;
            }
            let mut contacts = Vec::with_capacity(count);
            for i in 0..count {
                let base = 2 + i * 4;
                let slot = parts[base].parse::<u8>().ok()?;
                let down = parse_01(parts[base + 1])?;
                let x = parts[base + 2].parse::<u16>().ok()?;
                let y = parts[base + 3].parse::<u16>().ok()?;
                if slot >= 4 || x > max_x || y > max_y {
                    return None;
                }
                contacts.push(TouchContact { slot, down, x, y });
            }
            Some(HidDatagram::Touch(contacts))
        }
        "K" => {
            if parts.len() != 7 {
                return None;
            }
            let select = parse_01(parts[1])?;
            let back = parse_01(parts[2])?;
            let home = parse_01(parts[3])?;
            let dpad_x = parts[4].parse::<i8>().ok()?;
            let dpad_y = parts[5].parse::<i8>().ok()?;
            let wheel = parts[6].parse::<i8>().ok()?;
            Some(HidDatagram::Knob {
                buttons: KnobButtons {
                    select,
                    home,
                    back,
                    dpad_x,
                    dpad_y,
                },
                wheel,
            })
        }
        _ => None,
    }
}

/// Strictly parses one ASCII HID datagram bounded to the default `800x480` geometry.
pub fn parse_hid_datagram(raw: &str) -> Option<HidDatagram> {
    parse_hid_datagram_bounds(raw, DISPLAY_WIDTH, DISPLAY_HEIGHT)
}

/// Sink trait delivering resampled touch/knob reports to the AirPlay session.
pub trait HidOutputSink: Send + 'static {
    /// Queues a touch HID report onto an active session channel.
    /// Returns `true` iff queued onto an open session channel (`false` if dropped).
    #[must_use]
    fn send_touch_report(&self, report: &[u8]) -> bool;
    /// Queues a 4-byte rotary knob HID report onto an active session channel.
    /// Returns `true` iff queued onto an open session channel (`false` if dropped).
    #[must_use]
    fn send_knob_report(&self, report: &[u8; 4]) -> bool;
    /// Returns monotonic count of acknowledged outbound rotary **knob** HID commands
    /// (strictly isolated from touch ACKs for stop-and-wait fallback mode).
    fn hid_ack_counter(&self) -> u32;
    /// Returns `true` for strict 1-in-flight stop-and-wait knob pacing (`CPRX_EV_STOP_WAIT=1`),
    /// or `false` (default, matching `RtspCallbacks::ev_stop_wait()`) when Reverse Event
    /// `POST /command` is pipelined and discrete `±1` detents should be dispatched directly.
    fn knob_stop_and_wait(&self) -> bool {
        false
    }
    /// Returns true if the session was reset since last check (resets resampler & knob state).
    fn take_session_reset(&self) -> bool;
    /// Called when an incoming HID datagram fails UTF-8 or grammar/bounds validation.
    fn on_parse_error(&self, _raw: &[u8]) {}
    /// Optional pollable wakeup handle signaled on HID ACK, session reset, or shutdown so
    /// `hid_bridge` blocks in `poll`/`ppoll` with zero periodic ACK polling overhead.
    fn wake_notifier(&self) -> Option<Arc<WakeNotifier>> {
        None
    }
}

fn mono_us() -> u64 {
    unsafe {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        if libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) == 0 && ts.tv_sec >= 0 {
            return (ts.tv_sec as u64)
                .saturating_mul(1_000_000)
                .saturating_add((ts.tv_nsec.max(0) as u64) / 1_000);
        }
    }
    0
}

fn ensure_parent_dir_safe(dir: &Path) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if !meta.file_type().is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!(
                        "HID socket parent is not a real directory: {}",
                        dir.display()
                    ),
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
        }
        Err(e) => return Err(e),
    }
    if !matches!(dir.to_str(), Some("/" | "/tmp" | "/var/tmp" | "/run")) {
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o750));
    }
    Ok(())
}

/// Binds a Unix `SOCK_DGRAM` socket at `path` with mode `0660`, refusing to follow symlinked
/// parent directories or unlink symlinks/non-socket files (symlink-safe).
pub fn bind_unix_dgram_safe(path: &Path) -> io::Result<UnixDatagram> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_parent_dir_safe(parent)?;
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("refusing to unlink non-socket HID path: {}", path.display()),
                ));
            }
            fs::remove_file(path)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let sock = UnixDatagram::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
    sock.set_nonblocking(true)?;
    Ok(sock)
}

/// Spawns the Unix `SOCK_DGRAM` HID bridge (`unix_path`, mode `0660`, symlink-safe) with the
/// 50->60 Hz PLL-locked PWL-EMA touch resampler and rotary knob coalescer.
pub fn spawn_hid_bridge<S: HidOutputSink>(
    unix_path: &Path,
    rs_cfg: TouchResamplerConfig,
    phase_us: u64,
    pll: Arc<VideoFramePll>,
    sink: S,
    stop: Arc<AtomicBool>,
) -> io::Result<()> {
    let sock = bind_unix_dgram_safe(unix_path)?;
    let sock_path = unix_path.to_path_buf();

    thread::Builder::new()
        .name("cprx-hid-dgram".into())
        .spawn(move || {
            #[cfg(target_os = "linux")]
            unsafe {
                // Match `cprx-screen` / `cprx-events` priority so touch & Commander rotary HID
                // datagrams are never preempted by background tasks on dual-core CPUs.
                libc::setpriority(libc::PRIO_PROCESS, 0, -10);
                // Tighten Linux timer slack to 50 us for crisp 60 Hz touch resampler pacing
                libc::prctl(libc::PR_SET_TIMERSLACK, 50_000, 0, 0, 0);
            }
            let knob_stop_and_wait = sink.knob_stop_and_wait();
            let mut resampler = TouchResampler::new(rs_cfg);
            let mut knob = KnobCoalescer::new();
            let mut last_ack = sink.hid_ack_counter();
            let mut next_tick: Option<u64> = None;
            let mut buf = [0u8; 256];
            let wake = sink.wake_notifier();

            while !stop.load(Ordering::Acquire) {
                // Drain wake fd strictly BEFORE checking session_reset and hid_ack_counter so
                // any signal arriving concurrently leaves wake fd readable (zero lost wakeups).
                if let Some(ref w) = wake {
                    w.drain();
                }

                if sink.take_session_reset() {
                    resampler.reset();
                    knob.reset();
                    next_tick = None;
                    last_ack = sink.hid_ack_counter();
                }

                // Drain knob coalescer immediately when a knob ACK arrived (stop-and-wait mode)
                if knob_stop_and_wait {
                    let cur_ack = sink.hid_ack_counter();
                    if cur_ack != last_ack {
                        last_ack = cur_ack;
                        let g = knob.session_gen();
                        if let Some(rep) = knob.on_ack(g)
                            && !sink.send_knob_report(&rep)
                        {
                            knob.on_send_failed();
                        }
                    }
                }

                if stop.load(Ordering::Acquire) {
                    break;
                }

                let now = mono_us();
                // With an eventfd/pipe WakeNotifier, block with a long safety-net timeout when
                // no 60 Hz touch tick is scheduled (0 idle/ACK polling wakeups; <0.2 ms ACK wake).
                // Legacy mock sinks without a WakeNotifier fall back to 2 ms inflight / 20 ms idle.
                let base_timeout_us: u64 = if wake.is_some() {
                    if knob.is_inflight() {
                        500_000
                    } else {
                        1_000_000
                    }
                } else if knob.is_inflight() {
                    2_000
                } else {
                    20_000
                };
                let timeout_us: u64 = if let Some(t) = next_tick {
                    t.saturating_sub(now).min(base_timeout_us)
                } else {
                    base_timeout_us
                };

                let mut pfds = [
                    libc::pollfd {
                        fd: sock.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: wake.as_ref().map(|w| w.read_raw_fd()).unwrap_or(-1),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                ];
                let nfds: libc::nfds_t = if wake.is_some() { 2 } else { 1 };
                #[cfg(target_os = "linux")]
                {
                    let ts = libc::timespec {
                        tv_sec: (timeout_us / 1_000_000) as libc::time_t,
                        tv_nsec: ((timeout_us % 1_000_000) * 1_000) as libc::c_long,
                    };
                    let _ = unsafe { libc::ppoll(pfds.as_mut_ptr(), nfds, &ts, std::ptr::null()) };
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let timeout_ms = timeout_us.div_ceil(1_000) as libc::c_int;
                    let _ = unsafe { libc::poll(pfds.as_mut_ptr(), nfds, timeout_ms) };
                }

                // Drain all queued Unix SOCK_DGRAM HID datagrams immediately (< 50 us edge latency)
                while let Ok(n) = sock.recv(&mut buf) {
                    let rx_us = mono_us();
                    let Some(msg) = std::str::from_utf8(&buf[..n]).ok().and_then(|s| {
                        parse_hid_datagram_bounds(s, rs_cfg.display_width, rs_cfg.display_height)
                    }) else {
                        sink.on_parse_error(&buf[..n]);
                        continue;
                    };
                    match msg {
                        HidDatagram::Touch(contacts) => {
                            let mut send_failed = false;
                            for rep in resampler.feed(&contacts, rx_us) {
                                if !sink.send_touch_report(&rep) {
                                    send_failed = true;
                                    break;
                                }
                            }
                            if !send_failed && resampler.any_streaming(rx_us) {
                                if next_tick.is_none() {
                                    next_tick = Some(pll.next_tick_us(rx_us, 2_000, phase_us));
                                }
                            } else {
                                next_tick = None;
                            }
                        }
                        HidDatagram::Knob { buttons, wheel } => {
                            if knob_stop_and_wait {
                                if let Some(rep) = knob.feed(buttons, wheel) {
                                    // Snapshot knob ACK counter before queueing so a stale ACK
                                    // cannot prematurely complete this newly dispatched report.
                                    last_ack = sink.hid_ack_counter();
                                    if !sink.send_knob_report(&rep) {
                                        knob.on_send_failed();
                                    }
                                }
                            } else {
                                for rep in knob.feed_pipelined(buttons, wheel) {
                                    if !sink.send_knob_report(&rep) {
                                        knob.on_send_failed();
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }

                // Evaluate 60 Hz PWL-EMA tick when due
                let tick_now = mono_us();
                if let Some(t) = next_tick
                    && tick_now >= t
                {
                    let mut keep_ticking = true;
                    if let Some(rep) = resampler.tick(tick_now)
                        && !sink.send_touch_report(&rep)
                    {
                        keep_ticking = false;
                    }
                    if keep_ticking && resampler.any_streaming(tick_now) {
                        next_tick = Some(pll.next_tick_us(tick_now, 2_000, phase_us));
                    } else {
                        next_tick = None;
                    }
                }
            }

            if fs::symlink_metadata(&sock_path).is_ok_and(|m| m.file_type().is_socket()) {
                let _ = fs::remove_file(&sock_path);
            }
        })?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_t_mt_k_and_rejects_malformed_and_legacy() {
        assert_eq!(
            parse_hid_datagram("T 1 400 240"),
            Some(HidDatagram::Touch(vec![TouchContact {
                slot: 0,
                down: true,
                x: 400,
                y: 240
            }]))
        );
        assert_eq!(
            parse_hid_datagram("MT 2 0 1 300 240 1 1 500 240"),
            Some(HidDatagram::Touch(vec![
                TouchContact {
                    slot: 0,
                    down: true,
                    x: 300,
                    y: 240
                },
                TouchContact {
                    slot: 1,
                    down: true,
                    x: 500,
                    y: 240
                },
            ]))
        );
        assert_eq!(
            parse_hid_datagram("K 1 0 0 127 0 -2"),
            Some(HidDatagram::Knob {
                buttons: KnobButtons {
                    select: true,
                    home: false,
                    back: false,
                    dpad_x: 127,
                    dpad_y: 0,
                },
                wheel: -2,
            })
        );
        // Legacy control/gesture datagrams fail closed (control RPCs belong on control.sock).
        assert!(parse_hid_datagram("M keyframe").is_none());
        assert!(parse_hid_datagram("M take").is_none());
        assert!(parse_hid_datagram("M untake").is_none());
        assert!(parse_hid_datagram("G pinch").is_none());

        // Fail-closed bounds
        assert!(parse_hid_datagram("T 1 801 240").is_none());
        assert!(parse_hid_datagram("T 2 100 100").is_none());
        assert!(parse_hid_datagram("MT 5 0 1 1 1").is_none());
        assert!(parse_hid_datagram("T 1 100 100\x00").is_none());

        // Custom display bounds (e.g. 1280x720)
        assert_eq!(
            parse_hid_datagram_bounds("T 1 1280 720", 1280, 720),
            Some(HidDatagram::Touch(vec![TouchContact {
                slot: 0,
                down: true,
                x: 1280,
                y: 720,
            }]))
        );
        assert!(parse_hid_datagram_bounds("T 1 1281 720", 1280, 720).is_none());
    }

    #[test]
    fn unix_dgram_bind_refuses_symlinks_and_regular_files() {
        let dir = std::env::temp_dir().join(format!("cprx-hid-safe-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let reg = dir.join("regular.txt");
        fs::write(&reg, b"keep-me").unwrap();
        assert!(bind_unix_dgram_safe(&reg).is_err());
        assert_eq!(fs::read(&reg).unwrap(), b"keep-me");

        let link = dir.join("symlink.sock");
        std::os::unix::fs::symlink(&reg, &link).unwrap();
        assert!(bind_unix_dgram_safe(&link).is_err());
        assert_eq!(fs::read(&reg).unwrap(), b"keep-me");

        // Refuse to follow symlinked parent directory
        let real_target = dir.join("real_target");
        fs::create_dir_all(&real_target).unwrap();
        let sym_dir = dir.join("symlink_dir");
        std::os::unix::fs::symlink(&real_target, &sym_dir).unwrap();
        let through_symlink = sym_dir.join("hid.sock");
        assert!(bind_unix_dgram_safe(&through_symlink).is_err());
        assert!(!real_target.join("hid.sock").exists());

        // Fresh socket path succeeds with mode 0660 and allows safe re-bind over stale socket
        let sock_path = dir.join("hid.sock");
        let s1 = bind_unix_dgram_safe(&sock_path).unwrap();
        let mode = fs::symlink_metadata(&sock_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o660);
        drop(s1);
        let _s2 = bind_unix_dgram_safe(&sock_path).unwrap();

        let _ = fs::remove_dir_all(&dir);
    }

    struct MockHidState {
        accept_sends: AtomicBool,
        acks: std::sync::atomic::AtomicU32,
        reset: AtomicBool,
        touch_reports: std::sync::Mutex<Vec<Vec<u8>>>,
        knob_attempts: std::sync::Mutex<Vec<([u8; 4], bool)>>,
        parse_errors: std::sync::Mutex<Vec<Vec<u8>>>,
    }

    struct MockHidSink {
        state: Arc<MockHidState>,
        wake: Option<Arc<WakeNotifier>>,
        stop_and_wait: bool,
    }

    impl MockHidSink {
        fn new(accept: bool) -> (Self, Arc<MockHidState>) {
            Self::new_inner(accept, None, true)
        }

        fn new_with_wake(accept: bool, wake: Arc<WakeNotifier>) -> (Self, Arc<MockHidState>) {
            Self::new_inner(accept, Some(wake), true)
        }

        fn new_pipelined(accept: bool, wake: Arc<WakeNotifier>) -> (Self, Arc<MockHidState>) {
            Self::new_inner(accept, Some(wake), false)
        }

        fn new_inner(
            accept: bool,
            wake: Option<Arc<WakeNotifier>>,
            stop_and_wait: bool,
        ) -> (Self, Arc<MockHidState>) {
            let state = Arc::new(MockHidState {
                accept_sends: AtomicBool::new(accept),
                acks: std::sync::atomic::AtomicU32::new(0),
                reset: AtomicBool::new(false),
                touch_reports: std::sync::Mutex::new(Vec::new()),
                knob_attempts: std::sync::Mutex::new(Vec::new()),
                parse_errors: std::sync::Mutex::new(Vec::new()),
            });
            (
                Self {
                    state: Arc::clone(&state),
                    wake,
                    stop_and_wait,
                },
                state,
            )
        }
    }

    impl HidOutputSink for MockHidSink {
        fn send_touch_report(&self, report: &[u8]) -> bool {
            let ok = self.state.accept_sends.load(Ordering::Acquire);
            self.state
                .touch_reports
                .lock()
                .unwrap()
                .push(report.to_vec());
            ok
        }

        fn send_knob_report(&self, report: &[u8; 4]) -> bool {
            let ok = self.state.accept_sends.load(Ordering::Acquire);
            self.state.knob_attempts.lock().unwrap().push((*report, ok));
            ok
        }

        fn hid_ack_counter(&self) -> u32 {
            self.state.acks.load(Ordering::Acquire)
        }

        fn knob_stop_and_wait(&self) -> bool {
            self.stop_and_wait
        }

        fn take_session_reset(&self) -> bool {
            self.state.reset.swap(false, Ordering::AcqRel)
        }

        fn on_parse_error(&self, raw: &[u8]) {
            self.state.parse_errors.lock().unwrap().push(raw.to_vec());
        }

        fn wake_notifier(&self) -> Option<Arc<WakeNotifier>> {
            self.wake.clone()
        }
    }

    fn wait_for_len<T>(m: &std::sync::Mutex<Vec<T>>, target: usize) {
        for _ in 0..200 {
            if m.lock().unwrap().len() >= target {
                return;
            }
            thread::sleep(std::time::Duration::from_millis(5));
        }
    }

    #[test]
    fn failed_knob_send_never_wedges_coalescer_and_next_report_dispatches_immediately() {
        let dir = std::env::temp_dir().join(format!(
            "cprx-hid-unwedge-{}-{}",
            std::process::id(),
            mono_us()
        ));
        let sock_path = dir.join("hid.sock");
        let stop = Arc::new(AtomicBool::new(false));
        let (sink, st) = MockHidSink::new(false);

        spawn_hid_bridge(
            &sock_path,
            TouchResamplerConfig::default(),
            0,
            Arc::new(VideoFramePll::new()),
            sink,
            Arc::clone(&stop),
        )
        .unwrap();

        let client = UnixDatagram::unbound().unwrap();

        // 1) Send a K report while no session is active (`send_knob_report` returns `false`).
        client.send_to(b"K 0 0 0 0 0 1", &sock_path).unwrap();
        wait_for_len(&st.knob_attempts, 1);
        assert_eq!(
            *st.knob_attempts.lock().unwrap(),
            vec![([0, 0, 0, 1], false)]
        );

        // 2) Session comes alive WITHOUT any reset or ACK increment -> next K report MUST
        //    dispatch immediately (proving KnobCoalescer was NOT wedged in inflight=true!).
        st.accept_sends.store(true, Ordering::Release);
        client.send_to(b"K 0 0 0 0 0 2", &sock_path).unwrap();
        wait_for_len(&st.knob_attempts, 2);
        assert_eq!(
            *st.knob_attempts.lock().unwrap(),
            vec![([0, 0, 0, 1], false), ([0, 0, 0, 2], true)]
        );

        stop.store(true, Ordering::SeqCst);
        thread::sleep(std::time::Duration::from_millis(30));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rapid_knob_spin_and_select_drains_cleanly_via_hid_ack_counter() {
        let dir = std::env::temp_dir().join(format!(
            "cprx-hid-spin-{}-{}",
            std::process::id(),
            mono_us()
        ));
        let sock_path = dir.join("hid.sock");
        let stop = Arc::new(AtomicBool::new(false));
        let (sink, st) = MockHidSink::new(true);

        spawn_hid_bridge(
            &sock_path,
            TouchResamplerConfig::default(),
            0,
            Arc::new(VideoFramePll::new()),
            sink,
            Arc::clone(&stop),
        )
        .unwrap();

        let client = UnixDatagram::unbound().unwrap();

        // First detent dispatches immediately; subsequent 3 detents + Select coalesce while inflight.
        client.send_to(b"K 0 0 0 0 0 1", &sock_path).unwrap();
        wait_for_len(&st.knob_attempts, 1);
        client.send_to(b"K 0 0 0 0 0 1", &sock_path).unwrap();
        client.send_to(b"K 0 0 0 0 0 1", &sock_path).unwrap();
        client.send_to(b"K 0 0 0 0 0 1", &sock_path).unwrap();
        client.send_to(b"K 1 0 0 0 0 0", &sock_path).unwrap();
        // Give the bridge thread a brief slice to ingest all 4 queued datagrams before ACK #1.
        thread::sleep(std::time::Duration::from_millis(10));
        assert_eq!(st.knob_attempts.lock().unwrap().len(), 1);

        // ACK #1 -> MUST flush coalesced +3 wheel with neutral buttons BEFORE Select!
        st.acks.fetch_add(1, Ordering::AcqRel);
        wait_for_len(&st.knob_attempts, 2);

        // ACK #2 -> THEN emit Select press with wheel=0!
        st.acks.fetch_add(1, Ordering::AcqRel);
        wait_for_len(&st.knob_attempts, 3);

        // ACK #3 -> idle (no spurious extra reports)
        st.acks.fetch_add(1, Ordering::AcqRel);
        thread::sleep(std::time::Duration::from_millis(15));

        assert_eq!(
            *st.knob_attempts.lock().unwrap(),
            vec![
                ([0, 0, 0, 1], true),
                ([0, 0, 0, 3], true),
                ([1, 0, 0, 0], true),
            ]
        );

        stop.store(true, Ordering::SeqCst);
        thread::sleep(std::time::Duration::from_millis(30));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn malformed_hid_datagrams_invoke_parse_error_hook() {
        let dir =
            std::env::temp_dir().join(format!("cprx-hid-bad-{}-{}", std::process::id(), mono_us()));
        let sock_path = dir.join("hid.sock");
        let stop = Arc::new(AtomicBool::new(false));
        let (sink, st) = MockHidSink::new(true);

        spawn_hid_bridge(
            &sock_path,
            TouchResamplerConfig::default(),
            0,
            Arc::new(VideoFramePll::new()),
            sink,
            Arc::clone(&stop),
        )
        .unwrap();

        let client = UnixDatagram::unbound().unwrap();
        let bad_payloads: &[&[u8]] =
            &[b"M keyframe", b"T 1 999 240", &[0xff, 0xfe, 0x00], b"K 1 0"];
        for payload in bad_payloads {
            client.send_to(payload, &sock_path).unwrap();
        }
        wait_for_len(&st.parse_errors, bad_payloads.len());

        // Subsequent valid K report still dispatches cleanly.
        client.send_to(b"K 0 0 0 0 0 -1", &sock_path).unwrap();
        wait_for_len(&st.knob_attempts, 1);

        let recorded = st.parse_errors.lock().unwrap().clone();
        assert_eq!(recorded.len(), bad_payloads.len());
        for (got, want) in recorded.iter().zip(bad_payloads.iter()) {
            assert_eq!(got.as_slice(), *want);
        }
        assert_eq!(
            *st.knob_attempts.lock().unwrap(),
            vec![([0, 0, 0, (-1i8) as u8], true)]
        );

        stop.store(true, Ordering::SeqCst);
        thread::sleep(std::time::Duration::from_millis(30));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn event_driven_wake_notifier_drains_knob_acks_and_reset_without_polling() {
        let dir = std::env::temp_dir().join(format!(
            "cprx-hid-wake-{}-{}",
            std::process::id(),
            mono_us()
        ));
        let sock_path = dir.join("hid.sock");
        let stop = Arc::new(AtomicBool::new(false));
        let wake = Arc::new(WakeNotifier::new().expect("create WakeNotifier"));
        let (sink, st) = MockHidSink::new_with_wake(true, Arc::clone(&wake));

        spawn_hid_bridge(
            &sock_path,
            TouchResamplerConfig::default(),
            0,
            Arc::new(VideoFramePll::new()),
            sink,
            Arc::clone(&stop),
        )
        .unwrap();

        let client = UnixDatagram::unbound().unwrap();

        // Dispatch 1st detent (now inflight), queue 2nd detent while inflight.
        client.send_to(b"K 0 0 0 0 0 1", &sock_path).unwrap();
        wait_for_len(&st.knob_attempts, 1);
        client.send_to(b"K 0 0 0 0 0 2", &sock_path).unwrap();
        thread::sleep(std::time::Duration::from_millis(10));
        assert_eq!(st.knob_attempts.lock().unwrap().len(), 1);

        // With WakeNotifier attached, poll timeout is 500 ms inflight — signaling wake MUST flush
        // the queued +2 detent well under 150 ms (proving eventfd/pipe wakeup, not polling).
        let t0 = std::time::Instant::now();
        st.acks.fetch_add(1, Ordering::Release);
        wake.signal();
        wait_for_len(&st.knob_attempts, 2);
        let ack_wake_ms = t0.elapsed().as_millis();
        assert!(
            ack_wake_ms < 150,
            "expected event-driven ACK wake < 150 ms (timeout=500 ms), got {ack_wake_ms} ms"
        );
        assert_eq!(
            *st.knob_attempts.lock().unwrap(),
            vec![([0, 0, 0, 1], true), ([0, 0, 0, 2], true)]
        );

        // Session reset signaled via wake clears inflight immediately even without another ACK.
        st.reset.store(true, Ordering::Release);
        wake.signal();
        thread::sleep(std::time::Duration::from_millis(15));
        client.send_to(b"K 0 0 0 0 0 -1", &sock_path).unwrap();
        wait_for_len(&st.knob_attempts, 3);
        assert_eq!(st.knob_attempts.lock().unwrap()[2], ([0, 0, 0, 0xff], true));

        // Shutdown via wake removes the socket well under the 1000 ms idle safety-net timeout.
        let t_stop = std::time::Instant::now();
        stop.store(true, Ordering::SeqCst);
        wake.signal();
        for _ in 0..40 {
            if !sock_path.exists() {
                break;
            }
            thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(
            !sock_path.exists() && t_stop.elapsed().as_millis() < 250,
            "hid_bridge did not exit promptly on wake-signaled shutdown"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hid_bridge_flushes_pre_up_move_before_up_on_crisp_touch_flick() {
        let dir = std::env::temp_dir().join(format!(
            "cprx-hid-flick-{}-{}",
            std::process::id(),
            mono_us()
        ));
        let sock_path = dir.join("hid.sock");
        let stop = Arc::new(AtomicBool::new(false));
        let wake = Arc::new(WakeNotifier::new().expect("create WakeNotifier"));
        let (sink, st) = MockHidSink::new_with_wake(true, Arc::clone(&wake));

        spawn_hid_bridge(
            &sock_path,
            TouchResamplerConfig::default(),
            0,
            Arc::new(VideoFramePll::new()),
            sink,
            Arc::clone(&stop),
        )
        .unwrap();

        let client = UnixDatagram::unbound().unwrap();
        // Send a crisp 40 ms flick at ~100 Hz with a final zero-delta LVDS Up.
        for (idx, msg) in [
            "T 1 100 240",
            "T 1 140 240",
            "T 1 190 240",
            "T 1 250 240",
            "T 0 250 240",
        ]
        .iter()
        .enumerate()
        {
            if idx > 0 {
                thread::sleep(std::time::Duration::from_millis(10));
            }
            client.send_to(msg.as_bytes(), &sock_path).unwrap();
        }

        // Wait until the final Up report (slot 0 tip_switch == 0) is recorded.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            if st
                .touch_reports
                .lock()
                .unwrap()
                .last()
                .is_some_and(|r| r.len() == 24 && r[1] == 0)
            {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for Up touch report"
            );
            thread::sleep(std::time::Duration::from_millis(5));
        }

        let reports = st.touch_reports.lock().unwrap().clone();
        assert!(
            reports.len() >= 4,
            "expected Down + FirstMove + pre-Up Move + Up, got {} reports",
            reports.len()
        );
        let decode0 = |r: &[u8]| {
            (
                r[1] != 0,
                u16::from_le_bytes([r[2], r[3]]),
                u16::from_le_bytes([r[4], r[5]]),
            )
        };
        let up = decode0(&reports[reports.len() - 1]);
        let last_move = decode0(&reports[reports.len() - 2]);
        assert!(!up.0, "final report must be Up (touch=0)");
        assert!(last_move.0, "penultimate report must be Move (touch=1)");
        assert_eq!(
            last_move.1, up.1,
            "pre-Up Move and Up must share the same release X coordinate"
        );
        assert!(
            last_move.1 > 140,
            "final Move before Up must advance beyond FirstMove (140), got {}",
            last_move.1
        );

        stop.store(true, Ordering::SeqCst);
        wake.signal();
        thread::sleep(std::time::Duration::from_millis(25));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pipelined_knob_mode_streams_discrete_detents_without_ack_wait_and_drops_noop() {
        let dir = std::env::temp_dir().join(format!(
            "cprx-hid-pipe-{}-{}",
            std::process::id(),
            mono_us()
        ));
        let sock_path = dir.join("hid.sock");
        let stop = Arc::new(AtomicBool::new(false));
        let wake = Arc::new(WakeNotifier::new().expect("create WakeNotifier"));
        let (sink, st) = MockHidSink::new_pipelined(true, Arc::clone(&wake));

        spawn_hid_bridge(
            &sock_path,
            TouchResamplerConfig::default(),
            0,
            Arc::new(VideoFramePll::new()),
            sink,
            Arc::clone(&stop),
        )
        .unwrap();

        let client = UnixDatagram::unbound().unwrap();
        // Neutral no-op -> dropped; wheel=+3 -> 3 discrete +1 ticks; Select down -> [1,0,0,0];
        // Select release -> [0,0,0,0]; trailing neutral no-op -> dropped. ZERO ACKs bumped!
        for msg in [
            "K 0 0 0 0 0 0",
            "K 0 0 0 0 0 3",
            "K 1 0 0 0 0 0",
            "K 0 0 0 0 0 0",
            "K 0 0 0 0 0 0",
        ] {
            client.send_to(msg.as_bytes(), &sock_path).unwrap();
        }

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        loop {
            if st.knob_attempts.lock().unwrap().len() >= 5 {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for pipelined discrete knob reports"
            );
            thread::sleep(std::time::Duration::from_millis(5));
        }
        // Small settle window to confirm trailing no-op did NOT emit a 6th report.
        thread::sleep(std::time::Duration::from_millis(20));

        let sent: Vec<[u8; 4]> = st
            .knob_attempts
            .lock()
            .unwrap()
            .iter()
            .map(|(r, ok)| {
                assert!(*ok);
                *r
            })
            .collect();
        assert_eq!(
            sent,
            vec![
                [0, 0, 0, 1],
                [0, 0, 0, 1],
                [0, 0, 0, 1],
                [1, 0, 0, 0],
                [0, 0, 0, 0],
            ]
        );
        assert_eq!(st.acks.load(Ordering::Acquire), 0);

        stop.store(true, Ordering::SeqCst);
        wake.signal();
        thread::sleep(std::time::Duration::from_millis(25));
        let _ = fs::remove_dir_all(&dir);
    }
}
