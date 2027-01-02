// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::descriptors::HID_MEDIA_UUID;
use crate::pulse::{HidPulseQueue, HidPulseSpec, HidPulseStep};
use crate::touch::TouchConfig;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

#[test]
fn parses_valid_t_mt_k_and_rejects_malformed_and_legacy() {
    assert_eq!(
        parse_hid_datagram("T 1 400 240"),
        Some(HidDatagram::Touch(TouchContacts::from_slice(&[
            TouchContact {
                slot: 0,
                down: true,
                x: 400,
                y: 240
            }
        ])))
    );
    assert_eq!(
        parse_hid_datagram("MT 2 0 1 300 240 1 1 500 240"),
        Some(HidDatagram::Touch(TouchContacts::from_slice(&[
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
        ])))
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
    assert!(parse_hid_datagram("M keyframe").is_none());
    assert!(parse_hid_datagram("M take").is_none());
    assert!(parse_hid_datagram("M untake").is_none());
    assert!(parse_hid_datagram("G pinch").is_none());

    assert!(parse_hid_datagram("T 1 801 240").is_none());
    assert!(parse_hid_datagram("T 2 100 100").is_none());
    assert!(parse_hid_datagram("MT 5 0 1 1 1").is_none());
    assert!(parse_hid_datagram("T 1 100 100\x00").is_none());

    assert_eq!(
        parse_hid_datagram_bounds("T 1 1280 720", 1280, 720),
        Some(HidDatagram::Touch(TouchContacts::from_slice(&[
            TouchContact {
                slot: 0,
                down: true,
                x: 1280,
                y: 720,
            }
        ])))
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

    let real_target = dir.join("real_target");
    fs::create_dir_all(&real_target).unwrap();
    let sym_dir = dir.join("symlink_dir");
    std::os::unix::fs::symlink(&real_target, &sym_dir).unwrap();
    let through_symlink = sym_dir.join("hid.sock");
    assert!(bind_unix_dgram_safe(&through_symlink).is_err());
    assert!(!real_target.join("hid.sock").exists());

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
    reset: AtomicBool,
    touch_reports: std::sync::Mutex<Vec<Vec<u8>>>,
    knob_attempts: std::sync::Mutex<Vec<([u8; 4], bool)>>,
    pulse_steps: std::sync::Mutex<Vec<(HidPulseStep, &'static str, &'static str)>>,
    parse_errors: std::sync::Mutex<Vec<Vec<u8>>>,
}

struct MockHidSink {
    state: Arc<MockHidState>,
    wake: Option<Arc<WakeNotifier>>,
}

impl MockHidSink {
    fn new(accept: bool, wake: Option<Arc<WakeNotifier>>) -> (Self, Arc<MockHidState>) {
        let state = Arc::new(MockHidState {
            accept_sends: AtomicBool::new(accept),
            reset: AtomicBool::new(false),
            touch_reports: std::sync::Mutex::new(Vec::new()),
            knob_attempts: std::sync::Mutex::new(Vec::new()),
            pulse_steps: std::sync::Mutex::new(Vec::new()),
            parse_errors: std::sync::Mutex::new(Vec::new()),
        });
        (
            Self {
                state: Arc::clone(&state),
                wake,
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

    fn send_pulse_step(
        &self,
        step: &HidPulseStep,
        label: &'static str,
        edge: &'static str,
    ) -> bool {
        let ok = self.state.accept_sends.load(Ordering::Acquire);
        self.state
            .pulse_steps
            .lock()
            .unwrap()
            .push((step.clone(), label, edge));
        ok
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
    for _ in 0..400 {
        if m.lock().unwrap().len() >= target {
            return;
        }
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn failed_knob_send_resets_state_and_next_report_dispatches_immediately() {
    let dir = std::env::temp_dir().join(format!(
        "cprx-hid-unwedge-{}-{}",
        std::process::id(),
        mono_us()
    ));
    let sock_path = dir.join("hid.sock");
    let stop = Arc::new(AtomicBool::new(false));
    let wake = Arc::new(WakeNotifier::new().unwrap());
    let pulses = Arc::new(HidPulseQueue::new(Some(Arc::clone(&wake))));
    let (sink, st) = MockHidSink::new(false, Some(Arc::clone(&wake)));

    let handle = spawn_hid_bridge(
        &sock_path,
        TouchConfig::default(),
        pulses,
        sink,
        Arc::clone(&stop),
    )
    .unwrap();

    let client = UnixDatagram::unbound().unwrap();
    client.send_to(b"K 1 0 0 0 0 0", &sock_path).unwrap();
    wait_for_len(&st.knob_attempts, 1);
    assert_eq!(
        *st.knob_attempts.lock().unwrap(),
        vec![([1, 0, 0, 0], false)]
    );

    // Session comes alive -> same Select press re-emits immediately (was not swallowed as duplicate).
    st.accept_sends.store(true, Ordering::Release);
    client.send_to(b"K 1 0 0 0 0 0", &sock_path).unwrap();
    wait_for_len(&st.knob_attempts, 2);
    assert_eq!(
        *st.knob_attempts.lock().unwrap(),
        vec![([1, 0, 0, 0], false), ([1, 0, 0, 0], true)]
    );

    stop.store(true, Ordering::SeqCst);
    wake.signal();
    handle.join().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn malformed_hid_datagrams_invoke_parse_error_hook() {
    let dir =
        std::env::temp_dir().join(format!("cprx-hid-bad-{}-{}", std::process::id(), mono_us()));
    let sock_path = dir.join("hid.sock");
    let stop = Arc::new(AtomicBool::new(false));
    let wake = Arc::new(WakeNotifier::new().unwrap());
    let pulses = Arc::new(HidPulseQueue::new(Some(Arc::clone(&wake))));
    let (sink, st) = MockHidSink::new(true, Some(Arc::clone(&wake)));

    let handle = spawn_hid_bridge(
        &sock_path,
        TouchConfig::default(),
        pulses,
        sink,
        Arc::clone(&stop),
    )
    .unwrap();

    let client = UnixDatagram::unbound().unwrap();
    let bad_payloads: &[&[u8]] = &[b"M keyframe", b"T 1 999 240", &[0xff, 0xfe, 0x00], b"K 1 0"];
    for payload in bad_payloads {
        client.send_to(payload, &sock_path).unwrap();
    }
    wait_for_len(&st.parse_errors, bad_payloads.len());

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
    wake.signal();
    handle.join().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hid_bridge_flushes_pre_up_move_before_up_on_touch_flick() {
    let dir = std::env::temp_dir().join(format!(
        "cprx-hid-flick-{}-{}",
        std::process::id(),
        mono_us()
    ));
    let sock_path = dir.join("hid.sock");
    let stop = Arc::new(AtomicBool::new(false));
    let wake = Arc::new(WakeNotifier::new().unwrap());
    let pulses = Arc::new(HidPulseQueue::new(Some(Arc::clone(&wake))));
    let (sink, st) = MockHidSink::new(true, Some(Arc::clone(&wake)));

    let handle = spawn_hid_bridge(
        &sock_path,
        TouchConfig {
            coalesce_drags: false,
            ..Default::default()
        },
        pulses,
        sink,
        Arc::clone(&stop),
    )
    .unwrap();

    let client = UnixDatagram::unbound().unwrap();
    // Final Up advances X from 190 -> 250 -> must flush a pre-Up Move at 250 before Up!
    for msg in ["T 1 100 240", "T 1 140 240", "T 1 190 240", "T 0 250 240"] {
        client.send_to(msg.as_bytes(), &sock_path).unwrap();
    }

    wait_for_len(&st.touch_reports, 5);
    let reports = st.touch_reports.lock().unwrap().clone();
    assert_eq!(reports.len(), 5);
    let decode0 = |r: &[u8]| {
        (
            r[1] != 0,
            u16::from_le_bytes([r[2], r[3]]),
            u16::from_le_bytes([r[4], r[5]]),
        )
    };
    assert_eq!(decode0(&reports[0]), (true, 100, 240));
    assert_eq!(decode0(&reports[1]), (true, 140, 240));
    assert_eq!(decode0(&reports[2]), (true, 190, 240));
    assert_eq!(decode0(&reports[3]), (true, 250, 240));
    assert_eq!(decode0(&reports[4]), (false, 250, 240));

    stop.store(true, Ordering::SeqCst);
    wake.signal();
    handle.join().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn knob_bridge_forwards_signed_wheel_delta_before_buttons_and_drops_noop() {
    let dir = std::env::temp_dir().join(format!(
        "cprx-hid-pipe-{}-{}",
        std::process::id(),
        mono_us()
    ));
    let sock_path = dir.join("hid.sock");
    let stop = Arc::new(AtomicBool::new(false));
    let wake = Arc::new(WakeNotifier::new().unwrap());
    let pulses = Arc::new(HidPulseQueue::new(Some(Arc::clone(&wake))));
    let (sink, st) = MockHidSink::new(true, Some(Arc::clone(&wake)));

    let handle = spawn_hid_bridge(
        &sock_path,
        TouchConfig::default(),
        pulses,
        sink,
        Arc::clone(&stop),
    )
    .unwrap();

    let client = UnixDatagram::unbound().unwrap();
    for msg in [
        "K 0 0 0 0 0 0",
        "K 0 0 0 0 0 3",
        "K 1 0 0 0 0 0",
        "K 0 0 0 0 0 0",
        "K 0 0 0 0 0 0",
    ] {
        client.send_to(msg.as_bytes(), &sock_path).unwrap();
    }

    wait_for_len(&st.knob_attempts, 3);
    thread::sleep(Duration::from_millis(20));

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
    assert_eq!(sent, vec![[0, 0, 0, 3], [1, 0, 0, 0], [0, 0, 0, 0]]);

    stop.store(true, Ordering::SeqCst);
    wake.signal();
    handle.join().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pulse_queue_serializes_double_tap_and_wakes_immediately_on_shutdown() {
    let dir = std::env::temp_dir().join(format!(
        "cprx-hid-pulse-{}-{}",
        std::process::id(),
        mono_us()
    ));
    let sock_path = dir.join("hid.sock");
    let stop = Arc::new(AtomicBool::new(false));
    let wake = Arc::new(WakeNotifier::new().unwrap());
    let pulses = Arc::new(HidPulseQueue::new(Some(Arc::clone(&wake))));
    let (sink, st) = MockHidSink::new(true, Some(Arc::clone(&wake)));

    let handle = spawn_hid_bridge(
        &sock_path,
        TouchConfig::default(),
        Arc::clone(&pulses),
        sink,
        Arc::clone(&stop),
    )
    .unwrap();

    // Enqueue two rapid synthetic pulses back-to-back.
    assert!(pulses.enqueue(HidPulseSpec {
        label: "nextTrackPulse",
        down: HidPulseStep::Report {
            uuid: HID_MEDIA_UUID,
            payload: vec![0x04],
        },
        up: HidPulseStep::Report {
            uuid: HID_MEDIA_UUID,
            payload: vec![0x00],
        },
        hold_duration: Duration::from_millis(20),
        gap_duration: Duration::from_millis(15),
    }));
    assert!(pulses.enqueue(HidPulseSpec {
        label: "prevTrackPulse",
        down: HidPulseStep::Report {
            uuid: HID_MEDIA_UUID,
            payload: vec![0x05],
        },
        up: HidPulseStep::Report {
            uuid: HID_MEDIA_UUID,
            payload: vec![0x00],
        },
        hold_duration: Duration::from_millis(20),
        gap_duration: Duration::from_millis(15),
    }));

    wait_for_len(&st.pulse_steps, 4);
    let steps = st.pulse_steps.lock().unwrap().clone();
    assert_eq!(
        steps,
        vec![
            (
                HidPulseStep::Report {
                    uuid: HID_MEDIA_UUID,
                    payload: vec![0x04],
                },
                "nextTrackPulse",
                "down"
            ),
            (
                HidPulseStep::Report {
                    uuid: HID_MEDIA_UUID,
                    payload: vec![0x00],
                },
                "nextTrackPulse",
                "up"
            ),
            (
                HidPulseStep::Report {
                    uuid: HID_MEDIA_UUID,
                    payload: vec![0x05],
                },
                "prevTrackPulse",
                "down"
            ),
            (
                HidPulseStep::Report {
                    uuid: HID_MEDIA_UUID,
                    payload: vec![0x00],
                },
                "prevTrackPulse",
                "up"
            ),
        ]
    );

    // Shutdown via wake exits well under the 1000 ms idle safety-net timeout and unlinks socket.
    let t_stop = Instant::now();
    stop.store(true, Ordering::SeqCst);
    wake.signal();
    handle.join().unwrap();
    assert!(
        !sock_path.exists() && t_stop.elapsed() < Duration::from_millis(250),
        "hid_bridge did not exit promptly on wake-signaled shutdown: {:?}",
        t_stop.elapsed()
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn session_reset_preserves_post_reset_pulse_and_resets_local_knob_state() {
    let dir =
        std::env::temp_dir().join(format!("cprx-hid-rst-{}-{}", std::process::id(), mono_us()));
    let sock_path = dir.join("hid.sock");
    let stop = Arc::new(AtomicBool::new(false));
    let wake = Arc::new(WakeNotifier::new().unwrap());
    let pulses = Arc::new(HidPulseQueue::new(Some(Arc::clone(&wake))));
    let (sink, st) = MockHidSink::new(true, Some(Arc::clone(&wake)));

    let handle = spawn_hid_bridge(
        &sock_path,
        TouchConfig::default(),
        Arc::clone(&pulses),
        sink,
        Arc::clone(&stop),
    )
    .unwrap();

    // Latch worker-local knob state (select=true) so we can confirm take_session_reset() clears it.
    let client = UnixDatagram::unbound().unwrap();
    client.send_to(b"K 1 0 0 0 0 0", &sock_path).unwrap();
    wait_for_len(&st.knob_attempts, 1);

    // Session #1 pulse enters Holding (long 500 ms hold so worker parks in poll_wait).
    assert!(pulses.enqueue(HidPulseSpec {
        label: "s1Pulse",
        down: HidPulseStep::Report {
            uuid: HID_MEDIA_UUID,
            payload: vec![0x04],
        },
        up: HidPulseStep::Report {
            uuid: HID_MEDIA_UUID,
            payload: vec![0x00],
        },
        hold_duration: Duration::from_millis(500),
        gap_duration: Duration::from_millis(15),
    }));
    wait_for_len(&st.pulse_steps, 1);
    for _ in 0..200 {
        if pulses.next_deadline(Instant::now()).is_some() {
            break;
        }
        thread::sleep(Duration::from_millis(1));
    }
    assert!(pulses.next_deadline(Instant::now()).is_some());
    thread::sleep(Duration::from_millis(15));

    // Exact session boundary + immediate Session #2 pulse race:
    // 1. Caller resets `HidPulseQueue` synchronously (cancels s1Pulse immediately).
    // 2. Caller flags `session_reset` for worker-local touch/knob state.
    // 3. Before the worker wakes to consume `take_session_reset()`, Session #2 enqueues a pulse.
    pulses.reset();
    st.reset.store(true, Ordering::Release);
    assert!(pulses.enqueue(HidPulseSpec {
        label: "s2Pulse",
        down: HidPulseStep::Report {
            uuid: HID_MEDIA_UUID,
            payload: vec![0x05],
        },
        up: HidPulseStep::Report {
            uuid: HID_MEDIA_UUID,
            payload: vec![0x00],
        },
        hold_duration: Duration::from_millis(20),
        gap_duration: Duration::from_millis(15),
    }));

    // Worker wakes, consumes `take_session_reset()`, preserves s2Pulse, and fires down + up.
    wait_for_len(&st.pulse_steps, 3);
    assert!(
        !st.reset.load(Ordering::Acquire),
        "worker must consume session_reset flag"
    );

    // Duplicate select=true datagram must re-emit immediately because worker-local knob was reset.
    client.send_to(b"K 1 0 0 0 0 0", &sock_path).unwrap();
    wait_for_len(&st.knob_attempts, 2);

    let steps = st.pulse_steps.lock().unwrap().clone();
    assert_eq!(
        steps,
        vec![
            (
                HidPulseStep::Report {
                    uuid: HID_MEDIA_UUID,
                    payload: vec![0x04],
                },
                "s1Pulse",
                "down"
            ),
            (
                HidPulseStep::Report {
                    uuid: HID_MEDIA_UUID,
                    payload: vec![0x05],
                },
                "s2Pulse",
                "down"
            ),
            (
                HidPulseStep::Report {
                    uuid: HID_MEDIA_UUID,
                    payload: vec![0x00],
                },
                "s2Pulse",
                "up"
            ),
        ]
    );

    stop.store(true, Ordering::SeqCst);
    wake.signal();
    handle.join().unwrap();
    let _ = fs::remove_dir_all(&dir);
}

type CapturedTouchReports = Arc<std::sync::Mutex<Vec<(Vec<u8>, bool)>>>;

struct GatedTouchSink {
    reports: CapturedTouchReports,
    gate: Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    entered: Arc<(std::sync::Mutex<usize>, std::sync::Condvar)>,
    wake: Arc<WakeNotifier>,
}

impl HidOutputSink for GatedTouchSink {
    fn send_touch_report(&self, report: &[u8]) -> bool {
        self.reports.lock().unwrap().push((report.to_vec(), false));
        true
    }
    fn send_touch_report_ex(&self, report: &TouchReport) -> bool {
        self.reports
            .lock()
            .unwrap()
            .push((report.as_bytes().to_vec(), report.is_coalesceable_drag()));
        let mut count = self.entered.0.lock().unwrap();
        *count += 1;
        self.entered.1.notify_all();
        drop(count);
        let mut hold = self.gate.0.lock().unwrap();
        while *hold {
            hold = self.gate.1.wait(hold).unwrap();
        }
        true
    }
    fn send_knob_report(&self, _report: &[u8; 4]) -> bool {
        true
    }
    fn take_session_reset(&self) -> bool {
        false
    }
    fn wake_notifier(&self) -> Option<Arc<WakeNotifier>> {
        Some(Arc::clone(&self.wake))
    }
}

#[test]
fn hid_bridge_coalesces_burst_mid_drags_and_preserves_edges_and_pre_up() {
    let dir = std::env::temp_dir().join(format!(
        "cprx-hid-coal-{}-{}",
        std::process::id(),
        mono_us()
    ));
    let sock_path = dir.join("hid.sock");
    let stop = Arc::new(AtomicBool::new(false));
    let wake = Arc::new(WakeNotifier::new().unwrap());
    let pulses = Arc::new(HidPulseQueue::new(Some(Arc::clone(&wake))));
    let reports = Arc::new(std::sync::Mutex::new(Vec::new()));
    let gate = Arc::new((std::sync::Mutex::new(true), std::sync::Condvar::new()));
    let entered = Arc::new((std::sync::Mutex::new(0usize), std::sync::Condvar::new()));
    let sink = GatedTouchSink {
        reports: Arc::clone(&reports),
        gate: Arc::clone(&gate),
        entered: Arc::clone(&entered),
        wake: Arc::clone(&wake),
    };

    let handle = spawn_hid_bridge(
        &sock_path,
        TouchConfig::default(),
        pulses,
        sink,
        Arc::clone(&stop),
    )
    .unwrap();
    let client = UnixDatagram::unbound().unwrap();

    // 1) Hold worker inside Down(100), queue 3 mid-drag moves + Up(same coord 180), then release:
    //    drain_datagrams must coalesce drags 120/140 into 180 and flush Drag(180) before Up(180).
    client.send_to(b"T 1 100 240", &sock_path).unwrap();
    let mut c = entered.0.lock().unwrap();
    while *c < 1 {
        c = entered.1.wait(c).unwrap();
    }
    drop(c);
    for msg in ["T 1 120 240", "T 1 140 240", "T 1 180 240", "T 0 180 240"] {
        client.send_to(msg.as_bytes(), &sock_path).unwrap();
    }
    *gate.0.lock().unwrap() = false;
    gate.1.notify_all();
    wait_for_len(&reports, 3);

    // 2) Hold worker inside next Down(100), queue 2 drags + Up(new coord 250 -> pre_up_move):
    //    pre_up_move(250) supersedes buffered drags and dispatches right before Up(250).
    *gate.0.lock().unwrap() = true;
    client.send_to(b"T 1 100 240", &sock_path).unwrap();
    let mut c2 = entered.0.lock().unwrap();
    while *c2 < 4 {
        c2 = entered.1.wait(c2).unwrap();
    }
    drop(c2);
    for msg in ["T 1 140 240", "T 1 190 240", "T 0 250 240"] {
        client.send_to(msg.as_bytes(), &sock_path).unwrap();
    }
    *gate.0.lock().unwrap() = false;
    gate.1.notify_all();
    wait_for_len(&reports, 6);

    let got = reports.lock().unwrap().clone();
    let decode = |(r, is_drag): &(Vec<u8>, bool)| {
        (
            r[1] != 0,
            u16::from_le_bytes([r[2], r[3]]),
            u16::from_le_bytes([r[4], r[5]]),
            *is_drag,
        )
    };
    assert_eq!(got.len(), 6);
    assert_eq!(decode(&got[0]), (true, 100, 240, false));
    assert_eq!(decode(&got[1]), (true, 180, 240, true));
    assert_eq!(decode(&got[2]), (false, 180, 240, false));
    assert_eq!(decode(&got[3]), (true, 100, 240, false));
    assert_eq!(decode(&got[4]), (true, 250, 240, false));
    assert_eq!(decode(&got[5]), (false, 250, 240, false));

    stop.store(true, Ordering::SeqCst);
    wake.signal();
    handle.join().unwrap();
    let _ = fs::remove_dir_all(&dir);
}
