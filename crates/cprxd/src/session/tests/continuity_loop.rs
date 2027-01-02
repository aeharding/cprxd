// SPDX-License-Identifier: GPL-3.0-or-later
//! Integration tests for `cprx-control`'s event-driven `poll(2)` loop, session timers, and
//! clean shutdown `RadioPriority` flushing.

use super::make_test_state;
use crate::ipc::ContinuityEvent;
use crate::session::{CoexEnterOutcome, SharedRuntimeState, spawn_continuity_loop};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

fn connect_test_control_client(sock: &std::path::Path) -> UnixStream {
    let deadline = Instant::now() + Duration::from_secs(1);
    let client = loop {
        match UnixStream::connect(sock) {
            Ok(s) => break s,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
                ) && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(2));
            }
            Err(e) => panic!("failed to connect to control.sock: {e}"),
        }
    };
    client
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    client
}

fn read_all_lines_until_eof(reader: &mut BufReader<UnixStream>) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => lines.push(line.clone()),
        }
    }
    lines
}

fn spawn_test_control_loop(
    tag: &str,
) -> (
    PathBuf,
    Arc<SharedRuntimeState>,
    Arc<AtomicBool>,
    thread::JoinHandle<()>,
    BufReader<UnixStream>,
) {
    let (dir, st, stop) = make_test_state(tag);
    let ctl_handle = spawn_continuity_loop(Arc::clone(&st), Arc::clone(&stop))
        .expect("cprx-control thread must spawn");
    let client = connect_test_control_client(&st.cfg.control_sock);
    let mut reader = BufReader::new(client);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap(); // Hello
    line.clear();
    reader.read_line(&mut line).unwrap(); // Initial RadioPriority(false)
    (dir, st, stop, ctl_handle, reader)
}

#[test]
fn continuity_loop_wakes_immediately_on_eventfd_for_commands_and_events() {
    let (dir, st, stop) = make_test_state("poll");
    let ctl_handle = spawn_continuity_loop(Arc::clone(&st), Arc::clone(&stop))
        .expect("cprx-control thread must spawn");
    for _ in 0..40 {
        if st.cfg.control_sock.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(st.cfg.control_sock.exists(), "control.sock must be bound");

    // 1) Connect -> listener fd wakes poll(2) immediately and sends Hello + RadioPriority (< 200 ms)
    let t_conn = Instant::now();
    let mut client = connect_test_control_client(&st.cfg.control_sock);
    let mut reader = BufReader::new(client.try_clone().unwrap());

    let mut line1 = String::new();
    let mut line2 = String::new();
    reader.read_line(&mut line1).unwrap();
    reader.read_line(&mut line2).unwrap();
    let conn_ms = t_conn.elapsed().as_millis();
    assert!(line1.contains(r#""type":"hello""#), "line1={line1}");
    assert!(
        line2.contains(r#""type":"radio_priority""#),
        "line2={line2}"
    );
    assert!(
        conn_ms < 200,
        "expected immediate poll accept < 200 ms (safety timeout=500 ms), got {conn_ms} ms"
    );

    // 2) Send SetNightMode -> client fd wakes poll(2) immediately and returns NightModeAck (< 200 ms)
    let t_cmd = Instant::now();
    client
        .write_all(
            b"{\"v\":1,\"ts_ms\":1,\"cmd\":{\"type\":\"set_night_mode\",\"enabled\":true}}\n",
        )
        .unwrap();
    let mut ack_line = String::new();
    reader.read_line(&mut ack_line).unwrap();
    let cmd_ms = t_cmd.elapsed().as_millis();
    assert!(
        ack_line.contains(r#""type":"night_mode_ack""#) && ack_line.contains(r#""enabled":true"#),
        "ack_line={ack_line}"
    );
    assert!(
        cmd_ms < 200,
        "expected immediate poll command dispatch < 200 ms, got {cmd_ms} ms"
    );

    // 3) Push outbound event from another thread -> WakeNotifier wakes poll(2) immediately (< 200 ms)
    let t_ev = Instant::now();
    st.continuity_out
        .push(ContinuityEvent::AltAudioState { active: true });
    let mut ev_line = String::new();
    reader.read_line(&mut ev_line).unwrap();
    let ev_ms = t_ev.elapsed().as_millis();
    assert!(
        ev_line.contains(r#""type":"alt_audio_state""#) && ev_line.contains(r#""active":true"#),
        "ev_line={ev_line}"
    );
    assert!(
        ev_ms < 200,
        "expected immediate eventfd/pipe outbox wake < 200 ms, got {ev_ms} ms"
    );

    // 4) Shutdown wake exits cprx-control cleanly and removes control.sock well below 500 ms.
    let t_stop = Instant::now();
    stop.store(true, Ordering::SeqCst);
    st.signal_shutdown_wakes();
    ctl_handle.join().expect("cprx-control thread join");
    assert!(
        !st.cfg.control_sock.exists() && t_stop.elapsed().as_millis() < 250,
        "cprx-control did not exit promptly on wake-signaled shutdown"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn continuity_loop_services_coex_watchdog_deadline_and_emits_radio_priority_without_threads() {
    let (dir, st, stop, ctl_handle, mut reader) = spawn_test_control_loop("timers");
    let mut line = String::new();

    // Arm wifi_priority=true with a short 35 ms coex watchdog deadline; cprx-control's poll(2)
    // loop must wake promptly on the deadline and restore wifi_priority=false in the same tick.
    let CoexEnterOutcome::Entered {
        watchdog_gen: Some(my_gen),
    } = st
        .policy
        .enter_coex_off_if_needed("timer_test", &stop, || false)
    else {
        panic!("expected Entered with watchdog generation");
    };
    st.emit_radio_priority(true);
    let t0 = Instant::now();
    st.arm_coex_watchdog(my_gen, Duration::from_millis(35));

    let mut saw_true = false;
    let mut saw_false = false;
    while (!saw_true || !saw_false) && t0.elapsed() < Duration::from_millis(400) {
        line.clear();
        if reader.read_line(&mut line).unwrap_or(0) > 0 {
            if line.contains(r#""type":"radio_priority","wifi_priority":true"#) {
                saw_true = true;
            }
            if line.contains(r#""type":"radio_priority","wifi_priority":false"#) {
                saw_false = true;
            }
        }
    }
    assert!(saw_true, "expected RadioPriority(true)");
    assert!(
        saw_false && t0.elapsed() < Duration::from_millis(350),
        "expected coex watchdog deadline to fire inside cprx-control poll(2) loop"
    );
    assert!(!st.policy.is_wifi_priority());

    // Arm + cancel iap2_defer verifies clean deadline cancellation and stale-gen rejection.
    let sess_gen = st.session_gen.load(Ordering::SeqCst);
    st.arm_iap2_defer(sess_gen, Duration::from_millis(50));
    assert!(st.next_timer_deadline().is_some());
    st.cancel_iap2_defer();
    assert!(st.next_timer_deadline().is_none());

    // Standard shutdown sequence while wifi_priority=true MUST flush exactly one final
    // RadioPriority(false) before control.sock closes (idempotent with post-loop flush).
    assert!(matches!(
        st.policy
            .enter_coex_off_if_needed("pre_shutdown", &stop, || false),
        CoexEnterOutcome::Entered { .. }
    ));
    st.emit_radio_priority(true);
    stop.store(true, Ordering::SeqCst);
    st.restore_bt_coex("shutdown");
    st.signal_shutdown_wakes();
    ctl_handle.join().expect("cprx-control join");

    let tail_events = read_all_lines_until_eof(&mut reader);
    let false_count = tail_events
        .iter()
        .filter(|l| l.contains(r#""type":"radio_priority","wifi_priority":false"#))
        .count();
    assert_eq!(
        false_count, 1,
        "shutdown must deliver exactly one final RadioPriority(false) before EOF: {tail_events:?}"
    );
    assert!(!st.policy.is_wifi_priority());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn shutdown_flushes_radio_priority_false_even_when_control_loop_wakes_before_caller_restore() {
    let (dir, st, stop, ctl_handle, mut reader) = spawn_test_control_loop("sdr");

    assert!(st.policy.enter_coex_session_live_for_test(&stop));
    st.emit_radio_priority(true);
    stop.store(true, Ordering::SeqCst);
    st.signal_shutdown_wakes();
    ctl_handle.join().expect("cprx-control join");

    let received = read_all_lines_until_eof(&mut reader);
    let false_count = received
        .iter()
        .filter(|l| l.contains(r#""type":"radio_priority","wifi_priority":false"#))
        .count();
    assert_eq!(
        false_count, 1,
        "post-loop shutdown flush must emit exactly one RadioPriority(false) before EOF: {received:?}"
    );
    assert!(!st.policy.is_wifi_priority());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn shutdown_emits_radio_priority_false_when_caller_restore_preempted_before_emit() {
    // Case A: Client observed broadcast `RadioPriority(true)`, then another thread won
    // `restore_coex_unconditional()` (`true -> false`) and was preempted BEFORE pushing
    // `RadioPriority(false)` into `continuity_out`. Shutdown must still emit exactly one `false`.
    let (dir1, st1, stop1, ctl1, mut reader1) = spawn_test_control_loop("pre1");
    assert!(st1.policy.enter_coex_session_live_for_test(&stop1));
    st1.emit_radio_priority(true);
    let mut line = String::new();
    reader1.read_line(&mut line).unwrap();
    assert!(
        line.contains(r#""type":"radio_priority","wifi_priority":true"#),
        "expected broadcast RadioPriority(true), got {line:?}"
    );
    assert!(st1.policy.restore_coex_unconditional("preempted_caller"));
    stop1.store(true, Ordering::SeqCst);
    st1.signal_shutdown_wakes();
    ctl1.join().expect("cprx-control join");
    let tail1 = read_all_lines_until_eof(&mut reader1);
    let false_count1 = tail1
        .iter()
        .filter(|l| l.contains(r#""type":"radio_priority","wifi_priority":false"#))
        .count();
    assert_eq!(
        false_count1, 1,
        "broadcast preempted-restore shutdown must still emit exactly one RadioPriority(false): {tail1:?}"
    );
    let _ = std::fs::remove_dir_all(&dir1);

    // Case B: Client observed `RadioPriority(true)` via `accept_pending` initial snapshot, then
    // another thread won `restore_coex_unconditional()` and was preempted before pushing `false`.
    let (dir2, st2, stop2) = make_test_state("pre2");
    assert!(st2.policy.enter_coex_session_live_for_test(&stop2));
    let ctl2 = spawn_continuity_loop(Arc::clone(&st2), Arc::clone(&stop2))
        .expect("cprx-control thread must spawn");
    let mut reader2 = BufReader::new(connect_test_control_client(&st2.cfg.control_sock));
    line.clear();
    reader2.read_line(&mut line).unwrap(); // Hello
    line.clear();
    reader2.read_line(&mut line).unwrap(); // Initial RadioPriority(true)
    assert!(
        line.contains(r#""type":"radio_priority","wifi_priority":true"#),
        "expected initial RadioPriority(true), got {line:?}"
    );
    assert!(st2.policy.restore_coex_unconditional("preempted_initial"));
    stop2.store(true, Ordering::SeqCst);
    st2.signal_shutdown_wakes();
    ctl2.join().expect("cprx-control join");
    let tail2 = read_all_lines_until_eof(&mut reader2);
    let false_count2 = tail2
        .iter()
        .filter(|l| l.contains(r#""type":"radio_priority","wifi_priority":false"#))
        .count();
    assert_eq!(
        false_count2, 1,
        "initial-snapshot preempted-restore shutdown must still emit exactly one RadioPriority(false): {tail2:?}"
    );
    let _ = std::fs::remove_dir_all(&dir2);
}

#[test]
fn stale_generation_timer_arms_cannot_clobber_newer_coex_watchdog_or_iap2_defer() {
    let (dir, st, stop) = make_test_state("tgen");

    let CoexEnterOutcome::Entered {
        watchdog_gen: Some(g1),
    } = st
        .policy
        .enter_coex_off_if_needed("mdns_ctrl_found", &stop, || false)
    else {
        panic!("expected g1 watchdog gen");
    };
    let g2 = st.policy.allocate_handoff_gen_for_test();
    assert_eq!(
        st.policy.apply_post_creds_coex_off(g2, &stop, || false),
        (true, false)
    );
    st.arm_coex_watchdog(g2, Duration::from_secs(10));
    let g2_deadline = st.next_timer_deadline().expect("g2 deadline armed");

    st.arm_coex_watchdog(g1, Duration::from_millis(1));
    assert_eq!(st.next_timer_deadline(), Some(g2_deadline));

    st.poll_session_timers(g2_deadline + Duration::from_millis(1));
    assert!(!st.policy.is_wifi_priority());
    assert!(st.next_timer_deadline().is_none());

    st.arm_coex_watchdog(g2, Duration::from_secs(1));
    assert!(st.next_timer_deadline().is_none());

    let s1 = st
        .session_gen
        .fetch_add(1, Ordering::SeqCst)
        .wrapping_add(1);
    let s2 = st
        .session_gen
        .fetch_add(1, Ordering::SeqCst)
        .wrapping_add(1);
    st.arm_iap2_defer(s2, Duration::from_millis(600));
    let s2_deadline = st.next_timer_deadline().expect("s2 deadline armed");
    st.arm_iap2_defer(s1, Duration::from_millis(1));
    assert_eq!(st.next_timer_deadline(), Some(s2_deadline));
    st.cancel_iap2_defer();
    st.arm_iap2_defer(s1, Duration::from_millis(1));
    assert!(st.next_timer_deadline().is_none());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mark_hid_session_reset_cancels_prior_pulses_synchronously_and_keeps_post_reset_pulses() {
    use cprx_hid::descriptors::HID_MEDIA_UUID;
    use cprx_hid::pulse::HidPulseSpec;

    let (dir, st, _stop) = make_test_state("hrst");
    let pulses = st.hid_pulses();

    assert!(pulses.enqueue(HidPulseSpec::hid_report(
        "s1Hold",
        HID_MEDIA_UUID,
        vec![0x04],
        vec![0x00],
        Duration::from_millis(500),
    )));
    assert!(pulses.enqueue(HidPulseSpec::hid_report(
        "s1Queued",
        HID_MEDIA_UUID,
        vec![0x05],
        vec![0x00],
        Duration::from_millis(50),
    )));
    let t0 = Instant::now();
    let mut fired = Vec::new();
    pulses.tick(t0, |_step, label, edge| {
        fired.push((label, edge));
        true
    });
    assert_eq!(fired, vec![("s1Hold", "down")]);
    assert!(pulses.next_deadline(t0).is_some());

    st.mark_hid_session_reset();
    assert!(st.hid.is_session_reset_pending());
    assert!(pulses.next_deadline(t0).is_none());

    fired.clear();
    pulses.tick(t0 + Duration::from_secs(1), |_step, label, edge| {
        fired.push((label, edge));
        true
    });
    assert!(
        fired.is_empty(),
        "stale Session #1 release/pending edges must never fire after mark_hid_session_reset()"
    );

    assert!(pulses.enqueue(HidPulseSpec::hid_report(
        "s2New",
        HID_MEDIA_UUID,
        vec![0x06],
        vec![0x00],
        Duration::from_millis(20),
    )));
    assert!(pulses.next_deadline(t0).is_some());
    let t1 = t0 + Duration::from_secs(1);
    pulses.tick(t1, |_step, label, edge| {
        fired.push((label, edge));
        true
    });
    pulses.tick(t1 + Duration::from_millis(25), |_step, label, edge| {
        fired.push((label, edge));
        true
    });
    assert_eq!(fired, vec![("s2New", "down"), ("s2New", "up")]);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn spawn_continuity_loop_fails_loud_when_control_socket_bind_fails() {
    let (dir, st, stop) = super::make_test_state_with("ctl-bind-fail", |_dir, cfg, _| {
        // Place a regular file at control_sock so symlink-safe bind refuses to unlink it.
        std::fs::write(&cfg.control_sock, b"blocker").unwrap();
    });
    let err = spawn_continuity_loop(Arc::clone(&st), Arc::clone(&stop))
        .expect_err("control.sock bind error must propagate synchronously");
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn set_night_mode_suppresses_ack_when_reverse_event_channel_is_closed() {
    use crate::session::continuity_cmd::handle_set_night_mode;
    use cprx_rtsp::events::ReverseEventSender;

    let (dir, st, _stop) = make_test_state("night-drop");

    // 1) Closed ReverseEventSender drops send_night_mode -> must NOT emit NightModeAck!
    let closed_tx = ReverseEventSender::new();
    closed_tx.close();
    handle_set_night_mode(&st, true, Some(closed_tx));
    assert!(
        st.continuity_out.drain_all().is_empty(),
        "dropped setNightMode must not emit false NightModeAck"
    );

    // 2) Live ReverseEventSender queues setNightMode -> emits NightModeAck.
    let live_tx = ReverseEventSender::new();
    handle_set_night_mode(&st, false, Some(live_tx));
    assert_eq!(
        st.continuity_out.drain_all(),
        vec![ContinuityEvent::NightModeAck { enabled: false }]
    );

    // 3) No active session -> updates night_mode for next /info and emits NightModeAck.
    handle_set_night_mode(&st, true, None);
    assert_eq!(
        st.continuity_out.drain_all(),
        vec![ContinuityEvent::NightModeAck { enabled: true }]
    );

    let _ = std::fs::remove_dir_all(&dir);
}
