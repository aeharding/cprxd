// SPDX-License-Identifier: GPL-3.0-or-later
//! End-to-end simulator lifecycle tests: scripted control/HID/VPU, auto-attach, and interactive pipe.

use super::{
    connect_control_with_retry, make_pipe, read_event, send_cmd, sim_cfg, temp_sim_dir,
    wait_for_path,
};
use crate::ipc::{CarPlayManeuverType, CarPlayRouteGuidance, CarPlayRouteState};
use crate::sim::driver::SimDriver;
use crate::sim::dsl::parse_sim_script;
use crate::sim::run_sim_loop;
use crate::sim::state::SYNTHETIC_H264_IDR;
use std::collections::VecDeque;
use std::fs;
use std::io::{self, BufRead, BufReader, Read};
use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

fn spawn_mock_vpu_listener(path: &std::path::Path) -> thread::JoinHandle<Vec<Vec<u8>>> {
    let vpu_listener = UnixListener::bind(path).unwrap();
    vpu_listener.set_nonblocking(false).unwrap();
    thread::spawn(move || {
        let (mut conn, _) = vpu_listener.accept().unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut frames = Vec::new();
        let mut hdr = [0u8; 4];
        loop {
            match conn.read_exact(&mut hdr) {
                Ok(()) => {
                    let len = u32::from_le_bytes(hdr) as usize;
                    let mut payload = vec![0u8; len];
                    conn.read_exact(&mut payload).unwrap();
                    frames.push(payload);
                }
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                Err(e) => panic!("unexpected VPU read error: {e}"),
            }
        }
        frames
    })
}

fn assert_initial_disconnected_snapshot(reader: &mut BufReader<UnixStream>) {
    let e0 = read_event(reader);
    assert_eq!(e0["v"], 1);
    assert_eq!(e0["event"]["type"], "hello");
    let e1 = read_event(reader);
    assert_eq!(e1["event"]["type"], "radio_priority");
    assert_eq!(e1["event"]["wifi_priority"], false);
    let e2 = read_event(reader);
    assert_eq!(e2["event"]["type"], "session_state");
    assert_eq!(e2["event"]["connected"], false);
    assert_eq!(e2["event"]["session_id"], 0);
    let e3 = read_event(reader);
    assert_eq!(e3["event"]["type"], "modes_changed");
    assert_eq!(e3["event"]["snapshot"]["carplay_connected"], false);
}

fn assert_scripted_mid_session_events(seen: &[serde_json::Value]) {
    assert!(seen.iter().any(|e| {
        e["event"]["type"] == "session_state"
            && e["event"]["connected"] == true
            && e["event"]["device_name"] == "Road Test Phone"
            && e["event"]["bt_mac"] == "02:AA:BB:CC:DD:01"
            && e["event"]["peer_ip"] == "192.0.2.10"
            && e["event"]["session_id"] == 1
    }));
    assert!(seen.iter().any(|e| {
        e["event"]["type"] == "call_state"
            && e["event"]["call"]["status"] == "incoming"
            && e["event"]["call"]["display_name"] == "Alex Driver"
    }));
    assert!(seen.iter().any(|e| {
        e["event"]["type"] == "call_state"
            && e["event"]["call"]["status"] == "active"
            && e["event"]["call"]["started_mono_ms"].as_u64().is_some()
    }));
    assert!(
        seen.iter()
            .any(|e| { e["event"]["type"] == "alt_audio_state" && e["event"]["active"] == true })
    );
    let rg_evt = seen
        .iter()
        .find(|e| {
            e["event"]["type"] == "route_guidance"
                && e["event"]["guidance"]["route_state"] == "active"
        })
        .expect("expected active route_guidance event");
    let parsed_rg: CarPlayRouteGuidance =
        serde_json::from_value(rg_evt["event"]["guidance"].clone())
            .expect("sim route_guidance must deserialize as production CarPlayRouteGuidance");
    assert_eq!(parsed_rg.route_state, CarPlayRouteState::Active);
    assert_eq!(
        parsed_rg.maneuver,
        CarPlayManeuverType::RoundaboutExit { exit_number: 2 }
    );
    assert_eq!(parsed_rg.distance_to_maneuver_m, Some(250));
    assert_eq!(parsed_rg.road_name.as_deref(), Some("Main St"));
    assert_eq!(parsed_rg.current_road_name.as_deref(), Some("Oak Ave"));
    assert_eq!(parsed_rg.destination_name.as_deref(), Some("City Airport"));
    assert_eq!(parsed_rg.speed_limit_kph, Some(80));
    assert_eq!(parsed_rg.eta_seconds, Some(420));
    assert!(seen.iter().any(|e| {
        e["event"]["type"] == "modes_changed"
            && e["event"]["snapshot"]["carplay_connected"] == true
            && e["event"]["snapshot"]["screen_owner"] == "accessory"
            && e["event"]["snapshot"]["screen_borrowed"] == true
    }));
    assert_eq!(seen.last().unwrap()["event"]["type"], "radio_priority");
    assert_eq!(seen.last().unwrap()["event"]["wifi_priority"], false);
}

fn send_live_lifecycle_commands(writer: &mut UnixStream, hid_sock: &std::path::Path) {
    send_cmd(writer, r#"{"type":"set_night_mode","enabled":true}"#);
    send_cmd(
        writer,
        r#"{"type":"change_modes","request":{"screen":{"transfer":"borrow","entity":"accessory","reason":"reverseCamera"},"main_audio":{"transfer":"take","entity":"accessory"}}}"#,
    );
    send_cmd(writer, r#"{"type":"request_keyframe"}"#);
    send_cmd(writer, r#"{"type":"request_ui","url":"maps:"}"#);
    send_cmd(
        writer,
        r#"{"type":"send_hid","action":{"kind":"playPausePulse"}}"#,
    );
    send_cmd(writer, r#"{"type":"set_nav_gain","gain_db":-3.0}"#);
    send_cmd(
        writer,
        r#"{"type":"set_nav_split","enabled":true,"hold":false}"#,
    );
    send_cmd(writer, r#"{"type":"set_media_muted","muted":true}"#);
    send_cmd(writer, r#"{"type":"set_media_muted","muted":false}"#);
    send_cmd(writer, r#"{"type":"dump_diag"}"#);

    let hid_tx = UnixDatagram::unbound().unwrap();
    hid_tx.send_to(b"T 1 400 240", hid_sock).unwrap();
    hid_tx
        .send_to(b"MT 2 0 1 100 100 1 1 300 200", hid_sock)
        .unwrap();
    hid_tx.send_to(b"K 0 0 0 0 0 1", hid_sock).unwrap();
    hid_tx.send_to(b"M take", hid_sock).unwrap();
    hid_tx.send_to(b"T 1 9999 9999", hid_sock).unwrap();
    hid_tx.send_to(&[0xFF, 0xFE, 0x00], hid_sock).unwrap();
}

#[test]
fn sim_script_full_lifecycle_control_hid_vpu_and_cleanup() {
    let dir = temp_sim_dir("full");
    let cfg = sim_cfg(&dir);
    let vpu_rx_handle = spawn_mock_vpu_listener(&cfg.vpu_stream_sock);

    let script = r#"
        wait-client 5000
        attach "Road Test Phone" 02:AA:BB:CC:DD:01
        call ringing "Alex Driver"
        call active "Alex Driver"
        call idle
        alt-audio on
        route-guidance active roundabout_exit:2 250 "Main St" --current-road "Oak Ave" --dest "City Airport" --speed-limit 80 --eta 420
        alt-audio off
        route-guidance inactive
        oem-exit
        radio-priority balanced
        sleep 250
        disconnect
        quit
    "#;
    let actions = parse_sim_script(script).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let dump = Arc::new(AtomicBool::new(false));
    let cfg_bg = cfg.clone();
    let stop_bg = Arc::clone(&stop);
    let dump_bg = Arc::clone(&dump);

    let sim_handle = thread::spawn(move || {
        run_sim_loop(
            &cfg_bg,
            SimDriver::Script(VecDeque::from(actions)),
            &stop_bg,
            &dump_bg,
        )
        .unwrap()
    });

    wait_for_path(&cfg.hid_sock);
    let client = connect_control_with_retry(&cfg.control_sock);
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut writer = client.try_clone().unwrap();
    let mut reader = BufReader::new(client);

    assert_initial_disconnected_snapshot(&mut reader);
    let seen: Vec<_> = (0..17).map(|_| read_event(&mut reader)).collect();
    assert_scripted_mid_session_events(&seen);
    assert!(dir.join("carplay-incoming").exists());

    send_live_lifecycle_commands(&mut writer, &cfg.hid_sock);

    let mut tail = Vec::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).unwrap();
        if n == 0 {
            break;
        }
        tail.push(serde_json::from_str::<serde_json::Value>(&line).unwrap());
    }
    assert!(
        tail.iter()
            .any(|e| { e["event"]["type"] == "night_mode_ack" && e["event"]["enabled"] == true })
    );
    assert!(tail.iter().any(|e| {
        e["event"]["type"] == "modes_changed"
            && e["event"]["snapshot"]["reverse_active"] == true
            && e["event"]["snapshot"]["main_audio_owner"] == "accessory"
    }));
    assert!(tail.iter().any(|e| {
        e["event"]["type"] == "modes_changed"
            && e["event"]["snapshot"]["screen_owner"] == "controller"
            && e["event"]["snapshot"]["reverse_active"] == false
    }));
    assert!(tail.iter().any(|e| e["event"]["type"] == "diag_dump"));
    assert!(tail.iter().any(|e| {
        e["event"]["type"] == "session_state"
            && e["event"]["connected"] == false
            && e["event"]["session_id"] == 1
    }));

    let stats = sim_handle.join().unwrap();
    assert_eq!(stats.keyframe_requests, 1);
    assert_eq!(stats.hid_touch_count, 2);
    assert_eq!(stats.hid_knob_count, 1);
    assert_eq!(stats.hid_parse_err_count, 3);

    let vpu_frames = vpu_rx_handle.join().unwrap();
    assert_eq!(vpu_frames.len(), 2);
    assert_eq!(vpu_frames[0], SYNTHETIC_H264_IDR);
    assert_eq!(vpu_frames[1], SYNTHETIC_H264_IDR);

    assert!(!cfg.control_sock.exists());
    assert!(!cfg.hid_sock.exists());
    assert!(!cfg.gps_sock.exists());
    assert!(!dir.join("carplay-incoming").exists());
    let _ = fs::remove_dir_all(&dir);
}

fn expect_session_state_within(
    reader: &mut BufReader<UnixStream>,
    expected_connected: bool,
    msg: &str,
) {
    let mut matched = false;
    for _ in 0..3 {
        let ev = read_event(reader);
        if ev["event"]["type"] == "session_state" && ev["event"]["connected"] == expected_connected
        {
            matched = true;
        }
    }
    assert!(matched, "{msg}");
}

#[test]
fn sim_auto_attach_interactive_eof_stays_alive_and_handles_pairing_and_disconnect_cmds() {
    let dir = temp_sim_dir("auto");
    let mut cfg = sim_cfg(&dir);
    cfg.sim.auto_attach = true;

    // Close write end immediately to simulate `</dev/null` EOF on interactive stdin.
    let (read_end, write_end) = make_pipe();
    drop(write_end);

    let stop = Arc::new(AtomicBool::new(false));
    let dump = Arc::new(AtomicBool::new(false));
    let cfg_bg = cfg.clone();
    let stop_bg = Arc::clone(&stop);
    let dump_bg = Arc::clone(&dump);

    let sim_handle = thread::spawn(move || {
        let _keep = &read_end;
        run_sim_loop(
            &cfg_bg,
            SimDriver::interactive_fd(read_end.raw_fd()),
            &stop_bg,
            &dump_bg,
        )
        .unwrap()
    });

    let client = connect_control_with_retry(&cfg.control_sock);
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut writer = client.try_clone().unwrap();
    let mut reader = BufReader::new(client);

    for _ in 0..4 {
        let _ = read_event(&mut reader);
    }

    expect_session_state_within(
        &mut reader,
        true,
        "--sim-auto-attach must attach ~100 ms after client connect",
    );

    send_cmd(&mut writer, r#"{"type":"set_pairing_mode","active":true}"#);
    expect_session_state_within(&mut reader, false, "set_pairing_mode must disconnect");

    send_cmd(&mut writer, r#"{"type":"connect_session"}"#);
    expect_session_state_within(&mut reader, true, "connect_session must re-attach");

    // SetSuspended(true) tears down cleanly without latching user_disconnected; resume re-attaches.
    send_cmd(&mut writer, r#"{"type":"set_suspended","suspended":true}"#);
    expect_session_state_within(&mut reader, false, "set_suspended(true) must disconnect");
    send_cmd(&mut writer, r#"{"type":"set_suspended","suspended":false}"#);
    expect_session_state_within(
        &mut reader,
        true,
        "set_suspended(false) must re-attach when not user-disconnected",
    );

    // Explicit disconnect followed by suspend/resume MUST stay disconnected.
    send_cmd(
        &mut writer,
        r#"{"type":"disconnect_session","clear_bt_last":false}"#,
    );
    expect_session_state_within(&mut reader, false, "disconnect_session must disconnect");
    send_cmd(&mut writer, r#"{"type":"set_suspended","suspended":true}"#);
    send_cmd(&mut writer, r#"{"type":"set_suspended","suspended":false}"#);
    send_cmd(&mut writer, r#"{"type":"connect_session"}"#);
    expect_session_state_within(
        &mut reader,
        true,
        "explicit connect_session must re-attach after user_disconnected",
    );

    send_cmd(&mut writer, r#"{"type":"forget_device"}"#);
    expect_session_state_within(&mut reader, false, "forget_device must disconnect");

    send_cmd(
        &mut writer,
        r#"{"type":"connect_session","bt_mac":"02:00:00:00:00:99"}"#,
    );
    for _ in 0..3 {
        let _ = read_event(&mut reader);
    }
    send_cmd(&mut writer, r#"{"type":"clear_pairings"}"#);
    expect_session_state_within(&mut reader, false, "clear_pairings must disconnect");

    stop.store(true, Ordering::SeqCst);
    let _ = sim_handle.join().unwrap();
    assert!(!cfg.control_sock.exists());
    assert!(!cfg.hid_sock.exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sim_interactive_pipe_handles_live_triggers_and_ignores_bad_lines() {
    let dir = temp_sim_dir("interactive");
    let cfg = sim_cfg(&dir);
    let (read_end, write_end) = make_pipe();

    let stop = Arc::new(AtomicBool::new(false));
    let dump = Arc::new(AtomicBool::new(false));
    let cfg_bg = cfg.clone();
    let stop_bg = Arc::clone(&stop);
    let dump_bg = Arc::clone(&dump);

    let sim_handle = thread::spawn(move || {
        let _keep = &read_end;
        run_sim_loop(
            &cfg_bg,
            SimDriver::interactive_fd(read_end.raw_fd()),
            &stop_bg,
            &dump_bg,
        )
        .unwrap()
    });

    let client = connect_control_with_retry(&cfg.control_sock);
    client
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut reader = BufReader::new(client);
    for _ in 0..4 {
        let _ = read_event(&mut reader);
    }

    write_end.write_all(
        b"not-a-real-cmd\nattach \"Pipe Phone\" 02:11:22:33:44:55\nalt-audio on\nquit\n",
    );
    drop(write_end);

    let mut events = Vec::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).unwrap();
        if n == 0 {
            break;
        }
        events.push(serde_json::from_str::<serde_json::Value>(&line).unwrap());
    }
    assert!(events.iter().any(|e| {
        e["event"]["type"] == "session_state"
            && e["event"]["connected"] == true
            && e["event"]["device_name"] == "Pipe Phone"
    }));
    assert!(
        events
            .iter()
            .any(|e| { e["event"]["type"] == "alt_audio_state" && e["event"]["active"] == true })
    );

    let _ = sim_handle.join().unwrap();
    assert!(!cfg.control_sock.exists());
    assert!(!cfg.hid_sock.exists());
    let _ = fs::remove_dir_all(&dir);
}
