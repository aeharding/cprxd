// SPDX-License-Identifier: GPL-3.0-or-later
//! Wire serialization, golden NDJSON fixtures, symlink-safe Unix servers, and rate-limiter tests.

use super::super::server::{IPC_ERR_LOG_INTERVAL, LogRateLimiter};
use super::super::*;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::time::{Duration, Instant};

#[test]
fn wire_json_matches_ipc_v1_schema() {
    let env = ContinuityEnvelope::event(100, ContinuityEvent::AltAudioState { active: true });
    let line = env.to_ndjson_line().unwrap();
    assert_eq!(
        line.trim(),
        r#"{"v":1,"ts_ms":100,"event":{"type":"alt_audio_state","active":true}}"#
    );

    let rp = ContinuityEnvelope::event(
        101,
        ContinuityEvent::RadioPriority {
            wifi_priority: true,
        },
    )
    .to_ndjson_line()
    .unwrap();
    assert_eq!(
        rp.trim(),
        r#"{"v":1,"ts_ms":101,"event":{"type":"radio_priority","wifi_priority":true}}"#
    );

    let cmd_json =
        r#"{"v":1,"ts_ms":2200,"cmd":{"type":"send_hid","action":{"kind":"acHomePulse"}}}"#;
    let parsed = ContinuityEnvelope::from_ndjson_line(cmd_json).unwrap();
    assert_eq!(
        parsed.body,
        ContinuityMessage::Command(ContinuityCommand::SendHid {
            action: CarPlayHidAction::AcHomePulse
        })
    );

    // Strict canonical `active` field only; `enabled` rejected
    assert_eq!(
        ContinuityEnvelope::from_ndjson_line(
            r#"{"v":1,"ts_ms":2300,"cmd":{"type":"set_pairing_mode","active":true}}"#
        )
        .unwrap()
        .body,
        ContinuityMessage::Command(ContinuityCommand::SetPairingMode { active: true })
    );
    assert!(
        ContinuityEnvelope::from_ndjson_line(
            r#"{"v":1,"ts_ms":2300,"cmd":{"type":"set_pairing_mode","enabled":true}}"#
        )
        .is_err()
    );
    assert_eq!(
        ContinuityEnvelope::from_ndjson_line(
            r#"{"v":1,"ts_ms":2301,"cmd":{"type":"forget_device","bt_mac":"AA:BB:CC:DD:EE:FF"}}"#
        )
        .unwrap()
        .body,
        ContinuityMessage::Command(ContinuityCommand::ForgetDevice {
            bt_mac: Some("AA:BB:CC:DD:EE:FF".into()),
            controller_id: None,
        })
    );
    assert_eq!(
        ContinuityEnvelope::from_ndjson_line(
            r#"{"v":1,"ts_ms":2302,"cmd":{"type":"clear_pairings"}}"#
        )
        .unwrap()
        .body,
        ContinuityMessage::Command(ContinuityCommand::ClearPairings)
    );
    assert_eq!(
        ContinuityEnvelope::from_ndjson_line(r#"{"v":1,"ts_ms":2303,"cmd":{"type":"dump_diag"}}"#)
            .unwrap()
            .body,
        ContinuityMessage::Command(ContinuityCommand::DumpDiag)
    );

    // Version 2 must fail closed
    assert!(
        ContinuityEnvelope::from_ndjson_line(
            r#"{"v":2,"ts_ms":1,"cmd":{"type":"request_keyframe"}}"#
        )
        .is_err()
    );

    // Control chars and out-of-range nav gain must fail closed
    assert!(
        ContinuityEnvelope::from_ndjson_line(
            r#"{"v":1,"ts_ms":1,"cmd":{"type":"set_nav_gain","gain_db":25.0}}"#
        )
        .is_err()
    );
}

#[test]
fn control_server_binds_symlink_safe_0660_sends_hello_and_roundtrips_commands() {
    let dir = std::env::temp_dir().join(format!("cprx-ctrl-srv-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // Refuse to unlink regular file or symlink
    let reg = dir.join("important.txt");
    fs::write(&reg, b"do-not-delete").unwrap();
    assert!(ControlServer::bind(&reg).is_err());
    assert_eq!(fs::read(&reg).unwrap(), b"do-not-delete");

    let link = dir.join("evil-link.sock");
    std::os::unix::fs::symlink(&reg, &link).unwrap();
    assert!(ControlServer::bind(&link).is_err());
    assert_eq!(fs::read(&reg).unwrap(), b"do-not-delete");

    // Refuse to follow symlinked parent directory
    let real_target = dir.join("real_target");
    fs::create_dir_all(&real_target).unwrap();
    let sym_dir = dir.join("sym_dir");
    std::os::unix::fs::symlink(&real_target, &sym_dir).unwrap();
    assert!(ControlServer::bind(&sym_dir.join("control.sock")).is_err());
    assert!(!real_target.join("control.sock").exists());

    // Bind real control.sock with 0660 perms
    let sock_path = dir.join("control.sock");
    let mut srv = ControlServer::bind(&sock_path).unwrap();
    let mode = fs::symlink_metadata(&sock_path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o660);

    // Idle accept_pending must NOT invoke initial_events_fn (zero idle allocs/locks)
    let mut init_calls = 0usize;
    assert_eq!(
        srv.accept_pending(9, || {
            init_calls += 1;
            Vec::new()
        }),
        0
    );
    assert_eq!(init_calls, 0);

    let mut client = UnixStream::connect(&sock_path).unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    assert_eq!(
        srv.accept_pending(10, || {
            init_calls += 1;
            vec![ContinuityEvent::RadioPriority {
                wifi_priority: false,
            }]
        }),
        1
    );
    assert_eq!(init_calls, 1);
    assert_eq!(srv.client_count(), 1);

    // Client receives Hello + initial RadioPriority
    let mut buf = [0u8; 2048];
    let n = client.read(&mut buf).unwrap();
    let rx = std::str::from_utf8(&buf[..n]).unwrap();
    let lines: Vec<&str> = rx.lines().collect();
    assert_eq!(lines.len(), 2);
    assert!(lines[0].contains(r#""type":"hello""#));
    assert!(lines[0].contains(r#""radio_priority""#));
    assert!(lines[1].contains(r#""type":"radio_priority","wifi_priority":false"#));

    // Client sends an invalid line followed by a valid command -> invalid fails closed, valid succeeds!
    client
        .write_all(
            b"{\"v\":1,\"ts_ms\":11,\"cmd\":{\"type\":\"set_nav_gain\",\"gain_db\":99.0}}\n\
              {\"v\":1,\"ts_ms\":12,\"cmd\":{\"type\":\"set_pairing_mode\",\"active\":true}}\n",
        )
        .unwrap();
    let cmds = srv.poll_commands();
    assert_eq!(
        cmds,
        vec![ContinuityCommand::SetPairingMode { active: true }]
    );

    // Server broadcasts RadioPriority event
    srv.broadcast_event(
        20,
        &ContinuityEvent::RadioPriority {
            wifi_priority: true,
        },
    );
    let n2 = client.read(&mut buf).unwrap();
    assert_eq!(
        std::str::from_utf8(&buf[..n2]).unwrap().trim(),
        r#"{"v":1,"ts_ms":20,"event":{"type":"radio_priority","wifi_priority":true}}"#
    );

    drop(srv);
    assert!(!sock_path.exists(), "Drop must clean up bound control.sock");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn golden_ipc_v1_commands_fixture_parses_all_18_variants() {
    let fixture = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/ipc_v1_commands.ndjson"
    ));
    let mut seen = [false; 18];
    let mut count = 0usize;
    for (idx, line) in fixture.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let env = ContinuityEnvelope::from_ndjson_line(line)
            .unwrap_or_else(|e| panic!("fixture line {} failed to parse: {e}", idx + 1));
        assert_eq!(env.v, CONTINUITY_API_VERSION);
        let ContinuityMessage::Command(cmd) = env.body else {
            panic!("expected command on line {}", idx + 1);
        };
        let slot = match cmd {
            ContinuityCommand::SetNightMode { .. } => 0,
            ContinuityCommand::ChangeModes { .. } => 1,
            ContinuityCommand::RequestUi { .. } => 2,
            ContinuityCommand::RequestKeyframe => 3,
            ContinuityCommand::SendHid { .. } => 4,
            ContinuityCommand::SetOemIcons { .. } => 5,
            ContinuityCommand::SendLocation { .. } => 6,
            ContinuityCommand::SetNavGain { .. } => 7,
            ContinuityCommand::DisconnectSession { .. } => 8,
            ContinuityCommand::SetPairingMode { .. } => 9,
            ContinuityCommand::ForgetDevice { .. } => 10,
            ContinuityCommand::ClearPairings => 11,
            ContinuityCommand::DumpDiag => 12,
            ContinuityCommand::ConnectSession { .. } => 13,
            ContinuityCommand::SetNavSplit { .. } => 14,
            ContinuityCommand::SetAudioOutputReady { .. } => 15,
            ContinuityCommand::SetMediaMuted { .. } => 16,
            ContinuityCommand::SetSuspended { .. } => 17,
        };
        seen[slot] = true;
        count += 1;
    }
    assert_eq!(count, 32);
    assert!(
        seen.iter().all(|&b| b),
        "every one of the 18 v1 command variants must be covered in golden fixture: {seen:?}"
    );

    // Latest-only lockstep ABI: omitting required `hold` or `clear_bt_last` must fail closed.
    assert!(
        ContinuityEnvelope::from_ndjson_line(
            r#"{"v":1,"ts_ms":1027,"cmd":{"type":"set_nav_split","enabled":true}}"#
        )
        .is_err(),
        "set_nav_split missing required hold must fail closed"
    );
    assert!(
        ContinuityEnvelope::from_ndjson_line(
            r#"{"v":1,"ts_ms":1028,"cmd":{"type":"disconnect_session"}}"#
        )
        .is_err(),
        "disconnect_session missing required clear_bt_last must fail closed"
    );
}

fn golden_session_and_hud_events() -> Vec<(u64, ContinuityEvent)> {
    vec![
        (100, hello_event()),
        (
            200,
            ContinuityEvent::SessionState {
                connected: true,
                device_name: Some("Test Phone".into()),
                wireless: true,
                peer_ip: None,
                bt_mac: None,
                session_id: 1,
            },
        ),
        (
            201,
            ContinuityEvent::SessionState {
                connected: false,
                device_name: None,
                wireless: true,
                peer_ip: None,
                bt_mac: None,
                session_id: 1,
            },
        ),
        (
            300,
            ContinuityEvent::ModesChanged {
                snapshot: ModeStateSnapshot {
                    carplay_connected: true,
                    screen: ScreenModeSnapshot {
                        screen_owner: Entity::Controller,
                        screen_permanent_owner: Entity::Controller,
                        screen_borrowed: false,
                    },
                    main_audio: MainAudioModeSnapshot {
                        main_audio_owner: Entity::Controller,
                        main_audio_permanent_owner: Entity::Controller,
                        main_audio_borrowed: false,
                    },
                    turn_by_turn: None,
                    phone_call: None,
                    speech: None,
                    reverse_active: false,
                },
            },
        ),
        (
            400,
            ContinuityEvent::RouteGuidance {
                guidance: CarPlayRouteGuidance {
                    route_state: CarPlayRouteState::Active,
                    maneuver: CarPlayManeuverType::RoundaboutExit { exit_number: 2 },
                    distance_to_maneuver_m: Some(250),
                    distance_units: Some(DistanceUnits::Meters),
                    road_name: Some("Main St".into()),
                    current_road_name: Some("Oak Ave".into()),
                    destination_name: Some("Downtown".into()),
                    speed_limit_kph: Some(50),
                    eta_seconds: Some(420),
                    distance_display: None,
                    maneuver_state: None,
                    driving_side_left: None,
                    junction_type: None,
                    junction_exit_angle_deg: None,
                    maneuver_raw_code: None,
                },
            },
        ),
        (
            500,
            ContinuityEvent::CallState {
                call: CarPlayCallState {
                    status: CallStatus::Active,
                    call_uuid: Some("00000000-0000-4000-8000-000000000001".into()),
                    display_name: Some("Caller".into()),
                    started_mono_ms: Some(500),
                    direction: Some(CallDirection::Incoming),
                    muted: false,
                },
            },
        ),
    ]
}

fn golden_system_and_time_events() -> Vec<(u64, ContinuityEvent)> {
    vec![
        (
            700,
            ContinuityEvent::LocationControl {
                active: true,
                mask: NmeaSentenceMask::from_parts(
                    PositionSentenceMask {
                        gpgga: true,
                        gprmc: true,
                    },
                    KinematicsSentenceMask {
                        gpvtg: false,
                        gphdt: true,
                    },
                ),
            },
        ),
        (800, ContinuityEvent::NightModeAck { enabled: true }),
        (
            900,
            ContinuityEvent::HidSetInputMode {
                uuid: "9a2b3c4d-1111-4222-8333-000000000002".into(),
                mode: HidInputMode::Scrolling,
            },
        ),
        (
            1000,
            ContinuityEvent::DisableBluetooth {
                device_id: "02:00:00:00:00:01".into(),
            },
        ),
        (1100, ContinuityEvent::AltAudioState { active: true }),
        (
            1200,
            ContinuityEvent::RadioPriority {
                wifi_priority: true,
            },
        ),
        (
            1201,
            ContinuityEvent::RadioPriority {
                wifi_priority: false,
            },
        ),
        (
            1300,
            ContinuityEvent::DiagDump {
                uptime_ms: 1300,
                errors: 0,
                audio_trims: 1,
                alsa_xruns: 0,
                coex_watchdogs: 0,
                sessions_connected: 1,
                ring_bytes: 128,
                truncated: false,
                lines: vec![
                    "BOOT_STAGE stage=mdns_announced ts_us=50000 detail=_airplay._tcp".into(),
                ],
            },
        ),
        (
            1400,
            ContinuityEvent::TimeObservation {
                source: TimeObservationSource::Iap2DeviceTime,
                valid: true,
                observed_mono_ms: 1395,
                utc_ms: Some(1_765_315_200_000),
                utc_offset_min: Some(-360),
                dst_offset_min: Some(0),
                uncertainty_ms: Some(1000),
            },
        ),
        (
            1401,
            ContinuityEvent::TimeObservation {
                source: TimeObservationSource::AirplayTimesync,
                valid: true,
                observed_mono_ms: 1400,
                utc_ms: Some(1_765_315_200_123),
                utc_offset_min: None,
                dst_offset_min: None,
                uncertainty_ms: Some(4),
            },
        ),
        (
            1402,
            ContinuityEvent::time_observation_invalid(TimeObservationSource::Iap2DeviceTime, 1402),
        ),
    ]
}

#[test]
fn golden_ipc_v1_events_fixture_matches_exact_wire_json() {
    let fixture = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/ipc_v1_events.ndjson"
    ));
    let golden_lines: Vec<&str> = fixture
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();

    let mut expected = golden_session_and_hud_events();
    expected.extend(golden_system_and_time_events());

    assert_eq!(golden_lines.len(), expected.len());
    for (idx, ((ts_ms, evt), golden)) in expected.into_iter().zip(golden_lines).enumerate() {
        let actual = ContinuityEnvelope::event(ts_ms, evt)
            .to_ndjson_line()
            .unwrap();
        assert_eq!(
            actual.trim(),
            golden,
            "golden event fixture mismatch on line {}",
            idx + 1
        );
    }
}

#[test]
fn time_observation_allows_unusual_unix_epochs_and_omits_optional_fields_when_invalid() {
    let y1975 = ContinuityEvent::TimeObservation {
        source: TimeObservationSource::Iap2DeviceTime,
        valid: true,
        observed_mono_ms: 50,
        utc_ms: Some(157_766_400_000),
        utc_offset_min: Some(330),
        dst_offset_min: Some(0),
        uncertainty_ms: Some(1000),
    };
    let line_1975 = ContinuityEnvelope::event(51, y1975)
        .to_ndjson_line()
        .unwrap();
    assert!(line_1975.contains("\"utc_ms\":157766400000"));
    assert!(line_1975.contains("\"utc_offset_min\":330"));

    let pre_epoch = ContinuityEvent::TimeObservation {
        source: TimeObservationSource::AirplayTimesync,
        valid: true,
        observed_mono_ms: 60,
        utc_ms: Some(-86_400_000),
        utc_offset_min: None,
        dst_offset_min: None,
        uncertainty_ms: None,
    };
    let line_neg = ContinuityEnvelope::event(61, pre_epoch)
        .to_ndjson_line()
        .unwrap();
    assert!(line_neg.contains("\"utc_ms\":-86400000"));
    assert!(!line_neg.contains("utc_offset_min"));
    assert!(!line_neg.contains("dst_offset_min"));
    assert!(!line_neg.contains("uncertainty_ms"));

    let inv = ContinuityEvent::time_observation_invalid(TimeObservationSource::AirplayTimesync, 70);
    let line_inv = ContinuityEnvelope::event(71, inv).to_ndjson_line().unwrap();
    assert!(line_inv.contains("\"valid\":false"));
    assert!(!line_inv.contains("utc_ms"));
    assert!(!line_inv.contains("utc_offset_min"));
    assert!(!line_inv.contains("dst_offset_min"));
    assert!(!line_inv.contains("uncertainty_ms"));
}

#[test]
fn golden_ipc_v1_invalid_fixture_fails_closed() {
    let fixture = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/ipc_v1_invalid.ndjson"
    ));
    let mut count = 0usize;
    for (idx, line) in fixture.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        assert!(
            ContinuityEnvelope::from_ndjson_line(line).is_err(),
            "invalid fixture line {} MUST fail closed: {line}",
            idx + 1
        );
        count += 1;
    }
    assert!(count >= 10);
}

#[test]
fn send_location_parses_nmea_sentences_and_bounds_batch_size() {
    let valid = r#"{"v":1,"ts_ms":2,"cmd":{"type":"send_location","nmea_sentences":["$GNGGA,120000.00,3720.0940,N,12200.5400,W,1,09,0.9,20.0,M,-32.0,M,,*7A\r\n"]}}"#;
    let parsed = ContinuityEnvelope::from_ndjson_line(valid).unwrap();
    assert!(matches!(
        parsed.body,
        ContinuityMessage::Command(ContinuityCommand::SendLocation { ref nmea_sentences })
            if nmea_sentences.len() == 1
    ));

    let too_many: Vec<String> = (0..17).map(|_| "$GPHDT,180.5,T*39".into()).collect();
    let over_json = format!(
        r#"{{"v":1,"ts_ms":3,"cmd":{{"type":"send_location","nmea_sentences":{}}}}}"#,
        serde_json::to_string(&too_many).unwrap()
    );
    assert!(ContinuityEnvelope::from_ndjson_line(&over_json).is_err());
}

#[test]
fn diag_dump_always_serializes_and_requires_alsa_xruns() {
    let zero = ContinuityEnvelope::event(
        10,
        ContinuityEvent::DiagDump {
            uptime_ms: 10,
            errors: 0,
            audio_trims: 0,
            alsa_xruns: 0,
            coex_watchdogs: 0,
            sessions_connected: 1,
            ring_bytes: 0,
            truncated: false,
            lines: Vec::new(),
        },
    )
    .to_ndjson_line()
    .unwrap();
    assert!(zero.contains(r#""alsa_xruns":0"#));

    let nonzero = ContinuityEnvelope::event(
        11,
        ContinuityEvent::DiagDump {
            uptime_ms: 11,
            errors: 1,
            audio_trims: 2,
            alsa_xruns: 7,
            coex_watchdogs: 0,
            sessions_connected: 1,
            ring_bytes: 0,
            truncated: false,
            lines: Vec::new(),
        },
    )
    .to_ndjson_line()
    .unwrap();
    assert!(nonzero.contains(r#""alsa_xruns":7"#));

    // Latest-only lockstep ABI: DiagDump missing required `alsa_xruns` must fail closed.
    let missing_xruns = r#"{"type":"diag_dump","uptime_ms":10,"errors":0,"audio_trims":0,"coex_watchdogs":0,"sessions_connected":1,"ring_bytes":0,"truncated":false,"lines":[]}"#;
    assert!(
        serde_json::from_str::<ContinuityEvent>(missing_xruns).is_err(),
        "diag_dump missing required alsa_xruns must be rejected"
    );
}

#[test]
fn gps_dgram_server_symlink_safe_bind_recv_oversized_and_drop_cleanup() {
    use std::os::unix::fs::symlink;

    let dir = std::env::temp_dir().join(format!("cprxd-gps-dgram-test-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // Refuse to unlink regular file or symlink
    let reg = dir.join("regular.sock");
    fs::write(&reg, b"keep-me").unwrap();
    assert!(GpsDgramServer::bind(&reg).is_err());
    assert_eq!(fs::read(&reg).unwrap(), b"keep-me");

    let link = dir.join("link.sock");
    symlink(&reg, &link).unwrap();
    assert!(GpsDgramServer::bind(&link).is_err());
    assert!(
        fs::symlink_metadata(&link)
            .unwrap()
            .file_type()
            .is_symlink()
    );

    // Bind real gps.sock (`0660`), receive normal + oversized (>1024 B) datagrams
    let gps_path = dir.join("gps.sock");
    let mut srv = GpsDgramServer::bind(&gps_path).unwrap();
    let mode = fs::metadata(&gps_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o660);

    let tx = UnixDatagram::unbound().unwrap();
    tx.send_to(b"$GPHDT,180.5,T*39\r\n", &gps_path).unwrap();
    let oversized = vec![b'A'; cprx_iap2::nmea::MAX_GPS_DATAGRAM_BYTES + 128];
    tx.send_to(&oversized, &gps_path).unwrap();

    let drained = srv.drain_datagrams(8);
    assert_eq!(drained.len(), 2);
    assert_eq!(drained[0], b"$GPHDT,180.5,T*39\r\n");
    assert_eq!(
        drained[1].len(),
        cprx_iap2::nmea::MAX_GPS_DATAGRAM_BYTES + 1,
        "oversized datagram must remain > MAX_GPS_DATAGRAM_BYTES so parser rejects fail-closed"
    );

    drop(srv);
    assert!(!gps_path.exists(), "Drop must clean up bound gps.sock");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn command_and_hid_deserializers_handle_field_order_nulls_and_rejections() {
    // Tag after fields + extra unknown additive field
    let env = ContinuityEnvelope::from_ndjson_line(
        r#"{"v":1,"ts_ms":42,"cmd":{"ready":false,"future_ext":123,"type":"set_audio_output_ready"}}"#,
    )
    .expect("out-of-order set_audio_output_ready must parse");
    assert_eq!(
        env.body,
        ContinuityMessage::Command(ContinuityCommand::SetAudioOutputReady { ready: false })
    );

    // Out-of-order CarPlayHidAction
    let env_hid = ContinuityEnvelope::from_ndjson_line(
        r#"{"v":1,"ts_ms":43,"cmd":{"action":{"pressed":true,"kind":"acBack"},"type":"send_hid"}}"#,
    )
    .expect("out-of-order acBack must parse");
    assert_eq!(
        env_hid.body,
        ContinuityMessage::Command(ContinuityCommand::SendHid {
            action: CarPlayHidAction::AcBack { pressed: true },
        })
    );

    // Explicit null optional fields parse identically to omitted
    let env_null = ContinuityEnvelope::from_ndjson_line(
        r#"{"v":1,"ts_ms":44,"cmd":{"type":"disconnect_session","clear_bt_last":false,"bt_mac":null}}"#,
    )
    .expect("explicit null bt_mac must parse");
    assert_eq!(
        env_null.body,
        ContinuityMessage::Command(ContinuityCommand::DisconnectSession {
            clear_bt_last: false,
            bt_mac: None,
        })
    );
    let env_omitted_mac = ContinuityEnvelope::from_ndjson_line(
        r#"{"v":1,"ts_ms":45,"cmd":{"type":"disconnect_session","clear_bt_last":true}}"#,
    )
    .expect("omitted optional bt_mac must parse");
    assert_eq!(
        env_omitted_mac.body,
        ContinuityMessage::Command(ContinuityCommand::DisconnectSession {
            clear_bt_last: true,
            bt_mac: None,
        })
    );
    let env_susp = ContinuityEnvelope::from_ndjson_line(
        r#"{"v":1,"ts_ms":46,"cmd":{"type":"set_suspended","suspended":true}}"#,
    )
    .expect("set_suspended must parse");
    assert_eq!(
        env_susp.body,
        ContinuityMessage::Command(ContinuityCommand::SetSuspended { suspended: true })
    );

    // Missing required fields, duplicate tags/payload fields, and unknown variants fail closed
    for bad in [
        r#"{"v":1,"ts_ms":1,"cmd":{"type":"set_audio_output_ready"}}"#,
        r#"{"v":1,"ts_ms":2,"cmd":{"type":"set_audio_output_ready","ready":null}}"#,
        r#"{"v":1,"ts_ms":3,"cmd":{"type":"send_hid","action":{"kind":"acBack"}}}"#,
        r#"{"v":1,"ts_ms":4,"cmd":{"type":"send_hid","action":{"kind":"bogus"}}}"#,
        r#"{"v":1,"ts_ms":5,"cmd":{"type":"dump_diag","type":"clear_pairings"}}"#,
        r#"{"v":1,"ts_ms":6,"cmd":{"type":"set_audio_output_ready","ready":false,"ready":true}}"#,
        r#"{"v":1,"ts_ms":7,"cmd":{"type":"set_night_mode","enabled":false,"enabled":true}}"#,
        r#"{"v":1,"ts_ms":8,"cmd":{"type":"disconnect_session","clear_bt_last":false,"bt_mac":null,"bt_mac":null}}"#,
        r#"{"v":1,"ts_ms":9,"cmd":{"type":"disconnect_session","clear_bt_last":false,"bt_mac":null,"bt_mac":"AA:BB:CC:DD:EE:01"}}"#,
        r#"{"v":1,"ts_ms":10,"cmd":{"type":"forget_device","controller_id":null,"controller_id":"cid-1"}}"#,
        r#"{"v":1,"ts_ms":11,"cmd":{"type":"disconnect_session","bt_mac":null}}"#,
        r#"{"v":1,"ts_ms":12,"cmd":{"type":"send_hid","action":{"kind":"acBack","pressed":true,"pressed":false}}}"#,
        r#"{"v":1,"ts_ms":13,"cmd":{"type":"set_media_muted"}}"#,
        r#"{"v":1,"ts_ms":14,"cmd":{"type":"set_media_muted","muted":null}}"#,
        r#"{"v":1,"ts_ms":15,"cmd":{"type":"set_media_muted","muted":true,"muted":false}}"#,
        r#"{"v":1,"ts_ms":16,"cmd":{"type":"set_media_muted","enabled":true}}"#,
        r#"{"v":1,"ts_ms":17,"cmd":{"type":"set_nav_split","enabled":true}}"#,
        r#"{"v":1,"ts_ms":18,"cmd":{"type":"set_suspended"}}"#,
        r#"{"v":1,"ts_ms":19,"cmd":{"type":"set_suspended","suspended":null}}"#,
        r#"{"v":1,"ts_ms":20,"cmd":{"type":"set_suspended","active":true}}"#,
        r#"{"v":1,"ts_ms":21,"cmd":{"type":"set_suspended","suspended":true,"suspended":false}}"#,
    ] {
        assert!(
            ContinuityEnvelope::from_ndjson_line(bad).is_err(),
            "malformed command must fail closed: {bad}"
        );
    }
}

#[test]
fn ipc_error_log_rate_limiter_bounds_storms_and_reports_suppressed_count() {
    let mut lim = LogRateLimiter::default();
    let t0 = Instant::now();
    assert_eq!(lim.record(t0, IPC_ERR_LOG_INTERVAL), Some(0));
    assert_eq!(
        lim.record(t0 + Duration::from_millis(10), IPC_ERR_LOG_INTERVAL),
        None
    );
    assert_eq!(
        lim.record(t0 + Duration::from_millis(500), IPC_ERR_LOG_INTERVAL),
        None
    );
    assert_eq!(
        lim.record(t0 + Duration::from_millis(999), IPC_ERR_LOG_INTERVAL),
        None
    );
    assert_eq!(
        lim.record(t0 + Duration::from_secs(1), IPC_ERR_LOG_INTERVAL),
        Some(3)
    );
    assert_eq!(
        lim.record(t0 + Duration::from_secs(2), IPC_ERR_LOG_INTERVAL),
        Some(0)
    );
}

#[test]
fn session_state_requires_monotonic_session_id_without_legacy_fallback() {
    let ev_idle = ContinuityEvent::SessionState {
        connected: false,
        device_name: None,
        wireless: true,
        peer_ip: None,
        bt_mac: None,
        session_id: 0,
    };
    let line_idle = ContinuityEnvelope::event(10, ev_idle.clone())
        .to_ndjson_line()
        .unwrap();
    assert!(line_idle.contains("\"session_id\":0"), "line={line_idle}");
    let v_idle: serde_json::Value = serde_json::from_str(&line_idle).unwrap();
    assert_eq!(
        serde_json::from_value::<ContinuityEvent>(v_idle["event"].clone()).unwrap(),
        ev_idle
    );

    let ev_live = ContinuityEvent::SessionState {
        connected: true,
        device_name: Some("Phone".into()),
        wireless: true,
        peer_ip: Some("192.0.2.10".into()),
        bt_mac: Some("02:00:00:00:00:01".into()),
        session_id: 7,
    };
    let line_live = ContinuityEnvelope::event(20, ev_live.clone())
        .to_ndjson_line()
        .unwrap();
    assert!(line_live.contains("\"session_id\":7"), "line={line_live}");
    let v_live: serde_json::Value = serde_json::from_str(&line_live).unwrap();
    assert_eq!(
        serde_json::from_value::<ContinuityEvent>(v_live["event"].clone()).unwrap(),
        ev_live
    );

    // Latest-only lockstep ABI: missing session_id must fail closed (zero legacy fallback).
    let missing =
        r#"{"type":"session_state","connected":true,"device_name":"Legacy","wireless":true}"#;
    assert!(
        serde_json::from_str::<ContinuityEvent>(missing).is_err(),
        "session_state missing required session_id must be rejected"
    );
}
