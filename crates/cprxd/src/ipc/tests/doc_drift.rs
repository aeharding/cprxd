// SPDX-License-Identifier: GPL-3.0-or-later
//! Live-serde documentation and golden fixture drift tests for `docs/IPC_V1.md`.

use super::super::*;
use serde::Deserialize;
use std::collections::BTreeSet;

#[derive(Deserialize)]
struct TestEventWire {
    v: u16,
    ts_ms: u64,
    event: ContinuityEvent,
}

fn collect_keys(val: &serde_json::Value, out: &mut BTreeSet<String>) {
    match val {
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                out.insert(k.clone());
                collect_keys(v, out);
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                collect_keys(item, out);
            }
        }
        _ => {}
    }
}

fn assert_keys_survive(
    orig: &serde_json::Value,
    roundtrip: &serde_json::Value,
    ctx: &str,
    path: &str,
) {
    match (orig, roundtrip) {
        (serde_json::Value::Object(om), serde_json::Value::Object(rm)) => {
            for (k, ov) in om {
                let rv = rm.get(k).unwrap_or_else(|| {
                    panic!(
                        "{ctx}: unknown/dropped JSON key `{path}.{k}` not present in live serde schema"
                    )
                });
                assert_keys_survive(ov, rv, ctx, &format!("{path}.{k}"));
            }
        }
        (serde_json::Value::Array(oa), serde_json::Value::Array(ra)) => {
            assert_eq!(oa.len(), ra.len(), "{ctx}: array length mismatch at {path}");
            for (idx, (ov, rv)) in oa.iter().zip(ra.iter()).enumerate() {
                assert_keys_survive(ov, rv, ctx, &format!("{path}[{idx}]"));
            }
        }
        _ => {}
    }
}

fn assert_doc_token(doc: &str, token: &str, ctx: &str) {
    let quoted = format!("\"{token}\"");
    let backticked = format!("`{token}`");
    assert!(
        doc.contains(&quoted) || doc.contains(&backticked),
        "docs/IPC_V1.md is missing {ctx} token {token:?} (expected {quoted} or {backticked})"
    );
}

fn verify_command_fixtures_in_doc(doc: &str, cmd_fixture: &str) -> BTreeSet<String> {
    let mut cmd_types = BTreeSet::new();
    let mut cmd_keys = BTreeSet::new();
    for (idx, line) in cmd_fixture
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .enumerate()
    {
        let env = ContinuityEnvelope::from_ndjson_line(line)
            .unwrap_or_else(|e| panic!("command fixture line {} failed serde: {e}", idx + 1));
        let ContinuityMessage::Command(ref cmd) = env.body else {
            panic!("expected command envelope on line {}", idx + 1);
        };
        let orig_val: serde_json::Value = serde_json::from_str(line).unwrap();
        let rt_cmd_val = serde_json::to_value(cmd).unwrap();
        assert_keys_survive(
            &orig_val["cmd"],
            &rt_cmd_val,
            &format!("fixtures/ipc_v1_commands.ndjson:{}", idx + 1),
            "cmd",
        );
        let ctype = orig_val["cmd"]["type"]
            .as_str()
            .expect("command fixture missing cmd.type");
        cmd_types.insert(ctype.to_string());
        collect_keys(&orig_val["cmd"], &mut cmd_keys);
        collect_keys(&rt_cmd_val, &mut cmd_keys);
    }
    assert_eq!(cmd_types.len(), 18, "expected all 18 v1 command types");
    for ct in &cmd_types {
        assert_doc_token(doc, ct, "command type");
    }
    for k in &cmd_keys {
        assert_doc_token(doc, k, "command JSON key");
    }
    cmd_types
}

fn verify_event_fixtures_in_doc(doc: &str, evt_fixture: &str) -> BTreeSet<String> {
    let mut evt_types = BTreeSet::new();
    let mut evt_keys = BTreeSet::new();
    for (idx, line) in evt_fixture
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .enumerate()
    {
        let orig_val: serde_json::Value = serde_json::from_str(line).unwrap();
        let parsed: TestEventWire = serde_json::from_str(line).unwrap_or_else(|e| {
            panic!(
                "event fixture line {} failed live ContinuityEvent parse: {e}",
                idx + 1
            )
        });
        assert_eq!(parsed.v, CONTINUITY_API_VERSION);
        let reencoded = ContinuityEnvelope::event(parsed.ts_ms, parsed.event)
            .to_ndjson_line()
            .unwrap();
        let rt_val: serde_json::Value = serde_json::from_str(reencoded.trim()).unwrap();
        assert_eq!(
            rt_val,
            orig_val,
            "event fixture line {} drifted from live ContinuityEvent serialization",
            idx + 1
        );
        let etype = orig_val["event"]["type"]
            .as_str()
            .expect("event fixture missing event.type");
        evt_types.insert(etype.to_string());
        collect_keys(&orig_val["event"], &mut evt_keys);
    }
    assert_eq!(evt_types.len(), 13, "expected all 13 v1 event types");
    for et in &evt_types {
        assert_doc_token(doc, et, "event type");
    }
    for k in &evt_keys {
        assert_doc_token(doc, k, "event JSON key");
    }
    evt_types
}

fn verify_exhaustive_commands_in_doc(doc: &str) {
    let all_commands = [
        ContinuityCommand::SetNightMode { enabled: true },
        ContinuityCommand::ChangeModes {
            request: ModeChangeRequest {
                screen: Some(ResourceTransfer {
                    transfer: ModeTransferType::Borrow,
                    entity: Entity::Accessory,
                    reason: Some(BorrowReason::ReverseCamera),
                    take_constraint: Some(ResourceConstraint::UserInitiated),
                    borrow_constraint: Some(ResourceConstraint::Anytime),
                }),
                main_audio: Some(ResourceTransfer {
                    transfer: ModeTransferType::Take,
                    entity: Entity::Accessory,
                    reason: None,
                    take_constraint: Some(ResourceConstraint::Never),
                    borrow_constraint: None,
                }),
                turn_by_turn: Some(Some(Entity::Controller)),
                phone_call: Some(Some(Entity::Controller)),
                speech: Some(Some(SpeechState {
                    entity: Entity::Controller,
                    mode: SpeechMode::Speaking,
                })),
            },
        },
        ContinuityCommand::RequestUi {
            url: "maps:".into(),
        },
        ContinuityCommand::RequestKeyframe,
        ContinuityCommand::SendHid {
            action: CarPlayHidAction::AcBack { pressed: true },
        },
        ContinuityCommand::SetOemIcons {
            label: "Home".into(),
            icons: vec![OemIconDescriptor {
                width_px: 120,
                height_px: 120,
                prerendered: true,
                byte_len: 1024,
                path: Some("/usr/share/icon.png".into()),
            }],
        },
        ContinuityCommand::SendLocation {
            nmea_sentences: vec![
                "$GPGGA,123519,4807.038,N,01131.000,E,1,08,0.9,545.4,M,46.9,M,,*47".into(),
            ],
        },
        ContinuityCommand::SetNavGain { gain_db: -3.0 },
        ContinuityCommand::SetNavSplit {
            enabled: true,
            hold: true,
        },
        ContinuityCommand::SetMediaMuted { muted: true },
        ContinuityCommand::SetAudioOutputReady { ready: false },
        ContinuityCommand::DisconnectSession {
            clear_bt_last: true,
            bt_mac: Some("02:00:00:00:00:01".into()),
        },
        ContinuityCommand::ConnectSession {
            bt_mac: Some("02:00:00:00:00:01".into()),
        },
        ContinuityCommand::SetPairingMode { active: true },
        ContinuityCommand::SetSuspended { suspended: true },
        ContinuityCommand::ForgetDevice {
            bt_mac: Some("02:00:00:00:00:01".into()),
            controller_id: Some("02:00:00:00:00:01".into()),
        },
        ContinuityCommand::ClearPairings,
        ContinuityCommand::DumpDiag,
    ];
    let mut rich_cmd_keys = BTreeSet::new();
    for cmd in &all_commands {
        match cmd {
            ContinuityCommand::SetNightMode { .. }
            | ContinuityCommand::ChangeModes { .. }
            | ContinuityCommand::RequestUi { .. }
            | ContinuityCommand::RequestKeyframe
            | ContinuityCommand::SendHid { .. }
            | ContinuityCommand::SetOemIcons { .. }
            | ContinuityCommand::SendLocation { .. }
            | ContinuityCommand::SetNavGain { .. }
            | ContinuityCommand::SetNavSplit { .. }
            | ContinuityCommand::SetMediaMuted { .. }
            | ContinuityCommand::SetAudioOutputReady { .. }
            | ContinuityCommand::DisconnectSession { .. }
            | ContinuityCommand::ConnectSession { .. }
            | ContinuityCommand::SetPairingMode { .. }
            | ContinuityCommand::SetSuspended { .. }
            | ContinuityCommand::ForgetDevice { .. }
            | ContinuityCommand::ClearPairings
            | ContinuityCommand::DumpDiag => {}
        }
        let v = serde_json::to_value(cmd).unwrap();
        assert_doc_token(doc, v["type"].as_str().unwrap(), "ContinuityCommand type");
        collect_keys(&v, &mut rich_cmd_keys);
    }
    for k in &rich_cmd_keys {
        assert_doc_token(doc, k, "rich serialized command key");
    }
}

fn build_all_rich_events() -> [ContinuityEvent; 13] {
    [
        hello_event(),
        ContinuityEvent::SessionState {
            connected: true,
            device_name: Some("Phone".into()),
            wireless: true,
            peer_ip: Some("192.0.2.10".into()),
            bt_mac: Some("02:00:00:00:00:01".into()),
            session_id: 1,
        },
        ContinuityEvent::ModesChanged {
            snapshot: ModeStateSnapshot {
                carplay_connected: true,
                screen: ScreenModeSnapshot {
                    screen_owner: Entity::Controller,
                    screen_permanent_owner: Entity::Controller,
                    screen_borrowed: false,
                },
                main_audio: MainAudioModeSnapshot {
                    main_audio_owner: Entity::Accessory,
                    main_audio_permanent_owner: Entity::Accessory,
                    main_audio_borrowed: false,
                },
                turn_by_turn: Some(Entity::Controller),
                phone_call: Some(Entity::Controller),
                speech: Some(SpeechState {
                    entity: Entity::Controller,
                    mode: SpeechMode::Recognizing,
                }),
                reverse_active: true,
            },
        },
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
                distance_display: Some("250 m".into()),
                maneuver_state: Some(2),
                driving_side_left: Some(false),
                junction_type: Some(1),
                junction_exit_angle_deg: Some(-90),
                maneuver_raw_code: Some(29),
            },
        },
        ContinuityEvent::CallState {
            call: CarPlayCallState {
                status: CallStatus::Active,
                call_uuid: Some("00000000-0000-4000-8000-000000000001".into()),
                display_name: Some("Caller".into()),
                started_mono_ms: Some(500),
                direction: Some(CallDirection::Outgoing),
                muted: true,
            },
        },
        ContinuityEvent::LocationControl {
            active: true,
            mask: NmeaSentenceMask::from_parts(
                PositionSentenceMask {
                    gpgga: true,
                    gprmc: true,
                },
                KinematicsSentenceMask {
                    gpvtg: true,
                    gphdt: true,
                },
            ),
        },
        ContinuityEvent::NightModeAck { enabled: true },
        ContinuityEvent::HidSetInputMode {
            uuid: "00000000-0000-4000-8000-000000000002".into(),
            mode: HidInputMode::Scrolling,
        },
        ContinuityEvent::DisableBluetooth {
            device_id: "02:00:00:00:00:01".into(),
        },
        ContinuityEvent::AltAudioState { active: true },
        ContinuityEvent::RadioPriority {
            wifi_priority: true,
        },
        ContinuityEvent::DiagDump {
            uptime_ms: 100,
            errors: 0,
            audio_trims: 0,
            alsa_xruns: 1,
            coex_watchdogs: 0,
            sessions_connected: 1,
            ring_bytes: 0,
            truncated: false,
            lines: Vec::new(),
        },
        ContinuityEvent::TimeObservation {
            source: TimeObservationSource::Iap2DeviceTime,
            valid: true,
            observed_mono_ms: 1000,
            utc_ms: Some(1_700_000_000_000),
            utc_offset_min: Some(-300),
            dst_offset_min: Some(60),
            uncertainty_ms: Some(1000),
        },
    ]
}

fn verify_exhaustive_events_in_doc(doc: &str) {
    let all_events = build_all_rich_events();
    let mut rich_evt_keys = BTreeSet::new();
    for ev in &all_events {
        match ev {
            ContinuityEvent::Hello { capabilities, .. } => {
                for cap in capabilities {
                    assert_doc_token(doc, cap, "hello capability");
                }
            }
            ContinuityEvent::SessionState { .. }
            | ContinuityEvent::ModesChanged { .. }
            | ContinuityEvent::RouteGuidance { .. }
            | ContinuityEvent::CallState { .. }
            | ContinuityEvent::LocationControl { .. }
            | ContinuityEvent::NightModeAck { .. }
            | ContinuityEvent::HidSetInputMode { .. }
            | ContinuityEvent::DisableBluetooth { .. }
            | ContinuityEvent::AltAudioState { .. }
            | ContinuityEvent::RadioPriority { .. }
            | ContinuityEvent::DiagDump { .. }
            | ContinuityEvent::TimeObservation { .. } => {}
        }
        let v = serde_json::to_value(ev).unwrap();
        assert_doc_token(doc, v["type"].as_str().unwrap(), "ContinuityEvent type");
        collect_keys(&v, &mut rich_evt_keys);
    }
    for k in &rich_evt_keys {
        assert_doc_token(doc, k, "rich serialized event key");
    }
}

fn verify_mode_and_input_enums_in_doc(doc: &str) {
    for e in [Entity::Controller, Entity::Accessory] {
        match e {
            Entity::Controller | Entity::Accessory => {}
        }
        assert_doc_token(
            doc,
            serde_json::to_value(e).unwrap().as_str().unwrap(),
            "Entity",
        );
    }
    for s in ["take", "borrow", "unborrow"] {
        let parsed: ModeTransferType = serde_json::from_str(&format!("\"{s}\"")).unwrap();
        match parsed {
            ModeTransferType::Take | ModeTransferType::Borrow | ModeTransferType::Unborrow => {}
        }
        assert_doc_token(doc, s, "ModeTransferType");
    }
    for s in ["anytime", "userInitiated", "never"] {
        let parsed: ResourceConstraint = serde_json::from_str(&format!("\"{s}\"")).unwrap();
        match parsed {
            ResourceConstraint::Anytime
            | ResourceConstraint::UserInitiated
            | ResourceConstraint::Never => {}
        }
        assert_doc_token(doc, s, "ResourceConstraint");
    }
    for s in [
        "reverseCamera",
        "phoneCall",
        "speech",
        "navPrompt",
        "transientUi",
    ] {
        let parsed: BorrowReason = serde_json::from_str(&format!("\"{s}\"")).unwrap();
        match parsed {
            BorrowReason::ReverseCamera
            | BorrowReason::PhoneCall
            | BorrowReason::Speech
            | BorrowReason::NavPrompt
            | BorrowReason::TransientUi => {}
        }
        assert_doc_token(doc, s, "BorrowReason");
    }
    for m in [SpeechMode::Speaking, SpeechMode::Recognizing] {
        match m {
            SpeechMode::Speaking | SpeechMode::Recognizing => {}
        }
        assert_doc_token(
            doc,
            serde_json::to_value(m).unwrap().as_str().unwrap(),
            "SpeechMode",
        );
    }
    for (kind, json_raw) in [
        ("acHomePulse", r#"{"kind":"acHomePulse"}"#),
        ("acBack", r#"{"kind":"acBack","pressed":true}"#),
        ("siriVoicePulse", r#"{"kind":"siriVoicePulse"}"#),
        ("playPausePulse", r#"{"kind":"playPausePulse"}"#),
        ("nextTrackPulse", r#"{"kind":"nextTrackPulse"}"#),
        ("prevTrackPulse", r#"{"kind":"prevTrackPulse"}"#),
        ("callAnswerPulse", r#"{"kind":"callAnswerPulse"}"#),
        ("callHangupPulse", r#"{"kind":"callHangupPulse"}"#),
    ] {
        let parsed: CarPlayHidAction = serde_json::from_str(json_raw).unwrap();
        match parsed {
            CarPlayHidAction::AcHomePulse
            | CarPlayHidAction::AcBack { .. }
            | CarPlayHidAction::SiriVoicePulse
            | CarPlayHidAction::PlayPausePulse
            | CarPlayHidAction::NextTrackPulse
            | CarPlayHidAction::PrevTrackPulse
            | CarPlayHidAction::CallAnswerPulse
            | CarPlayHidAction::CallHangupPulse => {}
        }
        assert_doc_token(doc, kind, "CarPlayHidAction");
    }
}

fn verify_route_guidance_enums_in_doc(doc: &str) {
    for st in [
        CarPlayRouteState::NotSet,
        CarPlayRouteState::Active,
        CarPlayRouteState::Rerouting,
        CarPlayRouteState::Arrived,
        CarPlayRouteState::Paused,
        CarPlayRouteState::Cancelled,
    ] {
        match st {
            CarPlayRouteState::NotSet
            | CarPlayRouteState::Active
            | CarPlayRouteState::Rerouting
            | CarPlayRouteState::Arrived
            | CarPlayRouteState::Paused
            | CarPlayRouteState::Cancelled => {}
        }
        assert_doc_token(
            doc,
            serde_json::to_value(st).unwrap().as_str().unwrap(),
            "CarPlayRouteState",
        );
    }
    for u in [
        DistanceUnits::Kilometers,
        DistanceUnits::Miles,
        DistanceUnits::Meters,
        DistanceUnits::Yards,
        DistanceUnits::Feet,
    ] {
        match u {
            DistanceUnits::Kilometers
            | DistanceUnits::Miles
            | DistanceUnits::Meters
            | DistanceUnits::Yards
            | DistanceUnits::Feet => {}
        }
        assert_doc_token(
            doc,
            serde_json::to_value(u).unwrap().as_str().unwrap(),
            "DistanceUnits",
        );
    }
    for mv in [
        CarPlayManeuverType::NoTurn,
        CarPlayManeuverType::Straight,
        CarPlayManeuverType::SlightLeft,
        CarPlayManeuverType::Left,
        CarPlayManeuverType::SharpLeft,
        CarPlayManeuverType::SlightRight,
        CarPlayManeuverType::Right,
        CarPlayManeuverType::SharpRight,
        CarPlayManeuverType::UTurnLeft,
        CarPlayManeuverType::UTurnRight,
        CarPlayManeuverType::RoundaboutExit { exit_number: 1 },
        CarPlayManeuverType::MergeLeft,
        CarPlayManeuverType::MergeRight,
        CarPlayManeuverType::KeepLeft,
        CarPlayManeuverType::KeepRight,
        CarPlayManeuverType::OffRampLeft,
        CarPlayManeuverType::OffRampRight,
        CarPlayManeuverType::Arrive,
        CarPlayManeuverType::ArriveLeft,
        CarPlayManeuverType::ArriveRight,
        CarPlayManeuverType::OffRoute,
    ] {
        match mv {
            CarPlayManeuverType::NoTurn
            | CarPlayManeuverType::Straight
            | CarPlayManeuverType::SlightLeft
            | CarPlayManeuverType::Left
            | CarPlayManeuverType::SharpLeft
            | CarPlayManeuverType::SlightRight
            | CarPlayManeuverType::Right
            | CarPlayManeuverType::SharpRight
            | CarPlayManeuverType::UTurnLeft
            | CarPlayManeuverType::UTurnRight
            | CarPlayManeuverType::RoundaboutExit { .. }
            | CarPlayManeuverType::MergeLeft
            | CarPlayManeuverType::MergeRight
            | CarPlayManeuverType::KeepLeft
            | CarPlayManeuverType::KeepRight
            | CarPlayManeuverType::OffRampLeft
            | CarPlayManeuverType::OffRampRight
            | CarPlayManeuverType::Arrive
            | CarPlayManeuverType::ArriveLeft
            | CarPlayManeuverType::ArriveRight
            | CarPlayManeuverType::OffRoute => {}
        }
        let v = serde_json::to_value(mv).unwrap();
        assert_doc_token(doc, v["kind"].as_str().unwrap(), "CarPlayManeuverType");
    }
}

fn verify_call_hid_and_time_enums_in_doc(doc: &str) {
    for cs in [
        CallStatus::Idle,
        CallStatus::Dialing,
        CallStatus::Incoming,
        CallStatus::Active,
        CallStatus::Holding,
        CallStatus::Disconnecting,
    ] {
        match cs {
            CallStatus::Idle
            | CallStatus::Dialing
            | CallStatus::Incoming
            | CallStatus::Active
            | CallStatus::Holding
            | CallStatus::Disconnecting => {}
        }
        assert_doc_token(
            doc,
            serde_json::to_value(cs).unwrap().as_str().unwrap(),
            "CallStatus",
        );
    }
    for dir in [CallDirection::Incoming, CallDirection::Outgoing] {
        match dir {
            CallDirection::Incoming | CallDirection::Outgoing => {}
        }
        assert_doc_token(
            doc,
            serde_json::to_value(dir).unwrap().as_str().unwrap(),
            "CallDirection",
        );
    }
    for hm in [
        HidInputMode::Default,
        HidInputMode::Character,
        HidInputMode::Scrolling,
        HidInputMode::ScrollingWithCharacters,
        HidInputMode::DialPad,
    ] {
        match hm {
            HidInputMode::Default
            | HidInputMode::Character
            | HidInputMode::Scrolling
            | HidInputMode::ScrollingWithCharacters
            | HidInputMode::DialPad => {}
        }
        assert_doc_token(
            doc,
            serde_json::to_value(hm).unwrap().as_str().unwrap(),
            "HidInputMode",
        );
    }
    for ts in [
        TimeObservationSource::Iap2DeviceTime,
        TimeObservationSource::AirplayTimesync,
    ] {
        match ts {
            TimeObservationSource::Iap2DeviceTime | TimeObservationSource::AirplayTimesync => {}
        }
        assert_doc_token(
            doc,
            serde_json::to_value(ts).unwrap().as_str().unwrap(),
            "TimeObservationSource",
        );
    }
}

fn verify_doc_ndjson_examples(
    doc: &str,
    cmd_types: &BTreeSet<String>,
    evt_types: &BTreeSet<String>,
) {
    let mut doc_cmd_types = BTreeSet::new();
    let mut doc_evt_types = BTreeSet::new();
    let mut validated_doc_cmds = 0usize;
    let mut validated_doc_evts = 0usize;
    let mut pos = 0usize;
    while let Some(rel) = doc[pos..].find(r#"{"v":1,"#) {
        let start = pos + rel;
        let rest = &doc[start..];
        let end_offset = rest.find(['`', '\n', '\r']).unwrap_or(rest.len());
        let candidate = rest[..end_offset].trim();
        pos = start + end_offset;
        if candidate.contains("...") {
            continue;
        }
        if candidate.contains(r#""cmd":{"#) {
            let env = ContinuityEnvelope::from_ndjson_line(candidate).unwrap_or_else(|e| {
                panic!("docs/IPC_V1.md command example failed live parse: {candidate} -> {e}")
            });
            let ContinuityMessage::Command(ref cmd) = env.body else {
                panic!("expected command envelope for doc example: {candidate}");
            };
            let orig_val: serde_json::Value = serde_json::from_str(candidate).unwrap();
            let rt_cmd_val = serde_json::to_value(cmd).unwrap();
            assert_keys_survive(&orig_val["cmd"], &rt_cmd_val, candidate, "cmd");
            let ct = orig_val["cmd"]["type"].as_str().unwrap();
            doc_cmd_types.insert(ct.to_string());
            validated_doc_cmds += 1;
        } else if candidate.contains(r#""event":{"#) {
            let orig_val: serde_json::Value = serde_json::from_str(candidate).unwrap_or_else(|e| {
                panic!("docs/IPC_V1.md event example failed JSON parse: {candidate} -> {e}")
            });
            let parsed: TestEventWire = serde_json::from_str(candidate).unwrap_or_else(|e| {
                panic!(
                    "docs/IPC_V1.md event example failed live ContinuityEvent parse: {candidate} -> {e}"
                )
            });
            assert_eq!(parsed.v, CONTINUITY_API_VERSION);
            let reencoded = ContinuityEnvelope::event(parsed.ts_ms, parsed.event)
                .to_ndjson_line()
                .unwrap();
            let rt_val: serde_json::Value = serde_json::from_str(reencoded.trim()).unwrap();
            assert_eq!(
                rt_val, orig_val,
                "docs/IPC_V1.md event example drifted from live ContinuityEvent serialization: {candidate}"
            );
            let et = orig_val["event"]["type"].as_str().unwrap();
            doc_evt_types.insert(et.to_string());
            validated_doc_evts += 1;
        }
    }
    assert_eq!(
        &doc_cmd_types, cmd_types,
        "docs/IPC_V1.md concrete command examples must cover every v1 command type"
    );
    assert_eq!(
        &doc_evt_types, evt_types,
        "docs/IPC_V1.md concrete event examples must cover every v1 event type"
    );
    assert!(
        validated_doc_cmds >= 18,
        "expected >= 18 live-validated command examples in docs/IPC_V1.md, found {validated_doc_cmds}"
    );
    assert!(
        validated_doc_evts >= 13,
        "expected >= 13 live-validated event examples in docs/IPC_V1.md, found {validated_doc_evts}"
    );
}

#[test]
fn ipc_v1_doc_matches_live_serde_schemas_and_golden_fixtures() {
    let doc = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../docs/IPC_V1.md"));
    let cmd_fixture = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/ipc_v1_commands.ndjson"
    ));
    let evt_fixture = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/ipc_v1_events.ndjson"
    ));

    let cmd_types = verify_command_fixtures_in_doc(doc, cmd_fixture);
    let evt_types = verify_event_fixtures_in_doc(doc, evt_fixture);
    verify_exhaustive_commands_in_doc(doc);
    verify_exhaustive_events_in_doc(doc);
    verify_mode_and_input_enums_in_doc(doc);
    verify_route_guidance_enums_in_doc(doc);
    verify_call_hid_and_time_enums_in_doc(doc);
    verify_doc_ndjson_examples(doc, &cmd_types, &evt_types);
}
