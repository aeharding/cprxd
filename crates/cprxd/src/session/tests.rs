// SPDX-License-Identifier: GPL-3.0-or-later
//! Integration & unit tests for the `cprxd` session coordinator, Continuity IPC loop,
//! RTSP callbacks, HID sink observability, phone-time tracking, and OEM icon caching.

use super::rtsp_callbacks::snapshot_from_wire_modes;
use super::*;
use crate::airplay_features_for_config;
use crate::config::BtCoexMode;
use crate::ipc::{
    ContinuityCommand, ContinuityEnvelope, ContinuityEvent, Entity, OemIconDescriptor,
    PhoneTimeSample, SpeechMode, SpeechState, TimeObservationSource,
};
use cprx_hid::descriptors::{HID_KNOB_UUID, HID_TOUCH_UUID};
use cprx_hid::hid_bridge::HidOutputSink;
use cprx_rtsp::bplist;
use cprx_rtsp::events::ReverseEventSender;
use cprx_rtsp::server::{RtspCallbacks, WireModesState};

#[test]
fn oem_return_icon_preserves_call_tbt_speech_and_audio() {
    let modes = WireModesState {
        screen_entity: 1,
        screen_permanent: 1,
        main_audio_entity: 1,
        main_audio_permanent: 2,
        speech_entity: 1,
        speech_mode: 1,
        phone_call_entity: 1,
        turn_by_turn_entity: 1,
    };
    let snap = snapshot_from_wire_modes(&modes, true);
    assert_eq!(snap.screen_owner, Entity::Accessory);
    assert_eq!(snap.screen_permanent_owner, Entity::Accessory);
    assert!(!snap.screen_borrowed);
    assert_eq!(snap.main_audio_owner, Entity::Controller);
    assert_eq!(snap.main_audio_permanent_owner, Entity::Accessory);
    assert!(snap.main_audio_borrowed);
    assert_eq!(snap.phone_call, Some(Entity::Controller));
    assert_eq!(snap.turn_by_turn, Some(Entity::Controller));
    assert_eq!(
        snap.speech,
        Some(SpeechState {
            entity: Entity::Controller,
            mode: SpeechMode::Speaking,
        })
    );
}

#[test]
fn explicit_disconnect_suppresses_indefinitely_until_connect_session_while_pairing_stays_bounded() {
    let dir = std::env::temp_dir().join(format!("cprx-p03-test-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let store = Arc::new(Mutex::new(
        PairingStore::load_or_init(&dir.join("homekit.json")).unwrap(),
    ));
    let st = SharedRuntimeState::new(
        EnvConfig::from_env(),
        Arc::new(AtomicBool::new(false)),
        "02:11:22:33:44:56".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x56],
        "02:11:22:33:44:55".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x55],
        store,
        ActiveSessionControl::new(),
    );

    // 1) Standalone explicit DisconnectSession arms indefinite user_disconnected suppression
    assert!(!st.is_mdns_autoconnect_suppressed());
    st.handle_continuity_command(ContinuityCommand::DisconnectSession {
        clear_bt_last: false,
        bt_mac: Some("02:11:22:33:44:99".into()),
    });
    assert!(st.is_user_disconnected());
    assert!(st.is_mdns_autoconnect_suppressed());

    // Opening and canceling SetPairingMode afterward MUST NOT drop user_disconnected!
    st.set_pairing_mode_for(true, Duration::from_secs(60));
    assert!(st.is_mdns_autoconnect_suppressed());
    st.handle_continuity_command(ContinuityCommand::SetPairingMode { active: false });
    assert!(st.is_user_disconnected());
    assert!(st.is_mdns_autoconnect_suppressed());

    // Explicit ConnectSession clears user_disconnected immediately!
    st.handle_continuity_command(ContinuityCommand::ConnectSession {
        bt_mac: Some("02:11:22:33:44:99".into()),
    });
    assert!(!st.is_user_disconnected());
    assert!(!st.is_mdns_autoconnect_suppressed());

    // 2) Pair New Phone sequence: SetPairingMode(true) -> DisconnectSession -> SetPairingMode(false)
    //    MUST stay a bounded pairing hold and clear cleanly when pairing exits!
    st.set_pairing_mode_for(true, Duration::from_secs(60));
    st.handle_continuity_command(ContinuityCommand::DisconnectSession {
        clear_bt_last: false,
        bt_mac: Some("02:11:22:33:44:99".into()),
    });
    assert!(!st.is_user_disconnected());
    assert!(st.is_mdns_autoconnect_suppressed());
    st.handle_continuity_command(ContinuityCommand::SetPairingMode { active: false });
    assert!(!st.is_mdns_autoconnect_suppressed());

    // 3) Clear via fresh WifiCredentialsSent helper
    st.handle_continuity_command(ContinuityCommand::DisconnectSession {
        clear_bt_last: false,
        bt_mac: None,
    });
    assert!(st.is_user_disconnected());
    st.clear_mdns_autoconnect_suppression();
    assert!(!st.is_mdns_autoconnect_suppressed());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ios_wire_15_18_26_fixture_verifies_duck_db_opus_48k_radio_priority_and_pairing_rpcs() {
    use cprx_media::codecs::{AudioFormatSpec, DownlinkDecoder, UplinkEncoder};
    use cprx_media::mixer::{MixerCore, MixerLane, db_to_linear};

    let raw_fixture = include_str!("../../../../fixtures/ios_wire_15_18_26.json");
    let doc: serde_json::Value =
        serde_json::from_str(raw_fixture).expect("valid ios_wire_15_18_26.json fixture");

    // 1. Verify iOS 15/18/26 duckAudio dB -> linear gain conversion against MixerCore
    for case in doc["duck_audio_cases"].as_array().unwrap() {
        let db = case["volume_db"].as_f64().unwrap();
        let dur_ms = case["duration_ms"].as_f64().unwrap();
        let min_lin = case["expected_linear_min"].as_f64().unwrap() as f32;
        let max_lin = case["expected_linear_max"].as_f64().unwrap() as f32;

        let lin = db_to_linear(db);
        assert!(
            lin >= min_lin && lin <= max_lin,
            "db_to_linear({db}) = {lin:.4} not in [{min_lin}, {max_lin}]"
        );

        let mut mixer = MixerCore::new(false);
        mixer.on_duck_audio(db, dur_ms, 1_000);
        // Feed steady 10_000 media tone and advance past ramp duration (250 ms = 12_000 frames)
        let tone = vec![10_000i16; 480 * 2];
        let mut out = vec![0i16; 480 * 2];
        for step in 0..35u64 {
            mixer.push_pcm(MixerLane::Media, &tone, 1_000 + step * 10);
            let _ = mixer.mix_period(&mut out, 1_000 + step * 10);
        }
        let measured = f32::from(out[out.len() - 2]) / 10_000.0;
        assert!(
            measured >= min_lin && measured <= max_lin,
            "duckAudio {db} dB ({}): measured linear {measured:.4} not in [{min_lin}, {max_lin}]",
            case["ios_family"]
        );
    }

    // 2. Verify iOS 15/18/26 48 kHz omitted-spf (20 ms & 40 ms) and 24 kHz Opus decoding
    for case in doc["opus_48k_cases"].as_array().unwrap() {
        let mask = case["audio_format_mask"].as_u64().unwrap();
        let spf = case["spf_header"].as_u64().unwrap() as u32;
        let rate = case["sample_rate_hz"].as_u64().unwrap() as u32;
        let enc_samples = case["encode_frame_samples"].as_u64().unwrap() as usize;

        let spec = AudioFormatSpec::from_airplay_mask(mask).expect("valid Opus mask");
        assert_eq!(spec.sample_rate, rate);
        let mut enc = UplinkEncoder::new(spec, enc_samples as u32).unwrap();
        let mut dec = DownlinkDecoder::new(spec, spf).unwrap();

        let pcm_in: Vec<i16> = (0..enc_samples)
            .map(|i| (((i * 37) % 200) as i16 - 100) * 80)
            .collect();
        let mut opus_pkt = Vec::new();
        enc.encode(&pcm_in, &mut opus_pkt).unwrap();
        assert!(!opus_pkt.is_empty());

        let mut decoded_pcm = Vec::new();
        dec.decode(&opus_pkt, &mut decoded_pcm).unwrap();
        // Downlink Opus always decodes natively at 48,000 Hz regardless of negotiated wire rate
        // (16/24/48 kHz), eliminating linear upsampling aliasing.
        let expected_48k = ((enc_samples.min(960) as u64) * 48_000 / u64::from(rate)) as usize;
        assert_eq!(
            decoded_pcm.len(),
            expected_48k,
            "Opus case {} decoded unexpected 48 kHz sample count",
            case["ios_family"]
        );
    }

    // 3. Verify RadioPriority edges under --bt-coex-path=none (ZERO sysfs touches!)
    let dir = std::env::temp_dir().join(format!("cprx-ios-fix-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut cfg = EnvConfig::from_env();
    cfg.bt_coex_mode = BtCoexMode::None;
    cfg.homekit_path = dir.join("homekit.bin");
    cfg.bt_cache_path = dir.join("bt-last.txt");
    cprx_iap2::bt_cache::write_bt_last(&cfg.bt_cache_path, "02:11:22:33:44:55").unwrap();

    let mut store_init = PairingStore::load_or_init(&cfg.homekit_path).unwrap();
    let pk1 = PairingStore::generate_fresh(dir.join("k1.bin"))
        .unwrap()
        .public_key_bytes();
    let pk2 = PairingStore::generate_fresh(dir.join("k2.bin"))
        .unwrap()
        .public_key_bytes();
    store_init
        .upsert_controller("11111111-1111-4111-8111-111111111111".into(), pk1)
        .unwrap();
    store_init
        .upsert_controller("22222222-2222-4222-8222-222222222222".into(), pk2)
        .unwrap();
    assert_eq!(store_init.paired_count(), 2);

    let store = Arc::new(Mutex::new(store_init));
    let stop = Arc::new(AtomicBool::new(false));
    let st = SharedRuntimeState::new(
        cfg.clone(),
        Arc::clone(&stop),
        "02:11:22:33:44:56".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x56],
        "02:11:22:33:44:55".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x55],
        Arc::clone(&store),
        ActiveSessionControl::new(),
    );

    let mut last_wd_gen = 0u32;
    for step in doc["radio_priority_edges"].as_array().unwrap() {
        let action = step["action"].as_str().unwrap();
        let expected = step["expected_wifi_priority"].as_bool();
        match action {
            "mdns_ctrl_found" => {
                let (g, tr) = st
                    .bt_coex
                    .enter_off_if_needed("mdns_ctrl_found", &stop, || false);
                last_wd_gen = g.unwrap();
                if tr {
                    st.emit_radio_priority(true);
                }
            }
            "connect_watchdog" => {
                if st
                    .bt_coex
                    .restore_if_gen(last_wd_gen, "connect_watchdog", || false)
                {
                    log::inc_coex_watchdog();
                    st.emit_radio_priority(false);
                }
            }
            "post_wifi_creds" => {
                let g = st.bt_coex.allocate_handoff_gen();
                let (run_wd, tr) =
                    st.bt_coex
                        .set_off_for_handoff(g, "post_wifi_creds", &stop, || false);
                assert!(run_wd);
                if tr {
                    st.emit_radio_priority(true);
                }
            }
            "session_live" => {
                if st.bt_coex.enter_session_live(&stop) {
                    st.emit_radio_priority(true);
                }
            }
            "set_pairing_mode_true" => {
                st.handle_continuity_command(ContinuityCommand::SetPairingMode { active: true });
            }
            "set_pairing_mode_false" => {
                st.handle_continuity_command(ContinuityCommand::SetPairingMode { active: false });
            }
            "session_ended" => {
                st.restore_bt_coex("session_ended");
            }
            other => panic!("unexpected radio_priority_edges action {other}"),
        }
        let drained = st.continuity_out.drain_all();
        let got = drained.into_iter().find_map(|ev| match ev {
            ContinuityEvent::RadioPriority { wifi_priority } => Some(wifi_priority),
            _ => None,
        });
        assert_eq!(got, expected, "RadioPriority mismatch on action '{action}'");
    }

    // 4. Verify ForgetDevice removes target controller & bt-last.txt, suppresses mDNS
    st.handle_continuity_command(ContinuityCommand::ForgetDevice {
        bt_mac: Some("02:11:22:33:44:55".into()),
        controller_id: Some("11111111-1111-4111-8111-111111111111".into()),
    });
    assert!(st.is_mdns_autoconnect_suppressed());
    assert!(!cfg.bt_cache_path.exists());
    assert_eq!(store.lock().unwrap().paired_count(), 1);
    assert!(
        store
            .lock()
            .unwrap()
            .find_controller("22222222-2222-4222-8222-222222222222")
            .is_some()
    );

    // 5. Verify ClearPairings clears ALL remaining controllers from PairingStore AND does NOT
    //    leave a blank `user_disconnected=true` suppression trap blocking newly paired phones!
    st.handle_continuity_command(ContinuityCommand::ClearPairings);
    assert_eq!(store.lock().unwrap().paired_count(), 0);
    assert!(!st.is_user_disconnected());
    assert!(!st.is_mdns_autoconnect_suppressed());
    let reloaded = PairingStore::load_existing(&cfg.homekit_path).unwrap();
    assert_eq!(reloaded.paired_count(), 0);

    // 6. Verify DumpDiag emits bounded DiagDump (< 16 KiB) with recorded flight ring entries
    log::emit_boot_stage("fixture_diag_marker", Some("ok"));
    st.continuity_out.drain_all();
    st.handle_continuity_command(ContinuityCommand::DumpDiag);
    let diag_ev = st
        .continuity_out
        .drain_all()
        .into_iter()
        .find(|ev| matches!(ev, ContinuityEvent::DiagDump { .. }))
        .expect("DumpDiag must emit ContinuityEvent::DiagDump");
    let line = ContinuityEnvelope::event(999, diag_ev.clone())
        .to_ndjson_line()
        .expect("DiagDump line must stay <= 16 KiB");
    assert!(line.len() <= crate::ipc::MAX_IPC_LINE_BYTES);
    assert!(line.contains("fixture_diag_marker"));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn set_pairing_mode_suppresses_rtsp_tcp_reconnect_expires_on_timeout_and_logs() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    let dir = std::env::temp_dir().join(format!("cprx-pair-hold-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut cfg = EnvConfig::from_env();
    cfg.bt_coex_mode = BtCoexMode::None;
    cfg.homekit_path = dir.join("homekit.json");
    let store = Arc::new(Mutex::new(
        PairingStore::load_or_init(&cfg.homekit_path).unwrap(),
    ));
    let stop = Arc::new(AtomicBool::new(false));
    let session_ctl = ActiveSessionControl::new();

    let st = SharedRuntimeState::new(
        cfg,
        Arc::clone(&stop),
        "02:11:22:33:44:56".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x56],
        "02:11:22:33:44:55".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x55],
        Arc::clone(&store),
        session_ctl.clone(),
    );
    let rtsp_cb = Arc::new(DaemonRtspCallbacks {
        state: Arc::clone(&st),
    });
    assert!(!rtsp_cb.should_suppress_incoming_session());

    let free_port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    cprx_rtsp::server::spawn_rtsp_server(
        free_port,
        0,
        Arc::clone(&store),
        None,
        Arc::clone(&rtsp_cb) as Arc<dyn RtspCallbacks>,
        session_ctl,
        Arc::clone(&stop),
    )
    .unwrap();

    // 1) Simulate live Wi-Fi priority, then enter SetPairingMode(true) with short 120 ms timeout
    assert!(st.bt_coex.enter_session_live(&stop));
    st.set_pairing_mode_for(true, Duration::from_millis(120));

    assert!(st.is_mdns_autoconnect_suppressed());
    assert!(rtsp_cb.should_suppress_incoming_session());
    let evs = st.continuity_out.drain_all();
    assert!(evs.contains(&ContinuityEvent::RadioPriority {
        wifi_priority: false
    }));

    // 2) Real TCP reconnect to RTSP port MUST be dropped immediately while pairing_mode=true
    let mut peer = TcpStream::connect(("127.0.0.1", free_port)).unwrap();
    peer.set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let _ = peer.write_all(b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n");
    let mut buf = [0u8; 64];
    let closed = match peer.read(&mut buf) {
        Ok(0) => true,
        Err(_) => true,
        Ok(_) => false,
    };
    assert!(
        closed,
        "incoming RTSP TCP MUST be refused during pairing_mode=true"
    );

    let diag = log::snapshot_diag(0, 0);
    assert!(
        diag.lines.iter().any(
            |l| l.contains("pairing_mode=true: suppressing CarPlay auto-reconnect source=rtsp")
        ),
        "expected RTSP suppression marker in flight recorder: {:?}",
        diag.lines
    );

    // 3) After bounded pairing timeout expires, suppression MUST clear and OPTIONS returns 200 OK
    thread::sleep(Duration::from_millis(150));
    assert!(!st.is_mdns_autoconnect_suppressed());
    assert!(!rtsp_cb.should_suppress_incoming_session());

    let mut peer2 = TcpStream::connect(("127.0.0.1", free_port)).unwrap();
    peer2
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    peer2
        .write_all(b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n")
        .unwrap();
    let n = peer2.read(&mut buf).unwrap();
    assert!(
        std::str::from_utf8(&buf[..n])
            .unwrap_or("")
            .starts_with("RTSP/1.0 200 OK"),
        "RTSP server MUST accept connections again after pairing timeout expires"
    );

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn phone_time_tracks_sources_independently_replays_when_live_and_invalidates_on_teardown() {
    let dir = std::env::temp_dir().join(format!("cprxd-phone-time-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut cfg = EnvConfig::from_env_and_args(&[]).unwrap();
    cfg.bt_coex_mode = BtCoexMode::None;
    cfg.homekit_path = dir.join("homekit.bin");
    cfg.bt_cache_path = dir.join("bt-last.txt");

    let store = Arc::new(Mutex::new(
        PairingStore::load_or_init(&cfg.homekit_path).unwrap(),
    ));
    let stop = Arc::new(AtomicBool::new(false));
    let session_ctl = ActiveSessionControl::new();
    let st = SharedRuntimeState::new(
        cfg,
        Arc::clone(&stop),
        "02:11:22:33:44:56".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x56],
        "02:11:22:33:44:55".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x55],
        store,
        session_ctl,
    );
    let rtsp_cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };

    // 1) Teardown with no prior time observations emits NO spurious valid=false TimeObservation
    rtsp_cb.on_session_ended("idle_test");
    let idle_evs = st.continuity_out.drain_all();
    assert!(
        !idle_evs
            .iter()
            .any(|e| matches!(e, ContinuityEvent::TimeObservation { .. })),
        "must not emit spurious time_observation on teardown when none was ever observed"
    );

    // 2) Record two independent sources (order reversed to verify deterministic replay sorting)
    let ts_sample = PhoneTimeSample {
        source: TimeObservationSource::AirplayTimesync,
        observed_mono_ms: 2000,
        utc_ms: 1_765_315_200_123,
        utc_offset_min: None,
        dst_offset_min: None,
        uncertainty_ms: Some(4),
    };
    let iap2_sample = PhoneTimeSample {
        source: TimeObservationSource::Iap2DeviceTime,
        observed_mono_ms: 2010,
        utc_ms: 1_765_315_200_000,
        utc_offset_min: Some(-300),
        dst_offset_min: Some(60),
        uncertainty_ms: Some(1000),
    };
    st.record_phone_time(ts_sample);
    st.record_phone_time(iap2_sample);

    let emitted = st.continuity_out.drain_all();
    assert_eq!(emitted, vec![ts_sample.to_event(), iap2_sample.to_event()]);

    // 3) Late-joining control.sock client receives deterministic replay ONLY when session is active
    let init_idle = st.initial_control_events_inner(false);
    assert_eq!(init_idle.len(), 1);
    assert!(matches!(
        init_idle[0],
        ContinuityEvent::RadioPriority { .. }
    ));

    let init = st.initial_control_events_inner(true);
    assert_eq!(init.len(), 4);
    assert!(matches!(init[0], ContinuityEvent::RadioPriority { .. }));
    assert!(matches!(
        init[1],
        ContinuityEvent::SessionState {
            connected: true,
            ..
        }
    ));
    assert_eq!(init[2], iap2_sample.to_event());
    assert_eq!(init[3], ts_sample.to_event());

    // 4) Single-source invalidation clears only that source and is idempotent on repeat
    st.invalidate_phone_time_source(TimeObservationSource::AirplayTimesync);
    st.invalidate_phone_time_source(TimeObservationSource::AirplayTimesync);
    let inv1 = st.continuity_out.drain_all();
    assert_eq!(inv1.len(), 1);
    assert!(matches!(
        inv1[0],
        ContinuityEvent::TimeObservation {
            source: TimeObservationSource::AirplayTimesync,
            valid: false,
            utc_ms: None,
            utc_offset_min: None,
            dst_offset_min: None,
            uncertainty_ms: None,
            ..
        }
    ));

    // Remaining iAP2 source is still replayed to new clients
    let init2 = st.initial_control_events_inner(true);
    assert_eq!(init2.len(), 3);
    assert_eq!(init2[2], iap2_sample.to_event());

    // 5) Session teardown emits valid=false for remaining active source BEFORE SessionState(false)
    //    and clears cache so subsequent clients see zero stale phone time.
    rtsp_cb.on_session_ended("teardown");
    let end_evs = st.continuity_out.drain_all();
    let inv_pos = end_evs
        .iter()
        .position(|e| {
            matches!(
                e,
                ContinuityEvent::TimeObservation {
                    source: TimeObservationSource::Iap2DeviceTime,
                    valid: false,
                    utc_ms: None,
                    ..
                }
            )
        })
        .expect("expected valid=false TimeObservation for iap2_device_time on teardown");
    let disc_pos = end_evs
        .iter()
        .position(|e| {
            matches!(
                e,
                ContinuityEvent::SessionState {
                    connected: false,
                    ..
                }
            )
        })
        .expect("expected SessionState(false) on teardown");
    assert!(inv_pos < disc_pos);

    let after_end = st.initial_control_events_inner(true);
    assert!(
        !after_end
            .iter()
            .any(|e| matches!(e, ContinuityEvent::TimeObservation { .. })),
        "cache must be empty after teardown"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn explicit_disconnect_refuses_rtsp_and_clears_ctrl_inviter_until_connect_session() {
    use cprx_rtsp::mdns::CarPlayCtrlPeer;
    use std::io::{Read, Write};
    use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};

    let dir = std::env::temp_dir().join(format!("cprx-disc-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut cfg = EnvConfig::from_env();
    cfg.bt_coex_mode = BtCoexMode::None;
    cfg.homekit_path = dir.join("homekit.json");
    let store = Arc::new(Mutex::new(
        PairingStore::load_or_init(&cfg.homekit_path).unwrap(),
    ));
    let stop = Arc::new(AtomicBool::new(false));
    let session_ctl = ActiveSessionControl::new();
    let st = SharedRuntimeState::new(
        cfg,
        Arc::clone(&stop),
        "02:11:22:33:44:56".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x56],
        "02:11:22:33:44:55".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x55],
        Arc::clone(&store),
        session_ctl.clone(),
    );

    // Mock `_carplay-ctrl._tcp` peer HTTP listener
    let ctrl_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let ctrl_port = ctrl_listener.local_addr().unwrap().port();
    ctrl_listener.set_nonblocking(true).unwrap();
    let invite_hits = Arc::new(AtomicU32::new(0));
    let hits_t = Arc::clone(&invite_hits);
    let stop_t = Arc::clone(&stop);
    let _ctrl_srv = thread::spawn(move || {
        while !stop_t.load(Ordering::Relaxed) {
            match ctrl_listener.accept() {
                Ok((mut s, _)) => {
                    hits_t.fetch_add(1, Ordering::SeqCst);
                    let mut b = [0u8; 256];
                    let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
                    let _ = s.read(&mut b);
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                }
                Err(_) => thread::sleep(Duration::from_millis(10)),
            }
        }
    });

    let st_sup = Arc::clone(&st);
    let inviter = CarPlayCtrlInviter::spawn(
        [2, 0x11, 0x22, 0x33, 0x44, 0x56],
        0,
        session_ctl.clone(),
        Arc::clone(&stop),
        move || st_sup.is_mdns_autoconnect_suppressed(),
        |_| {},
    );
    st.set_ctrl_inviter(inviter.clone());

    let rtsp_cb = Arc::new(DaemonRtspCallbacks {
        state: Arc::clone(&st),
    });
    let rtsp_port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    cprx_rtsp::server::spawn_rtsp_server(
        rtsp_port,
        0,
        Arc::clone(&store),
        None,
        Arc::clone(&rtsp_cb) as Arc<dyn RtspCallbacks>,
        session_ctl,
        Arc::clone(&stop),
    )
    .unwrap();

    let peer = CarPlayCtrlPeer {
        instance: "BenchSE._carplay-ctrl._tcp.local".into(),
        bt_id: None,
        port: ctrl_port,
        addrs: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    };

    // 1) Explicit DisconnectSession wipes cached peers and suppresses BOTH RTSP and
    //    CarPlayCtrlInviter (even if another peer discovery races in while suppressed).
    inviter.pause_for(Duration::from_millis(50));
    inviter.on_peer(peer.clone());
    st.handle_continuity_command(ContinuityCommand::DisconnectSession {
        clear_bt_last: false,
        bt_mac: Some("02:11:22:33:44:99".into()),
    });
    thread::sleep(Duration::from_millis(120));
    assert_eq!(
        invite_hits.load(Ordering::SeqCst),
        0,
        "CarPlayCtrlInviter must not invite cached peer after DisconnectSession"
    );
    // Even a fresh peer fed directly into inviter while user_disconnected=true must not fire.
    inviter.on_peer(peer.clone());
    thread::sleep(Duration::from_millis(150));
    assert_eq!(
        invite_hits.load(Ordering::SeqCst),
        0,
        "CarPlayCtrlInviter must stay suppressed while user_disconnected=true"
    );
    st.handle_continuity_command(ContinuityCommand::DisconnectSession {
        clear_bt_last: false,
        bt_mac: Some("02:11:22:33:44:99".into()),
    });

    let mut tcp = TcpStream::connect(("127.0.0.1", rtsp_port)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_millis(400)))
        .unwrap();
    let _ = tcp.write_all(b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n");
    let mut buf = [0u8; 64];
    let refused = matches!(tcp.read(&mut buf), Ok(0) | Err(_));
    assert!(
        refused,
        "RTSP must refuse reconnect while user_disconnected"
    );

    let diag = log::snapshot_diag(0, 0);
    assert!(
        diag.lines
            .iter()
            .any(|l| l.contains("user_disconnected=true: suppressing CarPlay auto-reconnect")),
        "expected user_disconnected suppression marker in flight recorder: {:?}",
        diag.lines
    );

    // 2) ConnectSession clears suppression without firing stale pre-disconnect cache;
    //    RTSP returns 200 OK & new peer discovery invites immediately after probe closes!
    st.handle_continuity_command(ContinuityCommand::ConnectSession { bt_mac: None });
    thread::sleep(Duration::from_millis(120));
    assert_eq!(
        invite_hits.load(Ordering::SeqCst),
        0,
        "stale pre-disconnect peer must have been cleared by DisconnectSession"
    );
    let mut tcp2 = TcpStream::connect(("127.0.0.1", rtsp_port)).unwrap();
    tcp2.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    tcp2.write_all(b"OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n")
        .unwrap();
    let n = tcp2.read(&mut buf).unwrap();
    assert!(
        std::str::from_utf8(&buf[..n])
            .unwrap_or("")
            .starts_with("RTSP/1.0 200 OK")
    );
    // Close the pre-auth OPTIONS probe -> on_rtsp_closed(false) clears handshake invite pause!
    drop(tcp2);

    inviter.on_peer(peer);
    for _ in 0..40 {
        if invite_hits.load(Ordering::SeqCst) > 0 {
            break;
        }
        thread::sleep(Duration::from_millis(15));
    }
    assert!(
        invite_hits.load(Ordering::SeqCst) > 0,
        "CarPlayCtrlInviter must invite again after ConnectSession"
    );

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn hid_bridge_sink_returns_false_when_idle_and_logs_drops_and_parse_errors_rate_limited() {
    let dir = std::env::temp_dir().join(format!(
        "cprxd-hid-obs-test-{}-{}",
        std::process::id(),
        log::mono_us()
    ));
    let _ = std::fs::create_dir_all(&dir);
    let mut cfg = EnvConfig::from_env();
    cfg.homekit_path = dir.join("homekit.bin");
    cfg.bt_cache_path = dir.join("bt-last.txt");
    let store = Arc::new(Mutex::new(
        PairingStore::generate_fresh(cfg.homekit_path.clone()).unwrap(),
    ));
    let stop = Arc::new(AtomicBool::new(false));
    let st = SharedRuntimeState::new(
        cfg,
        stop,
        "02:11:22:33:44:57".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x57],
        "02:11:22:33:44:57".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x57],
        store,
        ActiveSessionControl::new(),
    );
    let sink = HidBridgeSink {
        state: Arc::clone(&st),
    };
    assert!(sink.wake_notifier().is_some());

    // No active session -> both touch & knob MUST return false (never wedging KnobCoalescer).
    assert!(!sink.send_knob_report(&[0, 0, 0, 1]));
    assert!(!sink.send_touch_report(&[1, 0, 0, 0, 0]));
    assert!(!sink.send_knob_report(&[0, 0, 0, 2]));
    sink.on_parse_error(b"M keyframe\x00bad");
    sink.on_parse_error(b"T 1 999 240");

    let diag = log::snapshot_diag(0, 0);
    assert!(
        diag.lines
            .iter()
            .any(|l| l.contains("HID_DROP_NO_SESSION: kind=knob suppressed=0")),
        "expected HID_DROP_NO_SESSION marker in flight recorder: {:?}",
        diag.lines
    );
    assert!(
        diag.lines
            .iter()
            .any(|l| l.contains("HID_PARSE_ERR: len=14 preview=\"M keyframe.bad\" suppressed=0")),
        "expected sanitized HID_PARSE_ERR marker in flight recorder: {:?}",
        diag.lines
    );
    // Verify rate limiter suppressed back-to-back repeats instead of spamming.
    let limits = st.hid_log_limits.lock().unwrap();
    assert_eq!(limits.suppressed_drops, 2);
    assert_eq!(limits.suppressed_parse_errs, 1);
    drop(limits);

    // Verify ReverseEventSender::send_hid_report returns true while open and false after close.
    let tx = ReverseEventSender::new();
    assert!(tx.send_hid_report(HID_KNOB_UUID, &[0, 0, 0, 1]));
    assert!(tx.send_touch_hid_report(HID_TOUCH_UUID, &[1, 0, 0, 0, 0], true));
    tx.close();
    assert!(!tx.send_hid_report(HID_KNOB_UUID, &[0, 0, 0, 1]));
    assert!(!tx.send_touch_hid_report(HID_TOUCH_UUID, &[1, 0, 0, 0, 0], true));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn oem_icons_monotonic_gen_invalidates_info_cache_and_logs_empty_ready_err() {
    use crate::oem_icons::png_crc32;

    fn make_valid_png_with_idat(px: u32, payload_byte: u8) -> Vec<u8> {
        let mut out = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(b"IHDR");
        ihdr.extend_from_slice(&px.to_be_bytes());
        ihdr.extend_from_slice(&px.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        out.extend_from_slice(&13u32.to_be_bytes());
        out.extend_from_slice(&ihdr);
        out.extend_from_slice(&png_crc32(&ihdr).to_be_bytes());

        let idat = [b'I', b'D', b'A', b'T', 0x78, 0x9c, payload_byte, 0x00, 0x01];
        out.extend_from_slice(&((idat.len() - 4) as u32).to_be_bytes());
        out.extend_from_slice(&idat);
        out.extend_from_slice(&png_crc32(&idat).to_be_bytes());

        out.extend_from_slice(&0u32.to_be_bytes());
        out.extend_from_slice(b"IEND");
        out.extend_from_slice(&png_crc32(b"IEND").to_be_bytes());
        out
    }

    let dir = std::env::temp_dir().join(format!(
        "cprxd-oem-gen-test-{}-{}",
        std::process::id(),
        log::mono_us()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let mut cfg = EnvConfig::from_env();
    cfg.homekit_path = dir.join("homekit.bin");
    cfg.bt_cache_path = dir.join("bt-last.txt");
    cfg.oem_icon_dir = dir.join("empty-assets");
    assert!(cfg.advertise_aac_lc, "AAC-LC 102 must default on");
    assert!(!cfg.touch_resample, "touch_resample must default off");
    assert!(cfg.mfi_sap_bit26, "MFi-SAP bit 26 must default on");
    assert_eq!(
        airplay_features_for_config(false, true) & crate::AIRPLAY_FEATURE_AUDIO_AAC_LC,
        0
    );
    assert_ne!(
        airplay_features_for_config(true, true) & crate::AIRPLAY_FEATURE_AUDIO_AAC_LC,
        0
    );
    assert_ne!(
        airplay_features_for_config(false, true) & crate::AIRPLAY_FEATURE_MFI_SAP_V1,
        0
    );
    assert_eq!(
        airplay_features_for_config(false, false) & crate::AIRPLAY_FEATURE_MFI_SAP_V1,
        0
    );
    assert_eq!(
        airplay_features_for_config(true, false) & crate::AIRPLAY_FEATURE_MFI_SAP_V1,
        0
    );

    let store = Arc::new(Mutex::new(
        PairingStore::generate_fresh(cfg.homekit_path.clone()).unwrap(),
    ));
    let st = SharedRuntimeState::new(
        cfg,
        Arc::new(AtomicBool::new(false)),
        "02:11:22:33:44:58".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x58],
        "02:11:22:33:44:58".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x58],
        store,
        ActiveSessionControl::new(),
    );
    let rtsp_cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };
    assert!(rtsp_cb.hid_ack_wake().is_some());

    // 1) GET /info with 0 icons must log OEM_ICONS_EMPTY loudly and include stream_type=102 by default
    let empty_info = rtsp_cb.info_bplist_bytes();
    let dec_empty = bplist::decode(&empty_info).expect("decode empty-icon /info");
    assert!(dec_empty.get("oemIcons").is_none());
    let fmts = dec_empty
        .get("audioFormats")
        .and_then(cprx_rtsp::bplist::Plist::as_array)
        .unwrap();
    assert_eq!(fmts.len(), 9);
    assert!(
        fmts.iter()
            .any(|f| f.get("type").and_then(cprx_rtsp::bplist::Plist::as_u64) == Some(102)),
        "default GET /info must include MainHighAudio stream_type=102"
    );

    // 2) SetOemIcons with 1 valid icon + 1 missing icon logs both OEM_ICON_ERR & OEM_ICONS_READY
    let icon_a = dir.join("icon-a-120.png");
    let icon_b = dir.join("icon-b-120.png");
    let bytes_a = make_valid_png_with_idat(120, 0x63);
    let bytes_b = make_valid_png_with_idat(120, 0x77);
    std::fs::write(&icon_a, &bytes_a).unwrap();
    std::fs::write(&icon_b, &bytes_b).unwrap();

    st.handle_continuity_command(ContinuityCommand::SetOemIcons {
        label: "Vehicle".into(),
        icons: vec![
            OemIconDescriptor {
                width_px: 120,
                height_px: 120,
                prerendered: true,
                path: Some(icon_a.to_string_lossy().into_owned()),
                byte_len: bytes_a.len(),
            },
            OemIconDescriptor {
                width_px: 180,
                height_px: 180,
                prerendered: true,
                path: Some(
                    dir.join("does-not-exist.png")
                        .to_string_lossy()
                        .into_owned(),
                ),
                byte_len: 0,
            },
        ],
    });
    assert_eq!(st.oem_icons_gen.load(Ordering::Acquire), 1);
    let info_a = rtsp_cb.info_bplist_bytes();
    assert!(
        info_a
            .windows(bytes_a.len())
            .any(|w| w == bytes_a.as_slice())
    );

    // 3) Replacing 1 icon with a DIFFERENT 1 icon (same count=1, same label="Vehicle") MUST
    //    bump oem_icons_gen and invalidate info_cache!
    st.handle_continuity_command(ContinuityCommand::SetOemIcons {
        label: "Vehicle".into(),
        icons: vec![OemIconDescriptor {
            width_px: 120,
            height_px: 120,
            prerendered: true,
            path: Some(icon_b.to_string_lossy().into_owned()),
            byte_len: bytes_b.len(),
        }],
    });
    assert_eq!(st.oem_icons_gen.load(Ordering::Acquire), 2);
    let info_b = rtsp_cb.info_bplist_bytes();
    assert_ne!(info_a, info_b);
    assert!(
        info_b
            .windows(bytes_b.len())
            .any(|w| w == bytes_b.as_slice())
    );

    // 4) on_disable_bluetooth emits explicit action log & ContinuityEvent::DisableBluetooth
    rtsp_cb.on_disable_bluetooth("aa:bb:cc:dd:ee:ff");
    let evs = st.continuity_out.drain_all();
    assert!(evs.iter().any(|e| matches!(
        e,
        ContinuityEvent::DisableBluetooth { device_id } if device_id == "aa:bb:cc:dd:ee:ff"
    )));

    let diag = log::snapshot_diag(0, 0);
    assert!(
        diag.lines.iter().any(|l| l.contains("OEM_ICONS_EMPTY:")),
        "expected OEM_ICONS_EMPTY in flight recorder: {:?}",
        diag.lines
    );
    assert!(
        diag.lines
            .iter()
            .any(|l| l.contains("OEM_ICON_ERR: source=ipc")),
        "expected OEM_ICON_ERR in flight recorder: {:?}",
        diag.lines
    );
    assert!(
        diag.lines
            .iter()
            .any(|l| l.contains("OEM_ICONS_READY: source=ipc label=\"Vehicle\" count=1")),
        "expected OEM_ICONS_READY in flight recorder: {:?}",
        diag.lines
    );
    assert!(
        diag.lines
            .iter()
            .any(|l| l.contains("DISABLE_BLUETOOTH: device_id=aa:bb:cc:dd:ee:ff action=")),
        "expected explicit DISABLE_BLUETOOTH action log: {:?}",
        diag.lines
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn continuity_loop_wakes_immediately_on_eventfd_for_commands_and_events() {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;

    let dir = std::env::temp_dir().join(format!(
        "cprxd-ctl-poll-{}-{}",
        std::process::id(),
        log::mono_us()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    let mut cfg = EnvConfig::from_env();
    cfg.bt_coex_mode = BtCoexMode::None;
    cfg.homekit_path = dir.join("homekit.bin");
    cfg.bt_cache_path = dir.join("bt-last.txt");
    cfg.control_sock = dir.join("control.sock");

    let store = Arc::new(Mutex::new(
        PairingStore::generate_fresh(cfg.homekit_path.clone()).unwrap(),
    ));
    let stop = Arc::new(AtomicBool::new(false));
    let st = SharedRuntimeState::new(
        cfg.clone(),
        Arc::clone(&stop),
        "02:11:22:33:44:59".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x59],
        "02:11:22:33:44:59".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x59],
        store,
        ActiveSessionControl::new(),
    );

    spawn_continuity_loop(Arc::clone(&st), Arc::clone(&stop));
    for _ in 0..40 {
        if cfg.control_sock.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(cfg.control_sock.exists(), "control.sock must be bound");

    // 1) Connect -> listener fd wakes poll(2) immediately and sends Hello + RadioPriority (< 150 ms vs 500 ms timeout)
    let t_conn = Instant::now();
    let mut client = {
        let deadline = Instant::now() + Duration::from_millis(250);
        loop {
            match UnixStream::connect(&cfg.control_sock) {
                Ok(s) => break s,
                Err(e)
                    if e.kind() == std::io::ErrorKind::ConnectionRefused
                        && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(e) => panic!("failed to connect to control.sock: {e}"),
            }
        }
    };
    client
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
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

    // 2) Send SetNightMode -> client fd wakes poll(2) immediately and returns NightModeAck (< 150 ms)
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

    // 3) Push outbound event from another thread -> WakeNotifier wakes poll(2) immediately (< 150 ms)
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

    // 4) Shutdown wake removes control.sock well below the 500 ms poll timeout
    let t_stop = Instant::now();
    stop.store(true, Ordering::SeqCst);
    st.signal_shutdown_wakes();
    for _ in 0..40 {
        if !cfg.control_sock.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(5));
    }
    assert!(
        !cfg.control_sock.exists() && t_stop.elapsed().as_millis() < 250,
        "cprx-control did not exit promptly on wake-signaled shutdown"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn post_creds_rfcomm_waiter_wakes_immediately_and_isolates_generations() {
    let waiter = Arc::new(PostCredsRfcommWaiter::default());

    // 1) Pre-signaled close (RfcommClosed arrived before waiter entered wait) -> returns immediately!
    waiter.arm(1);
    waiter.notify_closed();
    let t0 = Instant::now();
    assert!(waiter.wait_until_closed(1, Duration::from_millis(500), || false));
    assert!(t0.elapsed() < Duration::from_millis(50));

    // 2) Concurrent notify_closed wakes blocked waiter immediately (< 100 ms vs 550 ms cap)
    waiter.arm(2);
    let w2 = Arc::clone(&waiter);
    let t1 = Instant::now();
    let handle = thread::spawn(move || {
        thread::sleep(Duration::from_millis(15));
        w2.notify_closed();
    });
    assert!(waiter.wait_until_closed(2, Duration::from_millis(550), || false));
    handle.join().unwrap();
    assert!(t1.elapsed() < Duration::from_millis(150));

    // 3) Re-arming a newer generation cancels stale waiter cleanly (returns false immediately)
    waiter.arm(3);
    let w3 = Arc::clone(&waiter);
    let t2 = Instant::now();
    let handle2 = thread::spawn(move || {
        thread::sleep(Duration::from_millis(15));
        w3.arm(4);
    });
    assert!(!waiter.wait_until_closed(3, Duration::from_millis(550), || false));
    handle2.join().unwrap();
    assert!(t2.elapsed() < Duration::from_millis(150));

    // 4) Unsignaled wait caps cleanly at timeout
    waiter.arm(5);
    let t3 = Instant::now();
    assert!(!waiter.wait_until_closed(5, Duration::from_millis(35), || false));
    assert!(t3.elapsed() >= Duration::from_millis(30));
    assert!(t3.elapsed() < Duration::from_millis(200));
}

#[test]
fn forget_device_prunes_hap_controller_via_bt_map_and_single_controller_fallback() {
    use super::bt_map::{BtControllerMap, map_path_for_homekit};

    let dir = std::env::temp_dir().join(format!(
        "cprxd-forget-hap-map-{}-{}",
        std::process::id(),
        log::mono_us()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut cfg = EnvConfig::from_env();
    cfg.bt_coex_mode = BtCoexMode::None;
    cfg.homekit_path = dir.join("homekit.bin");
    cfg.bt_cache_path = dir.join("bt-last.txt");
    let map_path = map_path_for_homekit(&cfg.homekit_path);

    let cid_a = "11111111-1111-4111-8111-111111111111";
    let cid_b = "22222222-2222-4222-8222-222222222222";
    let mac_a = "AA:BB:CC:DD:EE:01";
    let mac_b = "AA:BB:CC:DD:EE:02";
    let mac_unpaired = "AA:BB:CC:DD:EE:99";

    let mut store_init = PairingStore::load_or_init(&cfg.homekit_path).unwrap();
    let pk_a = PairingStore::generate_fresh(dir.join("ka.bin"))
        .unwrap()
        .public_key_bytes();
    let pk_b = PairingStore::generate_fresh(dir.join("kb.bin"))
        .unwrap()
        .public_key_bytes();
    store_init.upsert_controller(cid_a.into(), pk_a).unwrap();
    store_init.upsert_controller(cid_b.into(), pk_b).unwrap();
    // Binary homekit.bin stays exact 102 + 49 * 2 = 200 bytes
    assert_eq!(std::fs::metadata(&cfg.homekit_path).unwrap().len(), 200);

    let store = Arc::new(Mutex::new(store_init));
    let st = SharedRuntimeState::new(
        cfg.clone(),
        Arc::new(AtomicBool::new(false)),
        "02:11:22:33:44:56".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x56],
        "02:11:22:33:44:55".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x55],
        Arc::clone(&store),
        ActiveSessionControl::new(),
    );
    let rtsp_cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };

    // 1) Pair-Verify associates each phone's BT MAC -> HAP controller_id in bt-controller-map.txt
    //    without altering homekit.bin binary size.
    st.record_bt_peer_mac(mac_a);
    rtsp_cb.on_pair_verify_ok(cid_a);
    st.record_bt_peer_mac(mac_b);
    rtsp_cb.on_pair_verify_ok(cid_b);
    assert_eq!(std::fs::metadata(&cfg.homekit_path).unwrap().len(), 200);
    let map = BtControllerMap::load(&map_path).unwrap();
    assert_eq!(map.lookup_by_mac(mac_a).as_deref(), Some(cid_a));
    assert_eq!(map.lookup_by_mac(mac_b).as_deref(), Some(cid_b));

    // Direct Wi-Fi reconnect from Phone A (without fresh BT ACL, while bt-last.txt points to
    // Phone B) must NOT overwrite Phone B's mapping!
    cprx_iap2::bt_cache::write_bt_last(&cfg.bt_cache_path, mac_b).unwrap();
    *st.last_bt_peer_mac.lock().unwrap() = None;
    rtsp_cb.on_pair_verify_ok(cid_a);
    let map_after_wifi = BtControllerMap::load(&map_path).unwrap();
    assert_eq!(map_after_wifi.lookup_by_mac(mac_a).as_deref(), Some(cid_a));
    assert_eq!(map_after_wifi.lookup_by_mac(mac_b).as_deref(), Some(cid_b));

    // 2) ForgetDevice { bt_mac: Some(mac_a), controller_id: None } prunes ONLY Phone A's HAP key,
    //    shrinks homekit.bin 200 B -> 151 B, keeps Phone B intact, and suppresses auto-reconnect.
    st.handle_continuity_command(ContinuityCommand::ForgetDevice {
        bt_mac: Some(mac_a.to_ascii_lowercase()),
        controller_id: None,
    });
    assert_eq!(store.lock().unwrap().paired_count(), 1);
    assert!(store.lock().unwrap().find_controller(cid_a).is_none());
    assert!(store.lock().unwrap().find_controller(cid_b).is_some());
    assert_eq!(std::fs::metadata(&cfg.homekit_path).unwrap().len(), 151);
    assert!(st.is_user_disconnected());
    let map_after_a = BtControllerMap::load(&map_path).unwrap();
    assert_eq!(map_after_a.lookup_by_mac(mac_a), None);
    assert_eq!(map_after_a.lookup_by_mac(mac_b).as_deref(), Some(cid_b));

    // 3) Forgetting an unrelated BT-only phone when the sole HAP controller is explicitly mapped
    //    to Phone B must NOT wipe Phone B's HAP key!
    st.handle_continuity_command(ContinuityCommand::ForgetDevice {
        bt_mac: Some(mac_unpaired.into()),
        controller_id: None,
    });
    assert_eq!(store.lock().unwrap().paired_count(), 1);
    assert!(store.lock().unwrap().find_controller(cid_b).is_some());
    assert_eq!(std::fs::metadata(&cfg.homekit_path).unwrap().len(), 151);

    // 4) Forgetting Phone B removes the last HAP controller (151 B -> 102 B), unlinks
    //    bt-controller-map.txt, and clears user_disconnected so no blank suppression trap remains!
    st.handle_continuity_command(ContinuityCommand::ForgetDevice {
        bt_mac: Some(mac_b.into()),
        controller_id: None,
    });
    assert_eq!(store.lock().unwrap().paired_count(), 0);
    assert_eq!(std::fs::metadata(&cfg.homekit_path).unwrap().len(), 102);
    assert!(!map_path.exists());
    assert!(!st.is_user_disconnected());
    assert!(!st.is_mdns_autoconnect_suppressed());

    // 5) Legacy pre-map single-controller fallback: 1 controller in homekit.bin (151 B), ZERO
    //    bt-controller-map.txt on disk -> ForgetDevice { bt_mac: Some(...), controller_id: None }
    //    prunes the sole HAP key cleanly down to 102 B and clears suppression!
    store
        .lock()
        .unwrap()
        .upsert_controller(cid_a.into(), pk_a)
        .unwrap();
    assert_eq!(std::fs::metadata(&cfg.homekit_path).unwrap().len(), 151);
    assert!(!map_path.exists());
    st.handle_continuity_command(ContinuityCommand::ForgetDevice {
        bt_mac: Some(mac_a.into()),
        controller_id: None,
    });
    assert_eq!(store.lock().unwrap().paired_count(), 0);
    assert_eq!(std::fs::metadata(&cfg.homekit_path).unwrap().len(), 102);
    assert!(!st.is_user_disconnected());
    assert!(!st.is_mdns_autoconnect_suppressed());
    let reloaded = PairingStore::load_existing(&cfg.homekit_path).unwrap();
    assert_eq!(reloaded.paired_count(), 0);

    // 6) ClearPairings removes bt-controller-map.txt too.
    store
        .lock()
        .unwrap()
        .upsert_controller(cid_a.into(), pk_a)
        .unwrap();
    st.record_bt_peer_mac(mac_a);
    rtsp_cb.on_pair_verify_ok(cid_a);
    assert!(map_path.exists());
    st.handle_continuity_command(ContinuityCommand::ClearPairings);
    assert!(!map_path.exists());
    assert_eq!(st.lookup_controller_for_mac(mac_a), None);
    assert_eq!(st.lookup_mac_for_controller(cid_a), None);
    assert_eq!(store.lock().unwrap().paired_count(), 0);
    assert_eq!(std::fs::metadata(&cfg.homekit_path).unwrap().len(), 102);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bt_controller_map_cache_serves_lookups_without_disk_io_and_syncs_mutations() {
    use super::bt_map::{BtControllerMap, map_path_for_homekit};

    let dir = std::env::temp_dir().join(format!(
        "cprxd-bt-map-cache-{}-{}",
        std::process::id(),
        log::mono_us()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut cfg = EnvConfig::from_env();
    cfg.bt_coex_mode = BtCoexMode::None;
    cfg.homekit_path = dir.join("homekit.bin");
    cfg.bt_cache_path = dir.join("bt-last.txt");
    let map_path = map_path_for_homekit(&cfg.homekit_path);

    let cid_a = "11111111-1111-4111-8111-111111111111";
    let cid_b = "22222222-2222-4222-8222-222222222222";
    let mac_a = "AA:BB:CC:DD:EE:01";
    let mac_b = "AA:BB:CC:DD:EE:02";

    let mut store_init = PairingStore::load_or_init(&cfg.homekit_path).unwrap();
    let pk_a = PairingStore::generate_fresh(dir.join("ka.bin"))
        .unwrap()
        .public_key_bytes();
    let pk_b = PairingStore::generate_fresh(dir.join("kb.bin"))
        .unwrap()
        .public_key_bytes();
    store_init.upsert_controller(cid_a.into(), pk_a).unwrap();
    store_init.upsert_controller(cid_b.into(), pk_b).unwrap();

    // Pre-populate bt-controller-map.txt on disk BEFORE SharedRuntimeState::new()
    let mut seed_map = BtControllerMap::default();
    assert!(seed_map.upsert(mac_a, cid_a));
    seed_map.save_atomic(&map_path).unwrap();

    let store = Arc::new(Mutex::new(store_init));
    let st = SharedRuntimeState::new(
        cfg.clone(),
        Arc::new(AtomicBool::new(false)),
        "02:11:22:33:44:56".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x56],
        "02:11:22:33:44:55".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x55],
        Arc::clone(&store),
        ActiveSessionControl::new(),
    );

    // 1) Delete bt-controller-map.txt and replace it with an unreadable symlink (which
    //    BtControllerMap::load strictly refuses). Lookups MUST still succeed purely from the
    //    in-memory cache with ZERO disk access!
    std::fs::remove_file(&map_path).unwrap();
    let decoy = dir.join("decoy.txt");
    std::fs::write(&decoy, "decoy\n").unwrap();
    std::os::unix::fs::symlink(&decoy, &map_path).unwrap();
    assert!(BtControllerMap::load(&map_path).is_err());
    assert_eq!(st.lookup_controller_for_mac(mac_a).as_deref(), Some(cid_a));
    assert_eq!(st.lookup_mac_for_controller(cid_a).as_deref(), Some(mac_a));
    assert_eq!(st.lookup_controller_for_mac(mac_b), None);

    // 2) Startup against a symlink/unreadable bt-controller-map.txt cleanly falls back to empty.
    let st_fallback = SharedRuntimeState::new(
        cfg.clone(),
        Arc::new(AtomicBool::new(false)),
        "02:11:22:33:44:56".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x56],
        "02:11:22:33:44:55".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x55],
        Arc::clone(&store),
        ActiveSessionControl::new(),
    );
    assert_eq!(st_fallback.lookup_controller_for_mac(mac_a), None);

    // Remove the symlink so subsequent mutations can persist normally to disk.
    std::fs::remove_file(&map_path).unwrap();

    // 3) associate_verified_controller updates BOTH in-memory cache and on-disk file, and
    //    lookups remain pure in-memory even if the file is removed afterwards.
    st.record_bt_peer_mac(mac_b);
    st.associate_verified_controller(cid_b);
    assert_eq!(st.lookup_controller_for_mac(mac_a).as_deref(), Some(cid_a));
    assert_eq!(st.lookup_controller_for_mac(mac_b).as_deref(), Some(cid_b));
    assert_eq!(st.lookup_mac_for_controller(cid_b).as_deref(), Some(mac_b));
    let persisted = BtControllerMap::load(&map_path).unwrap();
    assert_eq!(persisted.lookup_by_mac(mac_a).as_deref(), Some(cid_a));
    assert_eq!(persisted.lookup_by_mac(mac_b).as_deref(), Some(cid_b));

    std::fs::remove_file(&map_path).unwrap();
    assert_eq!(st.lookup_controller_for_mac(mac_b).as_deref(), Some(cid_b));
    assert_eq!(st.lookup_mac_for_controller(cid_b).as_deref(), Some(mac_b));

    // 4) ForgetDevice mutates BOTH the in-memory cache and disk atomically.
    st.handle_continuity_command(ContinuityCommand::ForgetDevice {
        bt_mac: Some(mac_a.into()),
        controller_id: None,
    });
    assert_eq!(st.lookup_controller_for_mac(mac_a), None);
    assert_eq!(st.lookup_mac_for_controller(cid_a), None);
    assert_eq!(st.lookup_controller_for_mac(mac_b).as_deref(), Some(cid_b));
    let after_forget = BtControllerMap::load(&map_path).unwrap();
    assert_eq!(after_forget.lookup_by_mac(mac_a), None);
    assert_eq!(after_forget.lookup_by_mac(mac_b).as_deref(), Some(cid_b));

    // 5) ClearPairings clears BOTH the in-memory cache and on-disk file.
    st.handle_continuity_command(ContinuityCommand::ClearPairings);
    assert_eq!(st.lookup_controller_for_mac(mac_b), None);
    assert_eq!(st.lookup_mac_for_controller(cid_b), None);
    assert!(!map_path.exists());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn forget_device_zero_controllers_blocks_mdns_invite_and_rtsp_pair_setup_until_bt_handoff() {
    use cprx_rtsp::mdns::CarPlayCtrlPeer;
    use std::io::{Read, Write};
    use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};

    let dir = std::env::temp_dir().join(format!(
        "cprxd-forget-pair-gate-{}-{}",
        std::process::id(),
        log::mono_us()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut cfg = EnvConfig::from_env();
    cfg.bt_coex_mode = BtCoexMode::None;
    cfg.homekit_path = dir.join("homekit.bin");
    cfg.bt_cache_path = dir.join("bt-last.txt");

    let cid_a = "11111111-1111-4111-8111-111111111111";
    let mac_a = "02:AA:BB:CC:DD:01";
    let mac_b = "02:AA:BB:CC:DD:02";
    let ip_a = IpAddr::V4(Ipv4Addr::new(192, 168, 100, 114));
    let ip_b = IpAddr::V4(Ipv4Addr::new(192, 168, 100, 103));

    let mut store_init = PairingStore::load_or_init(&cfg.homekit_path).unwrap();
    let pk_a = PairingStore::generate_fresh(dir.join("ka.bin"))
        .unwrap()
        .public_key_bytes();
    store_init.upsert_controller(cid_a.into(), pk_a).unwrap();

    let store = Arc::new(Mutex::new(store_init));
    let stop = Arc::new(AtomicBool::new(false));
    let session_ctl = ActiveSessionControl::new();
    let st = SharedRuntimeState::new(
        cfg.clone(),
        Arc::clone(&stop),
        "02:11:22:33:44:56".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x56],
        "02:11:22:33:44:55".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x55],
        Arc::clone(&store),
        session_ctl.clone(),
    );
    let rtsp_cb = Arc::new(DaemonRtspCallbacks {
        state: Arc::clone(&st),
    });

    // Establish Phone A mapping and active session peer, then ForgetDevice(Phone A) -> 0 controllers.
    st.record_bt_peer_mac(mac_a);
    rtsp_cb.on_verified_session_peer(cid_a, ip_a);
    rtsp_cb.on_pair_verify_ok(cid_a);
    st.handle_continuity_command(ContinuityCommand::ForgetDevice {
        bt_mac: Some(mac_a.into()),
        controller_id: None,
    });
    assert_eq!(store.lock().unwrap().paired_count(), 0);
    assert!(!st.is_user_disconnected());
    assert!(!st.is_pair_setup_allowed());
    assert!(!st.can_advertise_mdns());

    let peer_a = CarPlayCtrlPeer {
        instance: "PhoneA._carplay-ctrl._tcp.local".into(),
        bt_id: Some(mac_a.into()),
        port: 50507,
        addrs: vec![ip_a],
    };
    let peer_unidentified = CarPlayCtrlPeer {
        instance: "Unknown._carplay-ctrl._tcp.local".into(),
        bt_id: None,
        port: 50508,
        addrs: vec![ip_b],
    };
    assert!(
        !st.should_invite_mdns_peer(&peer_a),
        "forgotten phone lingering on Wi-Fi must NEVER be invited over mDNS"
    );
    assert!(
        !st.should_invite_mdns_peer(&peer_unidentified),
        "unsolicited Wi-Fi peer must NEVER be invited when paired_count == 0 without BT handoff"
    );

    // Spawn live RTSP server and prove POST /pair-setup over Wi-Fi is refused with 503!
    let rtsp_port = TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    cprx_rtsp::server::spawn_rtsp_server(
        rtsp_port,
        0,
        Arc::clone(&store),
        None,
        Arc::clone(&rtsp_cb) as Arc<dyn RtspCallbacks>,
        session_ctl,
        Arc::clone(&stop),
    )
    .unwrap();

    // Minimal TLV8 Pair-Setup M1 body: Method=0x00, State=0x01
    let m1_body = [0x00u8, 0x01, 0x00, 0x06, 0x01, 0x01];
    let send_pair_setup = || -> String {
        let mut s = TcpStream::connect(("127.0.0.1", rtsp_port)).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let req = format!(
            "POST /pair-setup RTSP/1.0\r\nCSeq: 1\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
            m1_body.len()
        );
        s.write_all(req.as_bytes()).unwrap();
        s.write_all(&m1_body).unwrap();
        let mut buf = [0u8; 512];
        let n = s.read(&mut buf).unwrap();
        String::from_utf8_lossy(&buf[..n]).into_owned()
    };

    let denied_resp = send_pair_setup();
    assert!(
        denied_resp.starts_with("RTSP/1.0 503 Service Unavailable"),
        "POST /pair-setup MUST be refused without fresh BT handoff, got: {denied_resp:?}"
    );

    // Fresh BT iAP2 handoff for Phone B re-arms Pair-Setup + mDNS discovery for Phone B ONLY!
    st.record_bt_peer_mac(mac_b);
    st.schedule_post_creds_handoff(Some(mac_b.into()));
    assert!(st.is_pair_setup_allowed());
    assert!(st.can_advertise_mdns());
    assert!(
        !st.should_invite_mdns_peer(&peer_a),
        "forgotten Phone A must stay blocked during Phone B BT handoff"
    );
    let peer_b = CarPlayCtrlPeer {
        instance: "PhoneB._carplay-ctrl._tcp.local".into(),
        bt_id: Some(mac_b.into()),
        port: 51286,
        addrs: vec![ip_b],
    };
    assert!(st.should_invite_mdns_peer(&peer_b));
    let allowed_resp = send_pair_setup();
    assert!(
        allowed_resp.starts_with("RTSP/1.0 200 OK"),
        "POST /pair-setup MUST succeed once BT handoff is active, got: {allowed_resp:?}"
    );

    // ClearPairings immediately closes the BT Pair-Setup window again!
    st.handle_continuity_command(ContinuityCommand::ClearPairings);
    assert!(!st.is_pair_setup_allowed());
    let denied_again = send_pair_setup();
    assert!(denied_again.starts_with("RTSP/1.0 503 Service Unavailable"));

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn disconnect_phone_a_then_connect_phone_b_blocks_phone_a_mdns_and_pair_verify_hijack() {
    use cprx_rtsp::mdns::CarPlayCtrlPeer;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    let dir = std::env::temp_dir().join(format!(
        "cprxd-multiphone-hijack-{}-{}",
        std::process::id(),
        log::mono_us()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut cfg = EnvConfig::from_env();
    cfg.bt_coex_mode = BtCoexMode::None;
    cfg.homekit_path = dir.join("homekit.bin");
    cfg.bt_cache_path = dir.join("bt-last.txt");

    let cid_a = "11111111-1111-4111-8111-111111111111";
    let cid_b = "22222222-2222-4222-8222-222222222222";
    let mac_a = "02:AA:BB:CC:DD:01";
    let mac_b = "02:AA:BB:CC:DD:02";
    let ip_a_v6 = IpAddr::V6(Ipv6Addr::new(
        0xfe80, 0, 0, 0, 0x0011, 0x0022, 0x0033, 0x0044,
    ));
    let ip_a_v4 = IpAddr::V4(Ipv4Addr::new(192, 168, 100, 114));
    let ip_b_v6 = IpAddr::V6(Ipv6Addr::new(
        0xfe80, 0, 0, 0, 0x00aa, 0x00bb, 0x00cc, 0x00dd,
    ));

    let mut store_init = PairingStore::load_or_init(&cfg.homekit_path).unwrap();
    let pk_a = PairingStore::generate_fresh(dir.join("ka.bin"))
        .unwrap()
        .public_key_bytes();
    let pk_b = PairingStore::generate_fresh(dir.join("kb.bin"))
        .unwrap()
        .public_key_bytes();
    store_init.upsert_controller(cid_a.into(), pk_a).unwrap();
    store_init.upsert_controller(cid_b.into(), pk_b).unwrap();

    let store = Arc::new(Mutex::new(store_init));
    let st = SharedRuntimeState::new(
        cfg,
        Arc::new(AtomicBool::new(false)),
        "02:11:22:33:44:56".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x56],
        "02:11:22:33:44:55".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x55],
        Arc::clone(&store),
        ActiveSessionControl::new(),
    );
    let rtsp_cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };

    // Map both phones and simulate Phone A live on CarPlay over IPv6 link-local.
    st.record_bt_peer_mac(mac_b);
    rtsp_cb.on_pair_verify_ok(cid_b);
    st.record_bt_peer_mac(mac_a);
    rtsp_cb.on_verified_session_peer(cid_a, ip_a_v6);
    rtsp_cb.on_pair_verify_ok(cid_a);

    // Reproduce exact multi-phone switch: DisconnectSession(bt_mac=None) -> ConnectSession(Phone B)!
    st.handle_continuity_command(ContinuityCommand::DisconnectSession {
        clear_bt_last: false,
        bt_mac: None,
    });
    st.handle_continuity_command(ContinuityCommand::ConnectSession {
        bt_mac: Some(mac_b.into()),
    });

    // 1) Phone A (whether advertising bt_id, its live IPv6, or unidentified IPv4 while BT page is
    //    in flight to Phone B) MUST NOT be invited over mDNS!
    let peer_a_id = CarPlayCtrlPeer {
        instance: "PhoneA._carplay-ctrl._tcp.local".into(),
        bt_id: Some(mac_a.into()),
        port: 50507,
        addrs: vec![ip_a_v6],
    };
    let peer_a_noid_v6 = CarPlayCtrlPeer {
        instance: "PhoneA._carplay-ctrl._tcp.local".into(),
        bt_id: None,
        port: 50507,
        addrs: vec![ip_a_v6],
    };
    let peer_a_noid_v4 = CarPlayCtrlPeer {
        instance: "PhoneA._carplay-ctrl._tcp.local".into(),
        bt_id: None,
        port: 50507,
        addrs: vec![ip_a_v4],
    };
    assert!(!st.should_invite_mdns_peer(&peer_a_id));
    assert!(!st.should_invite_mdns_peer(&peer_a_noid_v6));
    assert!(!st.should_invite_mdns_peer(&peer_a_noid_v4));
    assert!(rtsp_cb.should_suppress_incoming_peer(ip_a_v6));

    // 2) Even if Phone A opens TCP to :7000 from its alternate IPv4 (which wasn't yet in
    //    suppressed peer_ips), on_rtsp_accepted MUST defer BT_COEX: state=0 while ConnectSession(B)
    //    is waiting on BT handoff, and Pair-Verify M4 rejects Phone A + records ip_a_v4!
    assert!(!st.bt_coex.is_wifi_priority());
    assert!(st.should_defer_preauth_rtsp_radio_switch());
    rtsp_cb.on_rtsp_accepted("192.168.100.114:50533");
    assert!(
        !st.bt_coex.is_wifi_priority(),
        "stray pre-auth RTSP accept from displaced Phone A's alternate IP must NOT flip bt_coex_state=0 mid-BT-page"
    );
    assert!(!rtsp_cb.should_allow_verified_controller(cid_a, ip_a_v4));
    assert!(rtsp_cb.should_suppress_incoming_peer(ip_a_v4));
    assert!(!st.bt_coex.is_wifi_priority());

    // 2b) Defense-in-depth (P1-1): stray BT AclConnected / WifiCredentialsSent from displaced
    //     Phone A while ConnectSession(Phone B) is pinned MUST NOT release Phone A or hijack target!
    st.record_bt_peer_mac(mac_a);
    st.schedule_post_creds_handoff(Some(mac_a.into()));
    assert!(!st.is_pair_setup_allowed());
    assert_eq!(st.active_connect_target_bt_mac().as_deref(), Some(mac_b));
    assert!(!st.should_invite_mdns_peer(&peer_a_id));
    assert!(!rtsp_cb.should_allow_verified_controller(cid_a, ip_a_v6));

    // 3) Phone B is welcomed via mDNS (with bt_id immediately, or without bt_id after WifiCredentialsSent)
    //    and passes Pair-Verify M4 cleanly (engaging Wi-Fi coex on verified identity)!
    let peer_b_id = CarPlayCtrlPeer {
        instance: "iPhone._carplay-ctrl._tcp.local".into(),
        bt_id: Some(mac_b.into()),
        port: 51286,
        addrs: vec![ip_b_v6],
    };
    assert!(st.should_invite_mdns_peer(&peer_b_id));
    st.record_bt_peer_mac(mac_b);
    st.schedule_post_creds_handoff(Some(mac_b.into()));
    let peer_b_noid = CarPlayCtrlPeer {
        instance: "iPhone._carplay-ctrl._tcp.local".into(),
        bt_id: None,
        port: 51286,
        addrs: vec![ip_b_v6],
    };
    assert!(st.should_invite_mdns_peer(&peer_b_noid));
    assert!(!st.should_invite_mdns_peer(&peer_a_noid_v6));
    assert!(!st.should_invite_mdns_peer(&peer_a_noid_v4));
    assert!(rtsp_cb.should_allow_verified_controller(cid_b, ip_b_v6));
    rtsp_cb.on_pair_verify_ok(cid_b);
    assert!(st.bt_coex.is_wifi_priority());

    // 4) Explicitly switching back via ConnectSession(Phone A) releases Phone A cleanly!
    st.handle_continuity_command(ContinuityCommand::ConnectSession {
        bt_mac: Some(mac_a.into()),
    });
    assert!(!rtsp_cb.should_suppress_incoming_peer(ip_a_v6));
    assert!(st.should_invite_mdns_peer(&peer_a_id));
    assert!(rtsp_cb.should_allow_verified_controller(cid_a, ip_a_v6));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn set_pairing_mode_displaces_live_phone_and_keeps_it_suppressed_after_early_exit() {
    use cprx_rtsp::mdns::CarPlayCtrlPeer;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    let dir = std::env::temp_dir().join(format!(
        "cprxd-pair-displace-{}-{}",
        std::process::id(),
        log::mono_us()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut cfg = EnvConfig::from_env();
    cfg.bt_coex_mode = BtCoexMode::None;
    cfg.homekit_path = dir.join("homekit.bin");
    cfg.bt_cache_path = dir.join("bt-last.txt");

    let cid_a = "11111111-1111-4111-8111-111111111111";
    let mac_a = "02:AA:BB:CC:DD:01";
    let mac_b = "02:AA:BB:CC:DD:02";
    let ip_a_v6 = IpAddr::V6(Ipv6Addr::new(
        0xfe80, 0, 0, 0, 0x0011, 0x0022, 0x0033, 0x0044,
    ));
    let ip_a_v4 = IpAddr::V4(Ipv4Addr::new(192, 168, 100, 114));
    let ip_b_v6 = IpAddr::V6(Ipv6Addr::new(
        0xfe80, 0, 0, 0, 0x00aa, 0x00bb, 0x00cc, 0x00dd,
    ));

    let mut store_init = PairingStore::load_or_init(&cfg.homekit_path).unwrap();
    let pk_a = PairingStore::generate_fresh(dir.join("ka.bin"))
        .unwrap()
        .public_key_bytes();
    store_init.upsert_controller(cid_a.into(), pk_a).unwrap();

    let store = Arc::new(Mutex::new(store_init));
    let st = SharedRuntimeState::new(
        cfg,
        Arc::new(AtomicBool::new(false)),
        "02:11:22:33:44:56".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x56],
        "02:11:22:33:44:55".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x55],
        Arc::clone(&store),
        ActiveSessionControl::new(),
    );
    let rtsp_cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };

    // 1) Phone A is live on CarPlay
    st.record_bt_peer_mac(mac_a);
    rtsp_cb.on_verified_session_peer(cid_a, ip_a_v6);
    rtsp_cb.on_pair_verify_ok(cid_a);

    // 2) Driver taps "Pair New Phone": SetPairingMode(true) -> DisconnectSession(bt_mac=None)
    st.handle_continuity_command(ContinuityCommand::SetPairingMode { active: true });
    st.handle_continuity_command(ContinuityCommand::DisconnectSession {
        clear_bt_last: false,
        bt_mac: None,
    });
    // Simulate session teardown clearing active_session_peer
    st.clear_active_session_peer();

    // 3) Premature SetPairingMode(false) fires right after new Phone B SSP Bonded=true
    //    (BEFORE Phone B completes post-SSP SDP / iAP2!). Displaced Phone A MUST stay blocked
    //    from mDNS invite, RTSP accept, and Pair-Verify so BT coex stays clean for Phone B's SDP!
    st.handle_continuity_command(ContinuityCommand::SetPairingMode { active: false });
    assert!(!st.is_user_disconnected());
    let peer_a_id = CarPlayCtrlPeer {
        instance: "PhoneA._carplay-ctrl._tcp.local".into(),
        bt_id: Some(mac_a.into()),
        port: 50507,
        addrs: vec![ip_a_v6],
    };
    let peer_a_noid = CarPlayCtrlPeer {
        instance: "PhoneA._carplay-ctrl._tcp.local".into(),
        bt_id: None,
        port: 50507,
        addrs: vec![ip_a_v6],
    };
    let peer_a_noid_v4 = CarPlayCtrlPeer {
        instance: "PhoneA._carplay-ctrl._tcp.local".into(),
        bt_id: None,
        port: 50507,
        addrs: vec![ip_a_v4],
    };
    assert!(!st.can_advertise_mdns());
    assert!(!st.should_invite_mdns_peer(&peer_a_id));
    assert!(!st.should_invite_mdns_peer(&peer_a_noid));
    assert!(
        !st.should_invite_mdns_peer(&peer_a_noid_v4),
        "displaced sole paired phone MUST NOT re-invite even from an alternate IPv4 with bt_id=None"
    );
    assert!(rtsp_cb.should_suppress_incoming_peer(ip_a_v6));
    assert!(!rtsp_cb.should_allow_verified_controller(cid_a, ip_a_v4));

    // 4) New Phone B completes BT SDP + iAP2 handoff -> Pair-Setup & mDNS invite allowed for B,
    //    while displaced Phone A remains blocked!
    st.record_bt_peer_mac(mac_b);
    st.schedule_post_creds_handoff(Some(mac_b.into()));
    let peer_b = CarPlayCtrlPeer {
        instance: "iPhone._carplay-ctrl._tcp.local".into(),
        bt_id: None,
        port: 51286,
        addrs: vec![ip_b_v6],
    };
    assert!(st.is_pair_setup_allowed());
    assert!(st.should_invite_mdns_peer(&peer_b));
    assert!(!st.should_invite_mdns_peer(&peer_a_noid));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mdns_ctrl_found_defers_coex_and_duplicate_disconnect_during_post_creds_detach_then_proceeds() {
    use cprx_rtsp::mdns::CarPlayCtrlPeer;
    use std::net::{IpAddr, Ipv4Addr};
    use std::panic::{AssertUnwindSafe, catch_unwind};

    let dir = std::env::temp_dir().join(format!(
        "cprxd-detach-guard-{}-{}",
        std::process::id(),
        log::mono_us()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let coex_path = dir.join("bt_coex_state");
    std::fs::write(&coex_path, "1\n").unwrap();

    let mut cfg = EnvConfig::from_env();
    cfg.bt_coex_mode = BtCoexMode::Explicit(coex_path.clone());
    cfg.bt_disable_on_iap2 = true;
    cfg.homekit_path = dir.join("homekit.bin");
    cfg.bt_cache_path = dir.join("bt-last.txt");

    let cid_a = "11111111-1111-4111-8111-111111111111";
    let mac_a = "02:AA:BB:CC:DD:01";
    let mut store_init = PairingStore::load_or_init(&cfg.homekit_path).unwrap();
    let pk_a = PairingStore::generate_fresh(dir.join("ka.bin"))
        .unwrap()
        .public_key_bytes();
    store_init.upsert_controller(cid_a.into(), pk_a).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let st = SharedRuntimeState::new(
        cfg,
        Arc::clone(&stop),
        "02:11:22:33:44:56".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x56],
        "02:11:22:33:44:55".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x55],
        Arc::new(Mutex::new(store_init)),
        ActiveSessionControl::new(),
    );
    let rtsp_cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };
    let peer = CarPlayCtrlPeer {
        instance: "TestPhone._carplay-ctrl._tcp.local".into(),
        bt_id: Some("02:aa:bb:cc:dd:01".into()),
        port: 51325,
        addrs: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 100, 120))],
    };

    // Simulate active `post_wifi_creds` BT ACL LMP_DETACH holding the RAII guard (plus nested overlap).
    let my_gen = st.bt_coex.allocate_handoff_gen();
    let guard1 = st.acquire_post_creds_detach_guard();
    let guard2 = st.acquire_post_creds_detach_guard();
    assert!(st.is_post_creds_detach_in_flight());
    let _ = st.continuity_out.drain_all();

    // 1) mdns_ctrl_found during active detach MUST NOT cut bt_coex_state=0, MUST NOT bump gen_id,
    //    and MUST NOT fire a duplicate async Device1.Disconnect()!
    let deferred = st.prepare_mdns_ctrl_handoff(&peer);
    assert!(deferred.deferred_for_post_creds_detach);
    assert_eq!(deferred.bt_acl_disconnect_dispatched, None);
    assert!(!st.bt_coex.is_wifi_priority());
    assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "1\n");
    assert_eq!(st.bt_coex.current_gen(), my_gen);
    assert!(
        !st.continuity_out.drain_all().into_iter().any(|e| matches!(
            e,
            ContinuityEvent::RadioPriority {
                wifi_priority: true
            }
        )),
        "mdns_ctrl_found during active post_wifi_creds detach must not emit wifi_priority=true"
    );

    // 2) Early rtsp_accept / pair_verify_ok while detach is still in flight also defer bt_coex_state=0.
    rtsp_cb.on_rtsp_accepted("192.168.100.120:51325");
    rtsp_cb.on_pair_verify_ok(cid_a);
    assert!(!st.bt_coex.is_wifi_priority());
    assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "1\n");
    assert_eq!(st.bt_coex.current_gen(), my_gen);

    // 3) Dropping one nested guard keeps detach in flight; panic unwinding also decrements cleanly.
    drop(guard2);
    assert!(st.is_post_creds_detach_in_flight());
    let still_deferred = st.prepare_mdns_ctrl_handoff(&peer);
    assert!(still_deferred.deferred_for_post_creds_detach);
    assert_eq!(still_deferred.bt_acl_disconnect_dispatched, None);

    let unwind_res = catch_unwind(AssertUnwindSafe(|| {
        let _panic_guard = st.acquire_post_creds_detach_guard();
        panic!("simulated detach panic");
    }));
    assert!(unwind_res.is_err());
    assert!(st.is_post_creds_detach_in_flight());

    // 4) Dropping the final RAII guard clears in-flight state immediately -> mdns_ctrl_found proceeds cleanly!
    drop(guard1);
    assert!(!st.is_post_creds_detach_in_flight());
    let proceeded = st.prepare_mdns_ctrl_handoff(&peer);
    assert!(!proceeded.deferred_for_post_creds_detach);
    assert_eq!(
        proceeded.bt_acl_disconnect_dispatched,
        Some(Some(mac_a.to_string()))
    );
    assert!(st.bt_coex.is_wifi_priority());
    assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "0\n");
    assert!(
        st.continuity_out.drain_all().into_iter().any(|e| matches!(
            e,
            ContinuityEvent::RadioPriority {
                wifi_priority: true
            }
        )),
        "mdns_ctrl_found must emit RadioPriority(true) once detach guard drops"
    );

    // Immediate repeat within 5 s is throttled (no duplicate async disconnect).
    let throttled = st.prepare_mdns_ctrl_handoff(&peer);
    assert!(!throttled.deferred_for_post_creds_detach);
    assert_eq!(throttled.bt_acl_disconnect_dispatched, None);

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn post_creds_handoff_completes_after_deferred_mdns_and_rtsp_and_session_live_overrides() {
    use cprx_rtsp::events::ReverseEventSender;
    use cprx_rtsp::mdns::CarPlayCtrlPeer;
    use std::net::{IpAddr, Ipv6Addr};

    let dir = std::env::temp_dir().join(format!(
        "cprxd-detach-handoff-{}-{}",
        std::process::id(),
        log::mono_us()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let coex_path = dir.join("bt_coex_state");
    std::fs::write(&coex_path, "1\n").unwrap();

    let mut cfg = EnvConfig::from_env();
    cfg.bt_coex_mode = BtCoexMode::Explicit(coex_path.clone());
    cfg.wifi_iap2 = false;
    cfg.homekit_path = dir.join("homekit.bin");
    cfg.bt_cache_path = dir.join("bt-last.txt");

    let cid_a = "11111111-1111-4111-8111-111111111111";
    let mut store_init = PairingStore::load_or_init(&cfg.homekit_path).unwrap();
    let pk_a = PairingStore::generate_fresh(dir.join("ka.bin"))
        .unwrap()
        .public_key_bytes();
    store_init.upsert_controller(cid_a.into(), pk_a).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let st = SharedRuntimeState::new(
        cfg,
        Arc::clone(&stop),
        "02:11:22:33:44:56".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x56],
        "02:11:22:33:44:55".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x55],
        Arc::new(Mutex::new(store_init)),
        ActiveSessionControl::new(),
    );
    let rtsp_cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };
    let peer = CarPlayCtrlPeer {
        instance: "TestPhone._carplay-ctrl._tcp.local".into(),
        bt_id: Some("02:AA:BB:CC:DD:01".into()),
        port: 51325,
        addrs: vec![IpAddr::V6(Ipv6Addr::new(
            0xfe80, 0, 0, 0, 0x0011, 0x0022, 0x0033, 0x0055,
        ))],
    };

    // Part A: Fast Wi-Fi join delivers mdns_ctrl_found + rtsp_accept + pair_verify_ok while
    // post_wifi_creds LMP_DETACH is still in flight. Once detach completes and drops the guard,
    // `set_off_for_handoff(my_gen, "post_wifi_creds", ...)` sees `my_gen` intact and sets coex=0!
    let my_gen = st.bt_coex.allocate_handoff_gen();
    let guard = st.acquire_post_creds_detach_guard();
    assert!(
        st.prepare_mdns_ctrl_handoff(&peer)
            .deferred_for_post_creds_detach
    );
    rtsp_cb.on_rtsp_accepted("[fe80::11:22:33:55]:51325");
    rtsp_cb.on_pair_verify_ok(cid_a);
    assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "1\n");
    assert_eq!(st.bt_coex.current_gen(), my_gen);

    drop(guard);
    assert_eq!(
        st.bt_coex
            .set_off_for_handoff(my_gen, "post_wifi_creds", &stop, || false),
        (true, true)
    );
    assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "0\n");

    // Part B: If CarPlay reaches RECORD (`on_session_live`) before detach finishes, live video/audio
    // still takes Wi-Fi priority immediately so an active session is never stranded on bt_coex_state=1.
    st.restore_bt_coex("test_reset");
    assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "1\n");
    let _guard_live = st.acquire_post_creds_detach_guard();
    rtsp_cb.on_session_live(Some("TestPhone".into()), ReverseEventSender::new());
    assert!(st.bt_coex.is_wifi_priority());
    assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "0\n");

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn gps_sock_and_send_location_end_to_end_normalizes_filters_rate_limits_and_replays_location_control()
 {
    use cprx_iap2::control::{CsmMessage, Iap2Event, LocationMask, MSG_LOCATION_INFO};
    use cprx_iap2::nmea::nmea_xor_checksum;
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixDatagram, UnixStream};

    let make_nmea = |body: &str| -> String { format!("${body}*{:02X}", nmea_xor_checksum(body)) };

    let dir = std::env::temp_dir().join(format!(
        "cprxd-gps-e2e-{}-{}",
        std::process::id(),
        log::mono_us()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut cfg = EnvConfig::from_env();
    cfg.run_dir = dir.clone();
    cfg.control_sock = dir.join("control.sock");
    cfg.gps_sock = dir.join("gps.sock");
    cfg.bt_coex_mode = BtCoexMode::None;
    cfg.homekit_path = dir.join("homekit.json");

    let store = Arc::new(Mutex::new(
        PairingStore::load_or_init(&cfg.homekit_path).unwrap(),
    ));
    let stop = Arc::new(AtomicBool::new(false));
    let st = SharedRuntimeState::new(
        cfg.clone(),
        Arc::clone(&stop),
        "02:11:22:33:44:56".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x56],
        "02:11:22:33:44:55".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x55],
        store,
        ActiveSessionControl::new(),
    );

    let captured_csms: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let cap_hook = Arc::clone(&captured_csms);
    *st.location_tx_hook.lock().unwrap() = Some(Arc::new(move |bytes: &[u8]| {
        cap_hook.lock().unwrap().push(bytes.to_vec());
        Ok(())
    }));

    spawn_continuity_loop(Arc::clone(&st), Arc::clone(&stop));

    // Wait for both control.sock and gps.sock to bind
    let wait_bind = Instant::now() + Duration::from_secs(2);
    while (!cfg.control_sock.exists() || !cfg.gps_sock.exists()) && Instant::now() < wait_bind {
        thread::sleep(Duration::from_millis(10));
    }
    assert!(cfg.control_sock.exists());
    assert!(cfg.gps_sock.exists());

    let mut ctrl_client = UnixStream::connect(&cfg.control_sock).unwrap();
    ctrl_client
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let mut rx_buf = [0u8; 4096];
    let _ = ctrl_client.read(&mut rx_buf).unwrap(); // Hello + initial RadioPriority

    let gps_tx = UnixDatagram::unbound().unwrap();
    let gngga = make_nmea("GNGGA,120000.00,3720.0940,N,12200.5400,W,1,09,0.9,20.0,M,-32.0,M,,");
    let gnrmc = make_nmea("GNRMC,120000.00,A,3720.0940,N,12200.5400,W,10.5,90.0,010126,,,A");
    let gpvtg = make_nmea("GPVTG,90.0,T,,M,10.5,N,19.4,K,A");
    let gnhdt = make_nmea("GNHDT,180.5,T");

    // 1) While !location_active, raw gps.sock datagrams fail closed silently (0 CSMs sent)
    gps_tx
        .send_to(format!("{gngga}\r\n{gnrmc}\r\n").as_bytes(), &cfg.gps_sock)
        .unwrap();
    thread::sleep(Duration::from_millis(40));
    assert!(captured_csms.lock().unwrap().is_empty());

    // 2) Phone sends 0xFFFA with filter params [0x0000, 0x8001, 0x8002] -> LocationControl active!
    let rtsp_cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };
    rtsp_cb.on_wifi_iap2_event(Iap2Event::LocationControl {
        active: true,
        mask: LocationMask {
            gpgga: true,
            gprmc: true,
            gphdt: false,
        },
        raw_param_ids: vec![0x0000, 0x8001, 0x8002],
    });

    // Late-connecting control.sock client must receive LocationControl replay when session is live!
    let replay = st.initial_control_events_inner(true);
    assert!(
        replay.iter().any(|ev| matches!(
            ev,
            ContinuityEvent::LocationControl { active: true, mask }
                if mask.gpgga && mask.gprmc && !mask.gphdt
        )),
        "initial_control_events_inner(true) must replay active LocationControl: {replay:?}"
    );

    // Connected control.sock client receives live LocationControl { active: true }
    let mut loc_buf = String::new();
    let wait_loc = Instant::now() + Duration::from_secs(2);
    while !loc_buf.contains(r#""type":"location_control","active":true"#)
        && Instant::now() < wait_loc
    {
        if let Ok(n) = ctrl_client.read(&mut rx_buf)
            && n > 0
        {
            loc_buf.push_str(&String::from_utf8_lossy(&rx_buf[..n]));
        }
    }
    assert!(
        loc_buf.contains(r#""type":"location_control","active":true"#),
        "expected location_control active=true event, got: {loc_buf}"
    );

    // 3) Mixed datagram over gps.sock: valid $GNGGA + valid ignored $GPVTG + valid $GNRMC + bad checksum
    let mixed = format!("{gngga}\n{gpvtg}\n{gnrmc}\n$GPGGA,bad*00\n");
    gps_tx.send_to(mixed.as_bytes(), &cfg.gps_sock).unwrap();

    let wait_csm = Instant::now() + Duration::from_secs(2);
    while captured_csms.lock().unwrap().is_empty() && Instant::now() < wait_csm {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(captured_csms.lock().unwrap().len(), 1);
    let csm1 = CsmMessage::decode(&captured_csms.lock().unwrap()[0]).unwrap();
    assert_eq!(csm1.msg_id, MSG_LOCATION_INFO);
    let sent_strings: Vec<String> = csm1
        .params
        .iter()
        .map(|(pid, val)| {
            assert_eq!(*pid, 0x0000);
            assert_eq!(
                val.last(),
                Some(&0),
                "iAP2 NMEA param must be NUL-terminated"
            );
            std::str::from_utf8(&val[..val.len() - 1])
                .unwrap()
                .to_string()
        })
        .collect();
    let expected_gga = format!(
        "{}\r\n",
        make_nmea("GPGGA,120000.00,3720.0940,N,12200.5400,W,1,09,0.9,20.0,M,-32.0,M,,")
    );
    let expected_rmc = format!(
        "{}\r\n",
        make_nmea("GPRMC,120000.00,A,3720.0940,N,12200.5400,W,10.5,90.0,010126,,,A")
    );
    assert_eq!(sent_strings, vec![expected_gga, expected_rmc]);

    // 4) Immediate repeat of $GNGGA within 500 ms is throttled by per-kind <= 2 Hz limiter
    gps_tx
        .send_to(format!("{gngga}\r\n").as_bytes(), &cfg.gps_sock)
        .unwrap();
    thread::sleep(Duration::from_millis(40));
    assert_eq!(
        captured_csms.lock().unwrap().len(),
        1,
        "repeat $GNGGA inside 500 ms window must be rate-limited"
    );

    // 5) Enable GPHDT and send SendLocation WITHOUT `fix` over control.sock -> shares pipeline &
    //    delivers immediately because GPHDT has an independent per-kind rate-limit slot!
    rtsp_cb.on_wifi_iap2_event(Iap2Event::LocationControl {
        active: true,
        mask: LocationMask {
            gpgga: true,
            gprmc: true,
            gphdt: true,
        },
        raw_param_ids: vec![0x8001, 0x8002, 0x8007],
    });
    let cmd = format!(
        r#"{{"v":1,"ts_ms":42,"cmd":{{"type":"send_location","nmea_sentences":["{gnhdt}"]}}}}"#
    );
    ctrl_client
        .write_all(format!("{cmd}\n").as_bytes())
        .unwrap();
    let wait_csm2 = Instant::now() + Duration::from_secs(2);
    while captured_csms.lock().unwrap().len() < 2 && Instant::now() < wait_csm2 {
        thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(captured_csms.lock().unwrap().len(), 2);
    let csm2 = CsmMessage::decode(&captured_csms.lock().unwrap()[1]).unwrap();
    assert_eq!(csm2.msg_id, MSG_LOCATION_INFO);
    assert_eq!(csm2.params.len(), 1);
    let hdt_val = &csm2.params[0].1;
    assert_eq!(
        std::str::from_utf8(&hdt_val[..hdt_val.len() - 1]).unwrap(),
        format!("{}\r\n", make_nmea("GPHDT,180.5,T"))
    );

    // 6) Session teardown clears location_active and emits LocationControl { active: false }
    rtsp_cb.on_session_ended("test_teardown");
    assert!(!st.location_active.load(Ordering::Acquire));
    let mut collected = String::new();
    let wait_end = Instant::now() + Duration::from_secs(2);
    while !collected.contains(r#""type":"location_control","active":false"#)
        && Instant::now() < wait_end
    {
        if let Ok(n) = ctrl_client.read(&mut rx_buf)
            && n > 0
        {
            collected.push_str(&String::from_utf8_lossy(&rx_buf[..n]));
        }
    }
    assert!(
        collected.contains(r#""type":"location_control","active":false"#),
        "session end must broadcast LocationControl active=false, got: {collected}"
    );

    stop.store(true, Ordering::SeqCst);
    st.signal_shutdown_wakes();
    thread::sleep(Duration::from_millis(30));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pair_verify_during_post_creds_detach_immediately_applies_wifi_coex_on_guard_drop() {
    let dir = std::env::temp_dir().join(format!(
        "cprxd-detach-pair-verify-{}-{}",
        std::process::id(),
        log::mono_us()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let coex_path = dir.join("bt_coex_state");
    std::fs::write(&coex_path, "1\n").unwrap();

    let mut cfg = EnvConfig::from_env();
    cfg.bt_coex_mode = BtCoexMode::Explicit(coex_path.clone());
    cfg.wifi_iap2 = false;
    cfg.homekit_path = dir.join("homekit.bin");
    cfg.bt_cache_path = dir.join("bt-last.txt");

    let cid_a = "11111111-1111-4111-8111-111111111111";
    let mut store_init = PairingStore::load_or_init(&cfg.homekit_path).unwrap();
    let pk_a = PairingStore::generate_fresh(dir.join("ka.bin"))
        .unwrap()
        .public_key_bytes();
    store_init.upsert_controller(cid_a.into(), pk_a).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let st = SharedRuntimeState::new(
        cfg,
        Arc::clone(&stop),
        "02:11:22:33:44:56".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x56],
        "02:11:22:33:44:55".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x55],
        Arc::new(Mutex::new(store_init)),
        ActiveSessionControl::new(),
    );
    let rtsp_cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };

    // 1) Post-creds BT ACL detach holds PostCredsDetachGuard under `my_gen`.
    let my_gen = st.bt_coex.allocate_handoff_gen();
    let guard = st.acquire_post_creds_detach_guard();
    let _ = st.continuity_out.drain_all();

    // 2) RTSP Pair-Verify M4 succeeds and marks the session active (`is_session_active() == true`)
    //    BEFORE BT ACL LMP_DETACH finishes: `on_pair_verify_ok` defers `bt_coex_state=0`.
    st.mock_session_active.store(true, Ordering::Release);
    rtsp_cb.on_rtsp_accepted("[fe80::11:22:33:55]:50843");
    rtsp_cb.on_pair_verify_ok(cid_a);
    assert!(!st.bt_coex.is_wifi_priority());
    assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "1\n");
    assert_eq!(st.bt_coex.current_gen(), my_gen);

    // While guard is still held, apply_post_creds_coex_off stays deferred.
    assert!(!st.apply_post_creds_coex_off(my_gen));
    assert!(!st.bt_coex.is_wifi_priority());

    // 3) The instant BT ACL detach finishes and drops the guard, `apply_post_creds_coex_off`
    //    MUST immediately flip bt_coex_state=0 + emit RadioPriority(true) even though the
    //    session is already active (returning run_wd=false so on_session_ended owns restore)!
    drop(guard);
    assert!(!st.apply_post_creds_coex_off(my_gen));
    assert!(st.bt_coex.is_wifi_priority());
    assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "0\n");
    assert!(
        st.continuity_out.drain_all().into_iter().any(|e| matches!(
            e,
            ContinuityEvent::RadioPriority {
                wifi_priority: true
            }
        )),
        "dropping PostCredsDetachGuard with active Pair-Verify session must emit RadioPriority(true)"
    );

    // 4) Full schedule_post_creds_handoff thread path when session is already active also flips coex=0!
    st.mock_session_active.store(false, Ordering::Release);
    rtsp_cb.on_session_ended("test_reset");
    assert!(!st.bt_coex.is_wifi_priority());
    assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "1\n");
    st.mock_session_active.store(true, Ordering::Release);
    st.schedule_post_creds_handoff(Some("AA:BB:CC:DD:EE:01".into()));
    st.post_creds_rfcomm.notify_closed();
    for _ in 0..60 {
        if st.bt_coex.is_wifi_priority() {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
    assert!(
        st.bt_coex.is_wifi_priority(),
        "schedule_post_creds_handoff must flip bt_coex_state=0 when session is already active"
    );
    assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "0\n");

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rtsp_accept_pauses_ctrl_inviter_during_post_creds_detach_and_deferred_radio_switch() {
    use cprx_rtsp::carplay_ctrl::CarPlayCtrlInviter;
    use cprx_rtsp::mdns::CarPlayCtrlPeer;
    use std::io::{Read, Write};
    use std::net::{IpAddr, Ipv4Addr, TcpListener};
    use std::sync::atomic::AtomicU32;

    let dir = std::env::temp_dir().join(format!(
        "cprxd-rtsp-pause-inviter-{}-{}",
        std::process::id(),
        log::mono_us()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let coex_path = dir.join("bt_coex_state");
    std::fs::write(&coex_path, "1\n").unwrap();

    let mut cfg = EnvConfig::from_env();
    cfg.bt_coex_mode = BtCoexMode::Explicit(coex_path.clone());
    cfg.homekit_path = dir.join("homekit.bin");
    cfg.bt_cache_path = dir.join("bt-last.txt");

    let cid_a = "11111111-1111-4111-8111-111111111111";
    let mut store_init = PairingStore::load_or_init(&cfg.homekit_path).unwrap();
    let pk_a = PairingStore::generate_fresh(dir.join("ka.bin"))
        .unwrap()
        .public_key_bytes();
    store_init.upsert_controller(cid_a.into(), pk_a).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let session_ctl = ActiveSessionControl::new();
    let st = SharedRuntimeState::new(
        cfg,
        Arc::clone(&stop),
        "02:11:22:33:44:56".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x56],
        "02:11:22:33:44:55".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x55],
        Arc::new(Mutex::new(store_init)),
        session_ctl.clone(),
    );
    let rtsp_cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let hits = Arc::new(AtomicU32::new(0));
    let hits_srv = Arc::clone(&hits);
    let stop_srv = Arc::clone(&stop);
    let _srv = thread::spawn(move || {
        while !stop_srv.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    hits_srv.fetch_add(1, Ordering::SeqCst);
                    let mut b = [0u8; 256];
                    let _ = s.set_read_timeout(Some(Duration::from_millis(100)));
                    let _ = s.read(&mut b);
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                }
                Err(_) => thread::sleep(Duration::from_millis(5)),
            }
        }
    });

    let inviter = CarPlayCtrlInviter::spawn(
        [0x02, 0x11, 0x22, 0x33, 0x44, 0x56],
        0,
        session_ctl,
        Arc::clone(&stop),
        || false,
        |_| {},
    );
    st.set_ctrl_inviter(inviter.clone());

    // Case A: Active PostCredsDetachGuard -> on_rtsp_accepted defers bt_coex_state=0 BUT still
    // pauses CarPlayCtrlInviter so no duplicate /ctrl-int/1/connect invite fires!
    let guard = st.acquire_post_creds_detach_guard();
    rtsp_cb.on_rtsp_accepted("127.0.0.1:50843");
    assert!(inviter.is_paused());
    assert!(!st.bt_coex.is_wifi_priority());
    inviter.on_peer(CarPlayCtrlPeer {
        instance: "BenchPhone._carplay-ctrl._tcp.local".into(),
        bt_id: None,
        port,
        addrs: vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    });
    thread::sleep(Duration::from_millis(150));
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "rtsp_accept during PostCredsDetachGuard must pause CarPlayCtrlInviter"
    );
    drop(guard);

    // Pre-auth close immediately clears the pause so inviter recovers cleanly.
    rtsp_cb.on_rtsp_closed(false);
    assert!(!inviter.is_paused());

    // Case B: Targeted 2-phone switch (`should_defer_preauth_rtsp_radio_switch() == true`) ->
    // on_rtsp_accepted STILL pauses CarPlayCtrlInviter while deferring bt_coex_state=0!
    st.record_peer_disconnected(Some("AA:BB:CC:DD:EE:01".into()), Some(cid_a.into()), None);
    st.begin_targeted_connect("AA:BB:CC:DD:EE:02", None);
    assert!(st.should_defer_preauth_rtsp_radio_switch());
    rtsp_cb.on_rtsp_accepted("127.0.0.1:50900");
    assert!(inviter.is_paused());
    assert!(!st.bt_coex.is_wifi_priority());
    rtsp_cb.on_rtsp_closed(false);
    assert!(!inviter.is_paused());

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mfi_sap_bit26_flag_controls_airplay_features_in_info_plist() {
    let dir = std::env::temp_dir().join(format!(
        "cprxd-mfi-sap-bit26-{}-{}",
        std::process::id(),
        log::mono_us()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut cfg = EnvConfig::from_env();
    cfg.homekit_path = dir.join("homekit.bin");
    cfg.bt_cache_path = dir.join("bt-last.txt");
    cfg.mfi_sap_bit26 = false;

    let store = Arc::new(Mutex::new(
        PairingStore::generate_fresh(cfg.homekit_path.clone()).unwrap(),
    ));
    let st = SharedRuntimeState::new(
        cfg,
        Arc::new(AtomicBool::new(false)),
        "02:11:22:33:44:56".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x56],
        "02:11:22:33:44:55".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x55],
        store,
        ActiveSessionControl::new(),
    );

    let info_cfg = st.build_info_config();
    assert_eq!(
        info_cfg.features & crate::AIRPLAY_FEATURE_MFI_SAP_V1,
        0,
        "mfi_sap_bit26=false must clear bit 26 in GET /info features"
    );
    // Core CarPlay HAP bits remain intact (CAR bit 32, CARPLAY_CONTROL bit 37, HK_PAIRING bit 38).
    assert_ne!(info_cfg.features & (1 << 32), 0);
    assert_ne!(info_cfg.features & (1 << 37), 0);
    assert_ne!(info_cfg.features & (1 << 38), 0);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn set_oem_icons_rewarms_arc_info_cache_for_plte_and_forget_cleans_rfcomm_channels_and_wake_file() {
    use cprx_iap2::bt_cache::{
        bt_rfcomm_channels_path, read_bt_rfcomm_channel, write_bt_rfcomm_channel,
    };

    fn make_plte_png(width: u32, height: u32) -> Vec<u8> {
        fn push_chunk(out: &mut Vec<u8>, tag: &[u8; 4], payload: &[u8]) {
            out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            out.extend_from_slice(tag);
            out.extend_from_slice(payload);
            let mut crc: u32 = 0xFFFF_FFFF;
            for &b in tag.iter().chain(payload.iter()) {
                crc ^= b as u32;
                for _ in 0..8 {
                    let mask = (crc & 1).wrapping_neg();
                    crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
                }
            }
            out.extend_from_slice(&(!crc).to_be_bytes());
        }
        let mut png = Vec::new();
        png.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
        let mut ihdr = Vec::with_capacity(13);
        ihdr.extend_from_slice(&width.to_be_bytes());
        ihdr.extend_from_slice(&height.to_be_bytes());
        ihdr.extend_from_slice(&[8, 3, 0, 0, 0]); // bit_depth=8, color_type=3 (PLTE)
        push_chunk(&mut png, b"IHDR", &ihdr);
        push_chunk(&mut png, b"PLTE", &[5, 7, 11, 220, 224, 232]);
        push_chunk(
            &mut png,
            b"IDAT",
            &[0x78, 0x9C, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01],
        );
        push_chunk(&mut png, b"IEND", &[]);
        png
    }

    let dir = std::env::temp_dir().join(format!(
        "cprxd-w13-plte-wake-{}-{}",
        std::process::id(),
        log::mono_us()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let icon_path = dir.join("oem-120.png");
    std::fs::write(&icon_path, make_plte_png(120, 120)).unwrap();

    let mut cfg = EnvConfig::from_env();
    cfg.run_dir = dir.clone();
    cfg.homekit_path = dir.join("homekit.bin");
    cfg.bt_cache_path = dir.join("bt-last.txt");
    cfg.oem_icon_dir = dir.join("empty-icons");

    let store = Arc::new(Mutex::new(
        PairingStore::generate_fresh(cfg.homekit_path.clone()).unwrap(),
    ));
    let st = SharedRuntimeState::new(
        cfg.clone(),
        Arc::new(AtomicBool::new(false)),
        "02:11:22:33:44:56".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x56],
        "02:11:22:33:44:55".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x55],
        store,
        ActiveSessionControl::new(),
    );

    // Pre-warm info cache with empty icons, then apply PLTE icon via IPC and verify eager re-warm
    // returns an Arc<[u8]> with zero redundant re-serialization on subsequent calls.
    let before = st.cached_info_bplist_bytes();
    let png_len = std::fs::metadata(&icon_path).unwrap().len() as usize;
    st.apply_oem_icons_from_ipc(
        "Vehicle".to_string(),
        vec![crate::ipc::OemIconDescriptor {
            width_px: 120,
            height_px: 120,
            prerendered: true,
            byte_len: png_len,
            path: Some(icon_path.to_string_lossy().into_owned()),
        }],
    );

    let after1 = st.cached_info_bplist_bytes();
    let after2 = st.cached_info_bplist_bytes();
    assert_ne!(before.len(), after1.len());
    assert!(Arc::ptr_eq(&after1, &after2));

    // Wake file touch + ForgetDevice cleanup of both wake file and bt-rfcomm-channels.txt.
    let rc_path = bt_rfcomm_channels_path(&cfg.bt_cache_path);
    write_bt_rfcomm_channel(&rc_path, "AA:BB:CC:DD:EE:01", 19).unwrap();
    write_bt_rfcomm_channel(&rc_path, "AA:BB:CC:DD:EE:02", 1).unwrap();
    st.touch_carplay_incoming();
    assert!(dir.join("carplay-incoming").exists());

    super::continuity::handle_continuity_command(
        &st,
        ContinuityCommand::ForgetDevice {
            bt_mac: Some("AA:BB:CC:DD:EE:01".into()),
            controller_id: None,
        },
    );
    assert!(!dir.join("carplay-incoming").exists());
    assert_eq!(read_bt_rfcomm_channel(&rc_path, "AA:BB:CC:DD:EE:01"), None);
    assert_eq!(
        read_bt_rfcomm_channel(&rc_path, "AA:BB:CC:DD:EE:02"),
        Some(1)
    );

    // ClearPairings removes remaining RFCOMM channels and wake file.
    st.touch_carplay_incoming();
    assert!(dir.join("carplay-incoming").exists());
    super::continuity::handle_continuity_command(&st, ContinuityCommand::ClearPairings);
    assert!(!dir.join("carplay-incoming").exists());
    assert_eq!(read_bt_rfcomm_channel(&rc_path, "AA:BB:CC:DD:EE:02"), None);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn wave14_post_creds_pause_durations_120s_target_affinity_and_session_state_peer_meta() {
    use cprx_rtsp::events::ReverseEventSender;
    use cprx_rtsp::server::RtspCallbacks;

    assert_eq!(CONNECT_TARGET_WINDOW, Duration::from_secs(120));
    assert_eq!(BT_HANDOFF_AUTH_WINDOW, Duration::from_secs(120));
    assert_eq!(
        post_creds_paging_pause_duration(false),
        Duration::from_secs(45)
    );
    assert_eq!(
        post_creds_paging_pause_duration(true),
        Duration::from_secs(20)
    );

    let dir = std::env::temp_dir().join(format!("cprx-w14-session-meta-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut cfg = EnvConfig::from_env();
    cfg.run_dir = dir.clone();
    cfg.homekit_path = dir.join("homekit.bin");
    cfg.bt_cache_path = dir.join("bt-last.txt");
    cfg.wifi_iap2 = false;

    let store = Arc::new(Mutex::new(
        PairingStore::generate_fresh(cfg.homekit_path.clone()).unwrap(),
    ));
    let st = SharedRuntimeState::new(
        cfg,
        Arc::new(AtomicBool::new(false)),
        "02:11:22:33:44:56".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x56],
        "02:11:22:33:44:55".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x55],
        store,
        ActiveSessionControl::new(),
    );

    let phone_a = "02:AA:BB:CC:DD:01";
    let phone_b = "02:AA:BB:CC:DD:02";
    let cid_a = "00000000-0000-0000-0000-02aabbccdd01";
    let cid_b = "00000000-0000-0000-0000-02aabbccdd02";
    let ip_a: IpAddr = "192.168.100.101".parse().unwrap();
    let ip_b: IpAddr = "192.168.100.102".parse().unwrap();

    // Displace Phone A and target Phone B (unpaired) -> Phone A stays suppressed across handoff.
    st.record_peer_disconnected(Some(phone_a.into()), Some(cid_a.into()), Some(ip_a));
    st.begin_targeted_connect(phone_b, None);
    st.record_bt_peer_mac(phone_b);
    assert_eq!(st.active_connect_target_bt_mac().as_deref(), Some(phone_b));
    assert!(st.is_pair_setup_allowed());
    assert!(st.is_peer_ip_suppressed(ip_a));
    assert!(!st.should_allow_verified_controller(cid_a, ip_a));

    // When Phone B authenticates and goes live, SessionState IPC carries peer_ip + bt_mac
    // (both live event and initial replay for newly connected control.sock clients!).
    let cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };
    cb.on_pair_verify_ok(cid_b);
    cb.on_verified_session_peer(cid_b, ip_b);
    let _ = st.continuity_out.drain_all();
    cb.on_session_live(Some("Phone B".into()), ReverseEventSender::new());

    let live_evs = st.continuity_out.drain_all();
    assert!(
        live_evs.iter().any(|e| matches!(
            e,
            ContinuityEvent::SessionState {
                connected: true,
                device_name: Some(name),
                wireless: true,
                peer_ip: Some(ip),
                bt_mac: Some(mac),
            } if name == "Phone B" && ip == "192.168.100.102" && mac == phone_b
        )),
        "expected SessionState with peer_ip & bt_mac, got: {live_evs:?}"
    );
    let replay = st.initial_control_events_inner(true);
    assert!(
        replay.iter().any(|e| matches!(
            e,
            ContinuityEvent::SessionState {
                connected: true,
                peer_ip: Some(ip),
                bt_mac: Some(mac),
                ..
            } if ip == "192.168.100.102" && mac == phone_b
        )),
        "expected replay SessionState with peer_ip & bt_mac, got: {replay:?}"
    );

    // Teardown clears peer_ip & bt_mac cleanly.
    cb.on_session_ended("teardown");
    let end_evs = st.continuity_out.drain_all();
    assert!(
        end_evs.iter().any(|e| matches!(
            e,
            ContinuityEvent::SessionState {
                connected: false,
                device_name: None,
                wireless: true,
                peer_ip: None,
                bt_mac: None,
            }
        )),
        "expected clean disconnected SessionState, got: {end_evs:?}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn modes_transition_and_audio_diagnostics_log_loudly_without_spam() {
    use crate::ipc::{
        Entity, ModeChangeRequest, ModeTransferType, ResourceConstraint, ResourceTransfer,
        SpeechMode, SpeechState,
    };
    use cprx_media::alsa::StereoPlaybackSink;
    use cprx_media::mixer::{AudioMixerHandle, MixerCallbacks};
    use cprx_rtsp::server::{AudioStreamSetup, WireModesState};
    use std::net::Ipv4Addr;

    struct NullSink;
    impl StereoPlaybackSink for NullSink {
        fn ensure_open(&mut self) -> std::io::Result<()> {
            Ok(())
        }
        fn is_open(&self) -> bool {
            false
        }
        fn write_frames(&mut self, buf: &[i16]) -> std::io::Result<usize> {
            Ok(buf.len() / 2)
        }
        fn delay_frames(&self) -> Option<isize> {
            Some(0)
        }
        fn drop_and_prepare(&mut self) {}
        fn close(&mut self) {}
    }
    struct NullMixerCb;
    impl MixerCallbacks for NullMixerCb {
        fn on_alt_audio_state(&self, _active: bool) {}
        fn on_nav_split_state(&self, _active: bool) {}
        fn on_audio_error(&self, _msg: &str) {}
    }

    let dir = std::env::temp_dir().join(format!(
        "cprx-w15-modes-audio-diag-{}-{}",
        std::process::id(),
        log::mono_us()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut cfg = EnvConfig::from_env();
    cfg.run_dir = dir.clone();
    cfg.homekit_path = dir.join("homekit.bin");
    cfg.bt_cache_path = dir.join("bt-last.txt");
    cfg.wifi_iap2 = false;

    let stop = Arc::new(AtomicBool::new(false));
    let store = Arc::new(Mutex::new(
        PairingStore::generate_fresh(cfg.homekit_path.clone()).unwrap(),
    ));
    let st = SharedRuntimeState::new(
        cfg,
        Arc::clone(&stop),
        "02:11:22:33:44:56".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x56],
        "02:11:22:33:44:55".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x55],
        store,
        ActiveSessionControl::new(),
    );
    let mixer = AudioMixerHandle::spawn(false, NullSink, Arc::new(NullMixerCb), Arc::clone(&stop));
    st.set_audio_mixer(mixer);
    let cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };

    // Quiet mode (default): Modes transitions, SETUP warnings, and CARPLAY_CLOSE_AUDIO totals
    // must all record loudly in the always-on flight recorder.
    log::set_verbose(false);
    let initial = WireModesState::initial();
    assert_eq!(
        format_wire_modes_summary(&initial),
        "screen=ctrl(perm=ctrl) main_audio=acc(perm=acc) speech=none(-1) call=none tbt=none"
    );
    assert!(st.record_modes_transition(&initial));
    // Identical repeat must be suppressed (zero spam)
    assert!(!st.record_modes_transition(&initial));

    // Actual transition (Controller takes MainAudio + Siri Speaking) must trigger transition log
    let mut active_audio = initial.clone();
    active_audio.main_audio_entity = 1;
    active_audio.main_audio_permanent = 1;
    active_audio.speech_entity = 1;
    active_audio.speech_mode = 1;
    cb.on_modes_changed(&active_audio);
    assert!(!st.record_modes_transition(&active_audio));

    // Next session resets logged mode baseline cleanly
    st.clear_logged_modes();
    assert!(st.record_modes_transition(&active_audio));

    // Outbound host ChangeModes request summary formatting
    let req = ModeChangeRequest {
        screen: Some(ResourceTransfer {
            transfer: ModeTransferType::Take,
            entity: Entity::Accessory,
            reason: None,
            take_constraint: Some(ResourceConstraint::Anytime),
            borrow_constraint: Some(ResourceConstraint::Anytime),
        }),
        main_audio: Some(ResourceTransfer {
            transfer: ModeTransferType::Borrow,
            entity: Entity::Accessory,
            reason: None,
            take_constraint: None,
            borrow_constraint: None,
        }),
        speech: Some(Some(SpeechState {
            entity: Entity::Controller,
            mode: SpeechMode::Recognizing,
        })),
        phone_call: Some(Some(Entity::Controller)),
        turn_by_turn: Some(None),
    };
    assert_eq!(
        format_mode_change_request_summary(&req),
        "screen=take:acc main_audio=borrow:acc speech=ctrl:recognizing call=ctrl tbt=clear"
    );
    assert_eq!(
        format_mode_change_request_summary(&ModeChangeRequest::default()),
        "empty"
    );

    // Open + teardown an L16 (100) stream AND a MainHighAudio (102) stream and verify
    // controlPort allocation & CARPLAY_CLOSE_AUDIO rx totals!
    let ports_100 = cb
        .on_setup_audio(AudioStreamSetup {
            stream_type: 100,
            stream_connection_id: 9001,
            audio_format: 1 << 15,
            audio_type: "media".into(),
            audio_latency_ms: 50,
            input: false,
            spf: 0,
            ct: None,
            audio_buffer_size: None,
            raw_keys: vec!["audioFormat".into(), "type".into()],
            peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            peer_scope_id: 0,
            peer_data_port: None,
            peer_control_port: None,
            shared_secret: [0x33; 32],
        })
        .expect("setup audio stream 100");
    assert_eq!(ports_100.control_port, None);
    cb.on_teardown_audio(100);

    let ports_102 = cb
        .on_setup_audio(AudioStreamSetup {
            stream_type: 102,
            stream_connection_id: 9002,
            audio_format: 1 << 22,
            audio_type: "media".into(),
            audio_latency_ms: 1000,
            input: false,
            spf: 1024,
            ct: None,
            audio_buffer_size: None,
            raw_keys: vec![
                "audioFormat".into(),
                "audioType".into(),
                "controlPort".into(),
                "spf".into(),
                "type".into(),
            ],
            peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            peer_scope_id: 0,
            peer_data_port: None,
            peer_control_port: Some(57249),
            shared_secret: [0x33; 32],
        })
        .expect("setup MainHighAudio stream 102");
    assert!(
        ports_102.control_port.is_some(),
        "MainHighAudio 102 must bind and return UDP controlPort"
    );
    cb.on_teardown_audio(102);

    // Open + teardown an AltAudio (101) Opus stream and verify `alt_underruns=0` in CARPLAY_CLOSE_AUDIO!
    let ports_101 = cb
        .on_setup_audio(AudioStreamSetup {
            stream_type: 101,
            stream_connection_id: 9003,
            audio_format: 1 << 28,
            audio_type: "default".into(),
            audio_latency_ms: 80,
            input: false,
            spf: 0,
            ct: None,
            audio_buffer_size: None,
            raw_keys: vec!["audioFormat".into(), "audioType".into(), "type".into()],
            peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            peer_scope_id: 0,
            peer_data_port: None,
            peer_control_port: None,
            shared_secret: [0x33; 32],
        })
        .expect("setup AltAudio stream 101");
    assert_eq!(ports_101.control_port, None);
    cb.on_teardown_audio(101);

    // Verify `CARPLAY_AUDIO_DUCK` logs explicit `hw_split_bypass=<bool>` and `AUDIO_RING_STATS`
    // appends `alt_max_ms=<u32>` in always-on quiet-mode flight recorder!
    // First clear the Siri speaking mode set above so hardware-split Nav bypass is eligible
    // (after confirming Siri preemption forces `hw_split_bypass=false`).
    st.handle_continuity_command(ContinuityCommand::SetNavSplit {
        enabled: true,
        hold: false,
    });
    cb.on_duck_audio(-12.0, 500.0); // Siri still active -> hw_split_bypass=false
    let mut no_siri = active_audio.clone();
    no_siri.speech_entity = 0;
    no_siri.speech_mode = -1;
    cb.on_modes_changed(&no_siri);

    st.handle_continuity_command(ContinuityCommand::SetNavSplit {
        enabled: false,
        hold: false,
    });
    cb.on_duck_audio(-14.0, 500.0);
    st.handle_continuity_command(ContinuityCommand::SetNavSplit {
        enabled: true,
        hold: false,
    });
    cb.on_duck_audio(-14.0, 500.0);
    cb.on_duck_audio(-144.0, 200.0);
    cb.on_unduck_audio(0.0, 200.0);

    let mixer_cb = super::hid_sink::DaemonMixerCallbacks {
        state: Arc::clone(&st),
    };
    mixer_cb.on_audio_ring_stats(cprx_media::mixer::AudioRingStats {
        media_open: true,
        alt_open: true,
        media_ring_ms: 420,
        media_min_ms: 215,
        media_max_ms: 780,
        media_target_ms: 600,
        media_drift_ppm: 0,
        media_underruns: 0,
        media_trims: 0,
        alt_underruns: 0,
        alt_max_ms: 40,
    });

    // Verify `on_session_ended` clears cached `nav_split.hold` (`g.1 = false`) while preserving `enabled`.
    st.handle_continuity_command(ContinuityCommand::SetNavSplit {
        enabled: true,
        hold: true,
    });
    assert_eq!(*st.nav_split.lock().unwrap(), (true, true));
    cb.on_session_ended("test_end");
    assert_eq!(
        *st.nav_split.lock().unwrap(),
        (true, false),
        "on_session_ended must clear nav_split.hold while preserving enabled"
    );

    // Warn callback must route to always-on ERROR/flight ring even with CPRX_VERBOSE=0
    let marker = format!("SETUP_AUDIO_FAILED: test_marker_{}", log::mono_us());
    cb.on_log_warn(&marker);
    let diag = log::snapshot_diag(0, 0);
    assert!(
        diag.lines.iter().any(|l| l.contains(&marker)),
        "on_log_warn must record in always-on flight recorder when verbose=false"
    );
    assert!(
        diag.lines.iter().any(|l| {
            l.contains("MODES_CHANGED: dir=ios")
                && l.contains("main_audio=ctrl(perm=ctrl)")
                && l.contains("speech=ctrl(1)")
        }),
        "on_modes_changed transition must record MODES_CHANGED in always-on flight recorder"
    );
    assert!(
        diag.lines.iter().any(|l| {
            l.contains("CARPLAY_CLOSE_AUDIO: stream_type=100")
                && l.contains("rx_pkts=0")
                && l.contains("rx_frames=0")
                && l.contains("max_peak_i16=0")
                && l.contains("rtp_ooo=0 rtp_lost=0 rtp_rtx_tx=0 rtp_rtx_ok=0")
        }),
        "on_teardown_audio must record CARPLAY_CLOSE_AUDIO rx + RTP recovery totals in always-on flight recorder"
    );
    assert!(
        diag.lines.iter().any(|l| {
            l.contains("CARPLAY_CLOSE_AUDIO: stream_type=101")
                && l.contains("rtp_ooo=0 rtp_lost=0 rtp_rtx_tx=0 rtp_rtx_ok=0 alt_underruns=0")
        }),
        "AltAudio 101 teardown must record RTP recovery counters + alt_underruns in CARPLAY_CLOSE_AUDIO"
    );
    assert!(
        diag.lines.iter().any(|l| {
            l.contains("CARPLAY_AUDIO_DUCK: volume_db=-12.0 duration_ms=500 hw_split_bypass=false")
        }),
        "Siri preemption must force hw_split_bypass=false even when nav_split is enabled"
    );
    assert!(
        diag.lines.iter().any(|l| {
            l.contains("CARPLAY_AUDIO_DUCK: volume_db=-14.0 duration_ms=500 hw_split_bypass=false")
        }),
        "non-split polite duck must log hw_split_bypass=false"
    );
    assert!(
        diag.lines.iter().any(|l| {
            l.contains("CARPLAY_AUDIO_DUCK: volume_db=-14.0 duration_ms=500 hw_split_bypass=true")
        }),
        "hardware-split polite duck must log hw_split_bypass=true"
    );
    assert!(
        diag.lines.iter().any(|l| {
            l.contains("CARPLAY_AUDIO_DUCK: volume_db=-144.0 duration_ms=200 hw_split_bypass=false")
        }),
        "hardware-split deep mute must log hw_split_bypass=false"
    );
    assert!(
        diag.lines.iter().any(|l| {
            l.contains("AUDIO_RING_STATS: depth_ms=420 min_ms=215 max_ms=780 target_ms=600 drift_ppm=0 underruns=0 alt_underruns=0 trims=0 alt_max_ms=40")
        }),
        "AUDIO_RING_STATS must append alt_max_ms=40"
    );

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn send_hid_and_disconnect_session_emit_always_on_life_logs() {
    use super::hid_sink::{dispatch_continuity_hid, format_send_hid_detail};
    use crate::config::AcHomeMode;
    use crate::ipc::CarPlayHidAction;
    use cprx_rtsp::events::ReverseEventSender;

    log::set_verbose(false);

    // 1. Exact formatting for all 8 CarPlayHidAction variants.
    assert_eq!(
        format_send_hid_detail(CarPlayHidAction::AcHomePulse, true),
        "action=acHomePulse sent=true"
    );
    assert_eq!(
        format_send_hid_detail(CarPlayHidAction::AcBack { pressed: true }, true),
        "action=acBack sent=true pressed=true"
    );
    assert_eq!(
        format_send_hid_detail(CarPlayHidAction::AcBack { pressed: false }, false),
        "action=acBack sent=false pressed=false"
    );
    assert_eq!(
        format_send_hid_detail(CarPlayHidAction::SiriVoicePulse, true),
        "action=siriVoicePulse sent=true"
    );
    assert_eq!(
        format_send_hid_detail(CarPlayHidAction::PlayPausePulse, true),
        "action=playPausePulse sent=true"
    );
    assert_eq!(
        format_send_hid_detail(CarPlayHidAction::NextTrackPulse, true),
        "action=nextTrackPulse sent=true"
    );
    assert_eq!(
        format_send_hid_detail(CarPlayHidAction::PrevTrackPulse, true),
        "action=prevTrackPulse sent=true"
    );
    assert_eq!(
        format_send_hid_detail(CarPlayHidAction::CallAnswerPulse, true),
        "action=callAnswerPulse sent=true"
    );
    assert_eq!(
        format_send_hid_detail(CarPlayHidAction::CallHangupPulse, false),
        "action=callHangupPulse sent=false"
    );

    // 2. Active vs closed ReverseEventSender synchronous AcBack dispatch + None dispatch.
    let tx = ReverseEventSender::new();
    assert!(dispatch_continuity_hid(
        Some(tx.clone()),
        CarPlayHidAction::AcBack { pressed: true },
        AcHomeMode::SoftHome,
        (40, 440),
        true,
    ));
    tx.close();
    assert!(!dispatch_continuity_hid(
        Some(tx),
        CarPlayHidAction::AcBack { pressed: false },
        AcHomeMode::SoftHome,
        (40, 440),
        true,
    ));
    assert!(!dispatch_continuity_hid(
        None,
        CarPlayHidAction::PlayPausePulse,
        AcHomeMode::SoftHome,
        (40, 440),
        true,
    ));

    // 3. ContinuityCommand::SendHid (no active session) and DisconnectSession always-on LIFE logs.
    let dir = std::env::temp_dir().join(format!(
        "cprxd-w17d-hid-log-{}-{}",
        std::process::id(),
        log::mono_us()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut cfg = EnvConfig::from_env();
    cfg.homekit_path = dir.join("homekit.bin");
    cfg.bt_cache_path = dir.join("bt-last.txt");
    let store = Arc::new(Mutex::new(
        PairingStore::load_or_init(&cfg.homekit_path).unwrap(),
    ));
    let stop = Arc::new(AtomicBool::new(false));
    let st = SharedRuntimeState::new(
        cfg,
        Arc::clone(&stop),
        "02:11:22:33:44:56".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x56],
        "02:11:22:33:44:55".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x55],
        store,
        ActiveSessionControl::new(),
    );

    st.handle_continuity_command(ContinuityCommand::SendHid {
        action: CarPlayHidAction::SiriVoicePulse,
    });
    st.handle_continuity_command(ContinuityCommand::DisconnectSession {
        clear_bt_last: false,
        bt_mac: None,
    });

    let diag = log::snapshot_diag(0, 0);
    assert!(
        diag.lines
            .iter()
            .any(|l| l.contains("SEND_HID: action=acBack sent=true pressed=true")),
        "missing open AcBack SEND_HID LIFE log"
    );
    assert!(
        diag.lines
            .iter()
            .any(|l| l.contains("SEND_HID: action=acBack sent=false pressed=false")),
        "missing closed AcBack SEND_HID LIFE log"
    );
    assert!(
        diag.lines
            .iter()
            .any(|l| l.contains("SEND_HID: action=playPausePulse sent=false")),
        "missing no-session PlayPausePulse SEND_HID LIFE log"
    );
    assert!(
        diag.lines
            .iter()
            .any(|l| l.contains("SEND_HID: action=siriVoicePulse sent=false")),
        "missing ContinuityCommand::SendHid SiriVoicePulse SEND_HID LIFE log"
    );
    assert!(
        diag.lines.iter().any(|l| {
            l.contains("DISCONNECT_SESSION: reason=ipc_command clear_bt_last=false bt_mac=None")
        }),
        "missing DISCONNECT_SESSION LIFE log on ACC-OFF/IPC disconnect"
    );

    // 4. ContinuityCommand::SetNavSplit dynamically updates state + logs SET_NAV_SPLIT LIFE event.
    st.handle_continuity_command(ContinuityCommand::SetNavSplit {
        enabled: true,
        hold: true,
    });
    assert_eq!(*st.nav_split.lock().unwrap(), (true, true));
    st.handle_continuity_command(ContinuityCommand::SetNavSplit {
        enabled: false,
        hold: true,
    });
    assert_eq!(*st.nav_split.lock().unwrap(), (false, false));
    let diag2 = log::snapshot_diag(0, 0);
    assert!(
        diag2
            .lines
            .iter()
            .any(|l| l.contains("SET_NAV_SPLIT: enabled=true hold=true")),
        "missing SET_NAV_SPLIT LIFE log"
    );

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn post_creds_coex_off_reboosts_mdns_when_idle_and_respects_active_or_suppressed() {
    let dir = std::env::temp_dir().join(format!(
        "cprxd-post-coex-mdns-reboost-{}-{}",
        std::process::id(),
        log::mono_us()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut cfg = EnvConfig::from_env();
    cfg.bt_coex_mode = BtCoexMode::None;
    cfg.homekit_path = dir.join("homekit.bin");
    cfg.bt_cache_path = dir.join("bt-last.txt");

    let stop = Arc::new(AtomicBool::new(false));
    let store = Arc::new(Mutex::new(
        PairingStore::load_or_init(&cfg.homekit_path).unwrap(),
    ));
    let st = SharedRuntimeState::new(
        cfg,
        Arc::clone(&stop),
        "02:11:22:33:44:56".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x56],
        "02:11:22:33:44:55".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x55],
        store,
        ActiveSessionControl::new(),
    );

    // 1) Idle & not suppressed: finish_post_creds_coex_off transitions coex AND re-boosts mDNS!
    let gen1 = st.bt_coex.allocate_handoff_gen();
    assert!(st.finish_post_creds_coex_off(gen1));
    assert_eq!(st.mdns_boost_count.load(Ordering::Relaxed), 1);

    // 2) Active session: finish_post_creds_coex_off returns false and MUST NOT boost mDNS!
    st.mock_session_active.store(true, Ordering::Release);
    let gen2 = st.bt_coex.allocate_handoff_gen();
    assert!(!st.finish_post_creds_coex_off(gen2));
    assert_eq!(st.mdns_boost_count.load(Ordering::Relaxed), 1);
    st.mock_session_active.store(false, Ordering::Release);

    // 3) Autoconnect suppressed (user_disconnected): coex transitions cleanly, mDNS stays quiet!
    st.set_user_disconnected(true);
    let gen3 = st.bt_coex.allocate_handoff_gen();
    assert!(st.finish_post_creds_coex_off(gen3));
    assert_eq!(st.mdns_boost_count.load(Ordering::Relaxed), 1);
    st.clear_mdns_autoconnect_suppression();

    // 4) End-to-end schedule_post_creds_handoff fires initial boost (count=2) AND instant
    //    post-coex re-boost (count=3) once RFCOMM closes and coex drops!
    st.schedule_post_creds_handoff(Some("58:E2:8F:45:90:A9".into()));
    assert!(st.mdns_boost_count.load(Ordering::Relaxed) >= 2);
    st.notify_post_creds_rfcomm_closed();
    for _ in 0..50 {
        if st.mdns_boost_count.load(Ordering::Relaxed) >= 3 {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(st.mdns_boost_count.load(Ordering::Relaxed), 3);

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn route_guidance_maps_all_maneuvers_0_to_53_route_states_and_backward_compat_json_and_logs() {
    use super::rtsp_callbacks::{map_iap2_maneuver, map_iap2_route_state};
    use crate::ipc::{
        CarPlayManeuverType, CarPlayRouteGuidance, CarPlayRouteState, ContinuityEvent,
        DistanceUnits,
    };
    use cprx_iap2::control::{
        Iap2Event, MSG_ROUTE_GUIDANCE_MANEUVER, MSG_ROUTE_GUIDANCE_UPDATE, RouteGuidanceUpdateData,
    };

    // 1) RouteState mapping (0..=6)
    assert_eq!(map_iap2_route_state(0), CarPlayRouteState::NotSet);
    assert_eq!(map_iap2_route_state(1), CarPlayRouteState::Active);
    assert_eq!(map_iap2_route_state(2), CarPlayRouteState::Arrived);
    assert_eq!(map_iap2_route_state(3), CarPlayRouteState::Rerouting);
    assert_eq!(map_iap2_route_state(4), CarPlayRouteState::Rerouting);
    assert_eq!(map_iap2_route_state(5), CarPlayRouteState::Rerouting);
    assert_eq!(map_iap2_route_state(6), CarPlayRouteState::Active);
    assert_eq!(map_iap2_route_state(99), CarPlayRouteState::NotSet);

    // 2) Full Apple iAP2 ManeuverType (0..=53) mapping incl. LHD U-turn & RoundaboutExit 1..=19
    assert_eq!(
        map_iap2_maneuver(0, None, None),
        CarPlayManeuverType::NoTurn
    );
    for c in [1u16, 20] {
        assert_eq!(map_iap2_maneuver(c, None, None), CarPlayManeuverType::Left);
    }
    for c in [2u16, 21] {
        assert_eq!(map_iap2_maneuver(c, None, None), CarPlayManeuverType::Right);
    }
    for c in [3u16, 5, 11, 15, 16, 17] {
        assert_eq!(
            map_iap2_maneuver(c, None, None),
            CarPlayManeuverType::Straight
        );
    }
    for c in [4u16, 18, 19, 26] {
        assert_eq!(
            map_iap2_maneuver(c, None, Some(false)),
            CarPlayManeuverType::UTurnLeft
        );
        assert_eq!(
            map_iap2_maneuver(c, None, None),
            CarPlayManeuverType::UTurnLeft
        );
        assert_eq!(
            map_iap2_maneuver(c, None, Some(true)),
            CarPlayManeuverType::UTurnRight
        );
    }
    for c in [6u16, 7] {
        assert_eq!(
            map_iap2_maneuver(c, None, None),
            CarPlayManeuverType::RoundaboutExit { exit_number: 1 }
        );
        assert_eq!(
            map_iap2_maneuver(c, Some(0), None),
            CarPlayManeuverType::RoundaboutExit { exit_number: 1 }
        );
        assert_eq!(
            map_iap2_maneuver(c, Some(3), None),
            CarPlayManeuverType::RoundaboutExit { exit_number: 3 }
        );
    }
    assert_eq!(
        map_iap2_maneuver(8, None, None),
        CarPlayManeuverType::OffRampRight
    );
    assert_eq!(
        map_iap2_maneuver(9, None, None),
        CarPlayManeuverType::MergeRight
    );
    for c in [10u16, 12, 27] {
        assert_eq!(
            map_iap2_maneuver(c, None, None),
            CarPlayManeuverType::Arrive
        );
    }
    assert_eq!(
        map_iap2_maneuver(13, None, None),
        CarPlayManeuverType::KeepLeft
    );
    assert_eq!(
        map_iap2_maneuver(14, None, None),
        CarPlayManeuverType::KeepRight
    );
    assert_eq!(
        map_iap2_maneuver(22, None, None),
        CarPlayManeuverType::OffRampLeft
    );
    assert_eq!(
        map_iap2_maneuver(23, None, None),
        CarPlayManeuverType::OffRampRight
    );
    assert_eq!(
        map_iap2_maneuver(24, None, None),
        CarPlayManeuverType::ArriveLeft
    );
    assert_eq!(
        map_iap2_maneuver(25, None, None),
        CarPlayManeuverType::ArriveRight
    );
    for code in 28u16..=46 {
        assert_eq!(
            map_iap2_maneuver(code, Some(99), None),
            CarPlayManeuverType::RoundaboutExit {
                exit_number: (code - 27) as u8,
            },
            "code {code} must always map directly to RoundaboutExit {}",
            code - 27
        );
    }
    assert_eq!(
        map_iap2_maneuver(47, None, None),
        CarPlayManeuverType::SharpLeft
    );
    assert_eq!(
        map_iap2_maneuver(48, None, None),
        CarPlayManeuverType::SharpRight
    );
    assert_eq!(
        map_iap2_maneuver(49, None, None),
        CarPlayManeuverType::SlightLeft
    );
    assert_eq!(
        map_iap2_maneuver(50, None, None),
        CarPlayManeuverType::SlightRight
    );
    assert_eq!(
        map_iap2_maneuver(51, None, None),
        CarPlayManeuverType::KeepRight
    );
    assert_eq!(
        map_iap2_maneuver(52, None, None),
        CarPlayManeuverType::KeepLeft
    );
    assert_eq!(
        map_iap2_maneuver(53, None, None),
        CarPlayManeuverType::KeepRight
    );

    // 3) CarPlayRouteGuidance backward-compatible JSON round-trip (legacy JSON omits all 6 new fields)
    let legacy_json = r#"{"route_state":"active","maneuver":{"kind":"left"},"distance_to_maneuver_m":200,"distance_units":"meters","road_name":"Main St"}"#;
    let decoded_legacy: CarPlayRouteGuidance = serde_json::from_str(legacy_json).unwrap();
    assert_eq!(decoded_legacy.route_state, CarPlayRouteState::Active);
    assert_eq!(decoded_legacy.maneuver, CarPlayManeuverType::Left);
    assert_eq!(decoded_legacy.distance_display, None);
    assert_eq!(decoded_legacy.maneuver_state, None);
    assert_eq!(decoded_legacy.driving_side_left, None);
    assert_eq!(decoded_legacy.junction_type, None);
    assert_eq!(decoded_legacy.junction_exit_angle_deg, None);
    assert_eq!(decoded_legacy.maneuver_raw_code, None);
    let reencoded_legacy = serde_json::to_string(&decoded_legacy).unwrap();
    assert!(!reencoded_legacy.contains("distance_display"));
    assert!(!reencoded_legacy.contains("maneuver_raw_code"));

    let rich = CarPlayRouteGuidance {
        route_state: CarPlayRouteState::Active,
        maneuver: CarPlayManeuverType::RoundaboutExit { exit_number: 2 },
        distance_to_maneuver_m: Some(150),
        distance_units: Some(DistanceUnits::Meters),
        road_name: Some("Elm St".into()),
        current_road_name: Some("Oak Ave".into()),
        destination_name: Some("Airport".into()),
        speed_limit_kph: None,
        eta_seconds: Some(600),
        distance_display: Some("150 m".into()),
        maneuver_state: Some(3),
        driving_side_left: Some(true),
        junction_type: Some(1),
        junction_exit_angle_deg: Some(-90),
        maneuver_raw_code: Some(29),
    };
    let rich_json = serde_json::to_string(&rich).unwrap();
    let rich_dec: CarPlayRouteGuidance = serde_json::from_str(&rich_json).unwrap();
    assert_eq!(rich_dec, rich);

    // 4) Live wire diagnostics (ROUTE_GUIDANCE_RX + WIFI_IAP2_UNHANDLED) & IPC forwarding
    let dir = std::env::temp_dir().join(format!(
        "cprxd-route-guidance-cb-{}-{}",
        std::process::id(),
        log::mono_us()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut cfg = EnvConfig::from_env();
    cfg.bt_coex_mode = BtCoexMode::None;
    cfg.homekit_path = dir.join("homekit.bin");
    cfg.bt_cache_path = dir.join("bt-last.txt");
    let stop = Arc::new(AtomicBool::new(false));
    let store = Arc::new(Mutex::new(
        PairingStore::load_or_init(&cfg.homekit_path).unwrap(),
    ));
    let st = SharedRuntimeState::new(
        cfg,
        Arc::clone(&stop),
        "02:11:22:33:44:56".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x56],
        "02:11:22:33:44:55".into(),
        [2, 0x11, 0x22, 0x33, 0x44, 0x55],
        store,
        ActiveSessionControl::new(),
    );
    let cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };

    cb.on_wifi_iap2_event(Iap2Event::RouteGuidance(Box::new(
        RouteGuidanceUpdateData {
            route_state: 1,
            maneuver_state: Some(2),
            current_road: Some("Oak Ave".into()),
            destination: Some("Airport".into()),
            eta_seconds: Some(600),
            distance_m: Some(150),
            distance_display: Some("150 m".into()),
            distance_units: Some(2),
            active_maneuver_index: Some(1),
            maneuver_type: Some(29),
            road_name: Some("Elm St".into()),
            driving_side_left: Some(true),
            junction_type: Some(1),
            junction_exit_angle_deg: Some(-90),
            raw_msg_id: MSG_ROUTE_GUIDANCE_UPDATE,
            raw_param_summary: vec![(0x0001, 1), (0x000A, 8), (0x000D, 2)],
            ..Default::default()
        },
    )));
    // Cached non-active maneuver logs wire diagnostics during initial 8 frames without emitting IPC
    cb.on_wifi_iap2_event(Iap2Event::RouteGuidanceManeuverCached {
        index: 2,
        active_index: Some(1),
        maneuver_type: Some(47),
        raw_param_summary: vec![(0x0001, 2), (0x0003, 1)],
    });
    // Unhandled Wi-Fi iAP2 msg logs once per msg_id per session (second occurrence suppressed)
    cb.on_wifi_iap2_event(Iap2Event::UnhandledMessage {
        msg_id: 0x5998,
        param_summary: vec![(0x0000, 2)],
    });
    cb.on_wifi_iap2_event(Iap2Event::UnhandledMessage {
        msg_id: 0x5998,
        param_summary: vec![(0x0000, 2)],
    });

    let evs = st.continuity_out.drain_all();
    assert_eq!(evs.len(), 1);
    let ContinuityEvent::RouteGuidance { guidance } = &evs[0] else {
        panic!("expected ContinuityEvent::RouteGuidance");
    };
    assert_eq!(guidance.route_state, CarPlayRouteState::Active);
    assert_eq!(
        guidance.maneuver,
        CarPlayManeuverType::RoundaboutExit { exit_number: 2 }
    );
    assert_eq!(guidance.distance_display.as_deref(), Some("150 m"));
    assert_eq!(guidance.maneuver_state, Some(2));
    assert_eq!(guidance.driving_side_left, Some(true));
    assert_eq!(guidance.junction_type, Some(1));
    assert_eq!(guidance.junction_exit_angle_deg, Some(-90));
    assert_eq!(guidance.maneuver_raw_code, Some(29));

    let diag = log::snapshot_diag(0, 0);
    assert!(
        diag.lines.iter().any(|l| {
            l.contains("ROUTE_GUIDANCE_RX:")
                && l.contains("msg=0x5201")
                && l.contains("raw=[0x0001:1,0x000a:8,0x000d:2]")
        }),
        "expected ROUTE_GUIDANCE_RX initial raw log"
    );
    assert!(
        diag.lines.iter().any(|l| {
            l.contains("ROUTE_GUIDANCE_RX:")
                && l.contains("msg=0x5202 cached_only=true idx=2")
                && l.contains("raw=[0x0001:2,0x0003:1]")
        }),
        "expected ROUTE_GUIDANCE_RX cached maneuver raw log"
    );
    assert_eq!(
        diag.lines
            .iter()
            .filter(|l| l.contains("WIFI_IAP2_UNHANDLED: msg_id=0x5998"))
            .count(),
        1,
        "unknown msg_id must log exactly once per session"
    );
    assert_eq!(MSG_ROUTE_GUIDANCE_MANEUVER, 0x5202);

    // Verify RouteGuidanceLogState rate-limiting: first 8 frames include raw, identical frames
    // within <2s are suppressed, signature changes and >=2s periodic ticks log without raw,
    // and reset() restores the 8-frame raw window and unhandled dedup table.
    let mut rlog = RouteGuidanceLogState::default();
    let t0 = Instant::now();
    let sig_a = (
        CarPlayRouteState::Active,
        CarPlayManeuverType::Right,
        Some(2),
        None,
        Some("Elm St".to_string()),
        Some("Oak Ave".to_string()),
    );
    for i in 0..8 {
        assert_eq!(
            rlog.on_route_guidance(t0 + Duration::from_millis(i * 100), sig_a.clone()),
            (true, true),
            "initial frame {i} must log with raw summary"
        );
    }
    assert!(!rlog.on_cached_maneuver());
    assert_eq!(
        rlog.on_route_guidance(t0 + Duration::from_millis(900), sig_a.clone()),
        (false, false),
        "identical countdown frame within <2s after frame 8 must be rate-limited"
    );
    let sig_b = (
        CarPlayRouteState::Active,
        CarPlayManeuverType::RoundaboutExit { exit_number: 2 },
        Some(29),
        Some(-90),
        Some("Elm St".to_string()),
        Some("Oak Ave".to_string()),
    );
    assert_eq!(
        rlog.on_route_guidance(t0 + Duration::from_millis(950), sig_b.clone()),
        (true, false),
        "maneuver/angle change must log immediately without raw"
    );
    assert_eq!(
        rlog.on_route_guidance(t0 + Duration::from_millis(3_000), sig_b.clone()),
        (true, false),
        ">=2s periodic tick must log without raw"
    );
    assert!(rlog.on_unhandled_msg(0x5555));
    assert!(!rlog.on_unhandled_msg(0x5555));
    rlog.reset();
    assert!(rlog.on_unhandled_msg(0x5555));
    assert_eq!(rlog.on_route_guidance(t0, sig_a), (true, true));

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn active_call_mid_wifi_handoff_defers_ctrl_invite_and_mdns_until_ready_or_call_end() {
    use cprx_rtsp::server::RtspCallbacks;

    let dir = std::env::temp_dir().join(format!("cprxd-call-defer-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let mut cfg = EnvConfig::from_env();
    cfg.run_dir = dir.clone();
    cfg.homekit_path = dir.join("homekit.bin");
    cfg.bt_cache_path = dir.join("bt-last.txt");
    cfg.start_audio_output_unready = true;

    let mut store = PairingStore::load_or_init(&cfg.homekit_path).unwrap();
    store
        .upsert_controller("11111111-2222-4333-8444-555555555555".into(), [0x55; 32])
        .unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let st = SharedRuntimeState::new(
        cfg,
        Arc::clone(&stop),
        "02:00:00:00:00:01".into(),
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x01],
        "02:00:00:00:00:02".into(),
        [0x02, 0x00, 0x00, 0x00, 0x00, 0x02],
        Arc::new(Mutex::new(store)),
        ActiveSessionControl::new(),
    );
    let cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };
    let peer = CarPlayCtrlPeer {
        instance: "TestPhone".into(),
        bt_id: Some("AA:BB:CC:DD:EE:01".into()),
        port: 49152,
        addrs: vec!["192.0.2.10".parse().unwrap()],
    };

    // Started unready, no active call yet -> normal Wi-Fi invite & mDNS allowed!
    assert!(!st.is_audio_output_ready());
    assert!(!st.is_call_hijack_deferred());
    assert!(!st.should_suppress_ctrl_invite());
    assert!(st.can_advertise_mdns());
    assert!(st.should_invite_mdns_peer(&peer));
    assert!(!cb.should_suppress_incoming_session());

    // Call becomes active mid-Wi-Fi-handoff while speakers are still off -> defer ALL connect paths!
    st.set_bt_call_active(true);
    assert!(st.is_call_hijack_deferred());
    assert!(st.should_suppress_ctrl_invite());
    assert!(!st.can_advertise_mdns());
    assert!(!st.should_invite_mdns_peer(&peer));
    assert!(cb.should_suppress_incoming_session());

    // Release #1: IPC `SetAudioOutputReady { ready: true }` unblocks immediately + boosts mDNS!
    let boosts_before = st.mdns_boost_count.load(Ordering::Relaxed);
    st.handle_continuity_command(ContinuityCommand::SetAudioOutputReady { ready: true });
    assert!(st.is_audio_output_ready());
    assert!(!st.is_call_hijack_deferred());
    assert!(!st.should_suppress_ctrl_invite());
    assert!(st.can_advertise_mdns());
    assert!(st.should_invite_mdns_peer(&peer));
    assert!(!cb.should_suppress_incoming_session());
    assert_eq!(
        st.mdns_boost_count.load(Ordering::Relaxed),
        boosts_before + 1
    );

    // Re-enter unready while call is still active -> deferred again;
    // Release #2: BT call ends (`set_bt_call_active(false)`) unblocks immediately + boosts mDNS!
    st.handle_continuity_command(ContinuityCommand::SetAudioOutputReady { ready: false });
    assert!(st.is_call_hijack_deferred());
    assert!(st.should_suppress_ctrl_invite());

    let boosts_before2 = st.mdns_boost_count.load(Ordering::Relaxed);
    st.set_bt_call_active(false);
    assert!(!st.is_call_hijack_deferred());
    assert!(!st.should_suppress_ctrl_invite());
    assert!(st.should_invite_mdns_peer(&peer));
    assert_eq!(
        st.mdns_boost_count.load(Ordering::Relaxed),
        boosts_before2 + 1
    );

    // Release #3: RFCOMM closes (`on_bt_rfcomm_closed`) while a call was active & audio unready ->
    // MUST clear `bt_call_active`, release deferral, and boost mDNS so Wi-Fi reconnects never wedge!
    st.set_bt_call_active(true);
    assert!(st.is_call_hijack_deferred());
    assert!(st.should_suppress_ctrl_invite());
    let boosts_before3 = st.mdns_boost_count.load(Ordering::Relaxed);
    st.on_bt_rfcomm_closed();
    assert!(!st.is_bt_call_active());
    assert!(!st.is_call_hijack_deferred());
    assert!(!st.should_suppress_ctrl_invite());
    assert!(st.can_advertise_mdns());
    assert!(st.should_invite_mdns_peer(&peer));
    assert_eq!(
        st.mdns_boost_count.load(Ordering::Relaxed),
        boosts_before3 + 1
    );

    // Calling `on_bt_rfcomm_closed` while no call is deferred is a silent no-op (0 extra mDNS boost)
    st.on_bt_rfcomm_closed();
    assert_eq!(
        st.mdns_boost_count.load(Ordering::Relaxed),
        boosts_before3 + 1
    );

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn audio_stream_error_messages_route_to_err_not_life() {
    use super::rtsp_callbacks::is_audio_stream_error_msg;

    assert!(is_audio_stream_error_msg(
        "AUDIO_RX_ERR: stream_type=102 kind=decrypt"
    ));
    assert!(is_audio_stream_error_msg(
        "CARPLAY_MIC_TX_ERR: failed to spawn cprx-mic-tx thread: EAGAIN"
    ));
    assert!(is_audio_stream_error_msg(
        "CARPLAY_MIC_CAP_ERR: err=EIO suppressed=0"
    ));
    assert!(is_audio_stream_error_msg(
        "CARPLAY_MIC_TX_WARN: UDP data socket clone failed"
    ));
    assert!(!is_audio_stream_error_msg(
        "CARPLAY_MIC_TX_ACTIVE: codec=Opus rate=16000 spf=320 aec=on"
    ));
    assert!(!is_audio_stream_error_msg(
        "CARPLAY_MIC_AEC_ACTIVE: codec=Opus rate=16000 late=true"
    ));
    assert!(!is_audio_stream_error_msg(
        "CARPLAY_AUDIO_RX_ACTIVE: stream_type=102"
    ));
}
