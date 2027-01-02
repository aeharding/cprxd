// SPDX-License-Identifier: GPL-3.0-or-later
//! Audio mixer/Opus/ducking wire fixture tests, mode snapshot tests, and audio diagnostics tests.

use super::make_test_state_with;
use crate::ipc::{
    ContinuityCommand, ContinuityEnvelope, ContinuityEvent, Entity, ModeChangeRequest,
    ModeTransferType, ResourceConstraint, ResourceTransfer, SpeechMode, SpeechState,
};
use crate::log;
use crate::session::hid_sink::DaemonMixerCallbacks;
use crate::session::rtsp_callbacks::snapshot_from_wire_modes;
use crate::session::telemetry::{format_mode_change_request_summary, format_wire_modes_summary};
use crate::session::{CoexEnterOutcome, DaemonRtspCallbacks, SharedRuntimeState};
use cprx_hap::store::PairingStore;
use cprx_media::alsa::StereoPlaybackSink;
use cprx_media::codecs::{AudioFormatSpec, DownlinkDecoder, UplinkEncoder};
use cprx_media::mixer::{
    AudioMixerHandle, AudioRingStats, AutoUnduckReason, MixerCallbacks, MixerCore, MixerLane,
    db_to_linear,
};
use cprx_rtsp::server::{AudioStreamSetup, RtspCallbacks, WireModesState};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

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
    fn on_alt_audio_state(&self, _active: bool, _wait_ms: u64) {}
    fn on_nav_split_state(&self, _active: bool) {}
    fn on_audio_error(&self, _msg: &str) {}
}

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
    assert_eq!(snap.screen.screen_owner, Entity::Accessory);
    assert_eq!(snap.screen.screen_permanent_owner, Entity::Accessory);
    assert!(!snap.screen.screen_borrowed);
    assert_eq!(snap.main_audio.main_audio_owner, Entity::Controller);
    assert_eq!(
        snap.main_audio.main_audio_permanent_owner,
        Entity::Accessory
    );
    assert!(snap.main_audio.main_audio_borrowed);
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

fn verify_fixture_duck_audio_cases(doc: &serde_json::Value) {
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
}

fn verify_fixture_opus_48k_cases(doc: &serde_json::Value) {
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
        let expected_48k = ((enc_samples.min(960) as u64) * 48_000 / u64::from(rate)) as usize;
        assert_eq!(
            decoded_pcm.len(),
            expected_48k,
            "Opus case {} decoded unexpected 48 kHz sample count",
            case["ios_family"]
        );
    }
}

fn verify_fixture_radio_priority_edges(
    doc: &serde_json::Value,
    st: &Arc<SharedRuntimeState>,
    stop: &Arc<AtomicBool>,
) {
    let mut last_wd_gen = 0u32;
    for step in doc["radio_priority_edges"].as_array().unwrap() {
        let action = step["action"].as_str().unwrap();
        let expected = step["expected_wifi_priority"].as_bool();
        match action {
            "mdns_ctrl_found" => {
                if let CoexEnterOutcome::Entered { watchdog_gen } = st
                    .policy
                    .enter_coex_off_if_needed("mdns_ctrl_found", stop, || false)
                {
                    last_wd_gen = watchdog_gen.unwrap();
                    st.emit_radio_priority(true);
                }
            }
            "connect_watchdog" => {
                if st
                    .policy
                    .restore_coex_if_gen(last_wd_gen, "connect_watchdog", || false)
                {
                    log::inc_coex_watchdog();
                    st.emit_radio_priority(false);
                }
            }
            "post_wifi_creds" => {
                let g = st.policy.allocate_handoff_gen_for_test();
                let (run_wd, tr) = st.policy.apply_post_creds_coex_off(g, stop, || false);
                assert!(run_wd);
                if tr {
                    st.emit_radio_priority(true);
                }
            }
            "session_live" => {
                if st.policy.enter_coex_session_live_for_test(stop) {
                    st.emit_radio_priority(true);
                }
            }
            "set_pairing_mode_true" => {
                st.handle_continuity_command(ContinuityCommand::SetPairingMode { active: true });
            }
            "set_pairing_mode_false" => {
                st.handle_continuity_command(ContinuityCommand::SetPairingMode { active: false });
            }
            "session_ended" => st.restore_bt_coex("session_ended"),
            other => panic!("unexpected radio_priority_edges action {other}"),
        }
        let drained = st.continuity_out.drain_all();
        let got = drained.into_iter().find_map(|ev| match ev {
            ContinuityEvent::RadioPriority { wifi_priority } => Some(wifi_priority),
            _ => None,
        });
        assert_eq!(got, expected, "RadioPriority mismatch on action '{action}'");
    }
}

#[test]
fn ios_wire_15_18_26_fixture_verifies_duck_db_opus_48k_radio_priority_and_pairing_rpcs() {
    let raw_fixture = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/ios_wire_15_18_26.json"
    ));
    let doc: serde_json::Value =
        serde_json::from_str(raw_fixture).expect("valid ios_wire_15_18_26.json fixture");

    verify_fixture_duck_audio_cases(&doc);
    verify_fixture_opus_48k_cases(&doc);

    let (dir, st, stop) = make_test_state_with("ios-fix", |dir, _cfg, store| {
        let pk1 = PairingStore::generate_fresh(dir.join("k1.bin"))
            .unwrap()
            .public_key_bytes();
        let pk2 = PairingStore::generate_fresh(dir.join("k2.bin"))
            .unwrap()
            .public_key_bytes();
        store
            .upsert_controller("11111111-1111-4111-8111-111111111111".into(), pk1)
            .unwrap();
        store
            .upsert_controller("22222222-2222-4222-8222-222222222222".into(), pk2)
            .unwrap();
        store.set_last_bt_mac("02:11:22:33:44:55").unwrap();
        assert_eq!(store.last_bt_mac(), Some("02:11:22:33:44:55"));
        assert_eq!(store.paired_count(), 2);
    });

    verify_fixture_radio_priority_edges(&doc, &st, &stop);

    st.handle_continuity_command(ContinuityCommand::ForgetDevice {
        bt_mac: Some("02:11:22:33:44:55".into()),
        controller_id: Some("11111111-1111-4111-8111-111111111111".into()),
    });
    assert!(st.is_mdns_autoconnect_suppressed());
    assert_eq!(st.store.lock().unwrap().last_bt_mac(), None);
    assert_eq!(st.store.lock().unwrap().paired_count(), 1);
    assert!(
        st.store
            .lock()
            .unwrap()
            .find_controller("22222222-2222-4222-8222-222222222222")
            .is_some()
    );

    st.handle_continuity_command(ContinuityCommand::ClearPairings);
    assert_eq!(st.store.lock().unwrap().paired_count(), 0);
    assert!(!st.is_user_disconnected());
    assert!(!st.is_mdns_autoconnect_suppressed());
    let reloaded = PairingStore::load_existing(&st.cfg.homekit_path).unwrap();
    assert_eq!(reloaded.paired_count(), 0);

    log::emit_boot_stage("fixture_diag_marker", Some("ok"));
    st.continuity_out.drain_all();
    st.handle_continuity_command(ContinuityCommand::DumpDiag);
    let diag_ev = st
        .continuity_out
        .drain_all()
        .into_iter()
        .find(|ev| matches!(ev, ContinuityEvent::DiagDump { .. }))
        .expect("DumpDiag must emit ContinuityEvent::DiagDump");
    let line = ContinuityEnvelope::event(999, diag_ev)
        .to_ndjson_line()
        .expect("DiagDump line must stay <= 16 KiB");
    assert!(line.len() <= crate::ipc::MAX_IPC_LINE_BYTES);
    assert!(line.contains("fixture_diag_marker"));

    let _ = std::fs::remove_dir_all(&dir);
}

fn exercise_audio_stream_setups(cb: &DaemonRtspCallbacks) {
    let base_setup =
        |stream_type, conn_id, audio_format, audio_type: &str, latency, spf, peer_ctrl| {
            AudioStreamSetup {
                stream_type,
                stream_connection_id: conn_id,
                audio_format,
                audio_type: audio_type.into(),
                audio_latency_ms: latency,
                input: false,
                spf,
                ct: None,
                audio_buffer_size: None,
                raw_keys: vec!["audioFormat".into(), "audioType".into(), "type".into()],
                peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                peer_scope_id: 0,
                peer_data_port: None,
                peer_control_port: peer_ctrl,
                shared_secret: [0x33; 32],
            }
        };

    let ports_100 = cb
        .on_setup_audio(base_setup(100, 9001, 1 << 15, "media", 50, 0, None))
        .expect("setup audio stream 100");
    assert_eq!(ports_100.control_port, None);
    cb.on_teardown_audio(100);

    let ports_102 = cb
        .on_setup_audio(base_setup(
            102,
            9002,
            1 << 22,
            "media",
            1000,
            1024,
            Some(57249),
        ))
        .expect("setup MainHighAudio stream 102");
    assert!(ports_102.control_port.is_some());
    cb.on_teardown_audio(102);

    let ports_101 = cb
        .on_setup_audio(base_setup(101, 9003, 1 << 28, "default", 80, 0, None))
        .expect("setup AltAudio stream 101");
    assert_eq!(ports_101.control_port, None);
    cb.on_teardown_audio(101);
}

fn assert_modes_and_audio_diag_lines(marker: &str) {
    let diag = log::snapshot_diag(0, 0);
    assert!(diag.lines.iter().any(|l| l.contains(marker)));
    assert!(diag.lines.iter().any(|l| {
        l.contains("MODES_CHANGED: dir=ios")
            && l.contains("main_audio=ctrl(perm=ctrl)")
            && l.contains("speech=ctrl(1)")
    }));
    assert!(diag.lines.iter().any(|l| {
        l.contains("CARPLAY_CLOSE_AUDIO: stream_type=100")
            && l.contains("rx_pkts=0")
            && l.contains("rx_frames=0")
            && l.contains("max_peak_i16=0")
            && l.contains("rtp_ooo=0 rtp_lost=0 rtp_rtx_tx=0 rtp_rtx_ok=0")
    }));
    assert!(diag.lines.iter().any(|l| {
        l.contains("CARPLAY_CLOSE_AUDIO: stream_type=101")
            && l.contains("rtp_ooo=0 rtp_lost=0 rtp_rtx_tx=0 rtp_rtx_ok=0 alt_underruns=0")
    }));
    for expected in [
        "CARPLAY_AUDIO_DUCK: volume_db=-12.0 duration_ms=500 hw_split_bypass=false media_muted=false",
        "CARPLAY_AUDIO_DUCK: volume_db=-14.0 duration_ms=500 hw_split_bypass=false media_muted=false",
        "CARPLAY_AUDIO_DUCK: volume_db=-14.0 duration_ms=500 hw_split_bypass=true media_muted=false",
        "CARPLAY_AUDIO_DUCK: volume_db=-144.0 duration_ms=200 hw_split_bypass=false media_muted=false",
        "CARPLAY_AUDIO_UNDUCK: volume_db=0.0 duration_ms=200 media_muted=false",
        "SET_MEDIA_MUTED: muted=true",
        "CARPLAY_AUDIO_DUCK: volume_db=-14.0 duration_ms=500 hw_split_bypass=true media_muted=true",
        "CARPLAY_AUDIO_UNDUCK: volume_db=0.0 duration_ms=500 media_muted=true",
        "SET_MEDIA_MUTED: muted=false",
        "CARPLAY_AUDIO_UNDUCK: reason=alt_grace",
        "CARPLAY_AUDIO_UNDUCK: reason=watchdog",
        "CARPLAY_ALT_AUDIO_STATE: active=true wait_ms=82",
        "AUDIO_RING_STATS: depth_ms=420 min_ms=215 max_ms=780 target_ms=600 drift_ppm=0 underruns=0 alt_underruns=0 trims=0 alt_max_ms=40",
    ] {
        assert!(
            diag.lines.iter().any(|l| l.contains(expected)),
            "missing `{expected}` in flight recorder"
        );
    }
}

#[test]
fn modes_transition_and_audio_diagnostics_log_loudly_without_spam() {
    let (dir, st, stop) = make_test_state_with("modes-audio-diag", |_, cfg, _| {
        cfg.iap2.wifi_iap2 = false;
    });
    let mixer = AudioMixerHandle::spawn(false, NullSink, Arc::new(NullMixerCb), Arc::clone(&stop));
    st.set_audio_mixer(mixer);
    let cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };

    log::set_verbose(false);
    let initial = WireModesState::initial();
    assert_eq!(
        format_wire_modes_summary(&initial),
        "screen=ctrl(perm=ctrl) main_audio=acc(perm=acc) speech=none(-1) call=none tbt=none"
    );
    assert!(st.record_modes_transition(&initial));
    assert!(!st.record_modes_transition(&initial));

    let mut active_audio = initial.clone();
    active_audio.main_audio_entity = 1;
    active_audio.main_audio_permanent = 1;
    active_audio.speech_entity = 1;
    active_audio.speech_mode = 1;
    cb.on_modes_changed(&active_audio);
    assert!(!st.record_modes_transition(&active_audio));

    st.clear_logged_modes();
    assert!(st.record_modes_transition(&active_audio));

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

    exercise_audio_stream_setups(&cb);

    st.handle_continuity_command(ContinuityCommand::SetNavSplit {
        enabled: true,
        hold: false,
    });
    cb.on_duck_audio(-12.0, 500.0);
    let mut no_siri = active_audio;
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

    // Sync head-unit entertainment mute -> reflected atomically in mixer & duck/unduck LIFE logs.
    st.handle_continuity_command(ContinuityCommand::SetMediaMuted { muted: true });
    assert!(st.media.is_media_muted());
    assert!(st.audio_mixer().unwrap().is_media_muted());
    cb.on_duck_audio(-14.0, 500.0);
    cb.on_unduck_audio(0.0, 500.0);
    st.handle_continuity_command(ContinuityCommand::SetMediaMuted { muted: false });
    assert!(!st.media.is_media_muted());
    assert!(!st.audio_mixer().unwrap().is_media_muted());

    let mixer_cb = DaemonMixerCallbacks {
        state: Arc::clone(&st),
    };
    mixer_cb.on_alt_audio_state(true, 82);
    mixer_cb.on_auto_unduck(AutoUnduckReason::AltGrace);
    mixer_cb.on_auto_unduck(AutoUnduckReason::Watchdog);
    mixer_cb.on_audio_ring_stats(AudioRingStats {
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

    st.handle_continuity_command(ContinuityCommand::SetNavSplit {
        enabled: true,
        hold: true,
    });
    assert_eq!(st.media.nav_split_state(), (true, true));
    cb.on_session_ended(1, "test_end");
    assert_eq!(
        st.media.nav_split_state(),
        (true, false),
        "on_session_ended must clear nav_split.hold while preserving enabled"
    );

    let marker = format!("SETUP_AUDIO_FAILED: test_marker_{}", log::mono_us());
    cb.on_log_warn(&marker);
    assert_modes_and_audio_diag_lines(&marker);

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn set_media_muted_before_mixer_attach_seeds_mixer_and_survives_session_end() {
    let (dir, st, stop) = make_test_state_with("media-mute-seed", |_, cfg, _| {
        cfg.iap2.wifi_iap2 = false;
    });
    st.handle_continuity_command(ContinuityCommand::SetMediaMuted { muted: true });
    assert!(st.media.is_media_muted());

    let mixer = AudioMixerHandle::spawn(true, NullSink, Arc::new(NullMixerCb), Arc::clone(&stop));
    st.set_audio_mixer(mixer);
    assert!(
        st.audio_mixer().unwrap().is_media_muted(),
        "set_audio_mixer must apply cached head-unit media_muted state"
    );

    let cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };
    cb.on_session_ended(1, "test_end");
    assert!(st.media.is_media_muted());
    assert!(
        st.audio_mixer().unwrap().is_media_muted(),
        "head-unit entertainment mute must persist across CarPlay session disconnects"
    );

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn concurrent_set_audio_mixer_and_routing_commands_never_diverge() {
    for round in 0..12u32 {
        let (dir, st, stop) = make_test_state_with(&format!("race-{round}"), |_, cfg, _| {
            cfg.iap2.wifi_iap2 = false;
        });
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let st_cmd = Arc::clone(&st);
        let b_cmd = Arc::clone(&barrier);
        let cmd_thread = std::thread::spawn(move || {
            b_cmd.wait();
            for step in 0..32u32 {
                let muted = (step + round) % 2 == 0;
                let enabled = (step + round) % 3 != 0;
                let hold = enabled && (step % 4 == 0);
                st_cmd.handle_continuity_command(ContinuityCommand::SetMediaMuted { muted });
                st_cmd.handle_continuity_command(ContinuityCommand::SetNavSplit { enabled, hold });
                st_cmd.handle_continuity_command(ContinuityCommand::SetNavGain {
                    gain_db: if muted { -6.0 } else { 0.0 },
                });
            }
        });

        let mixer =
            AudioMixerHandle::spawn(false, NullSink, Arc::new(NullMixerCb), Arc::clone(&stop));
        barrier.wait();
        st.set_audio_mixer(mixer);
        cmd_thread.join().unwrap();

        let installed = st.audio_mixer().expect("mixer installed");
        assert_eq!(
            installed.is_media_muted(),
            st.media.is_media_muted(),
            "round {round}: mixer and MediaRuntimeState media_muted diverged"
        );
        assert_eq!(
            installed.nav_split_config(),
            st.media.nav_split_state(),
            "round {round}: mixer and MediaRuntimeState nav_split diverged"
        );
        stop.store(true, Ordering::SeqCst);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
