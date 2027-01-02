// SPDX-License-Identifier: GPL-3.0-or-later
//! OEM icon caching, AirPlay feature bits, HID bridge observability, and `SendHid` logging tests.

use super::{make_test_state, make_test_state_with};
use crate::ipc::{CarPlayHidAction, ContinuityCommand, ContinuityEvent, OemIconDescriptor};
use crate::log;
use crate::session::continuity_cmd::apply_host_screen_timesync_update;
use crate::session::hid_sink::{
    dispatch_continuity_hid, format_send_hid_detail, send_knob_with_boost, send_pulse_step_to_tx,
    send_touch_with_boost,
};
use crate::session::{DaemonRtspCallbacks, HidBridgeSink, PairingStoreBtPeerCache};
use cprx_hid::descriptors::{HID_KNOB_UUID, HID_MEDIA_UUID, HID_TOUCH_UUID};
use cprx_hid::hid_bridge::HidOutputSink;
use cprx_hid::pulse::{HidPulseQueue, HidPulseStep};
use cprx_hid::touch::{TouchConfig, TouchContact, TouchTracker};
use cprx_iap2::bluez::BtPeerCache;
use cprx_os::wake::WakeNotifier;
use cprx_rtsp::bplist;
use cprx_rtsp::events::ReverseEventSender;
use cprx_rtsp::server::RtspCallbacks;
use cprx_rtsp::timesync::TimeSyncBoostHandle;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

fn make_valid_png_with_idat(px: u32, payload_byte: u8) -> Vec<u8> {
    let mut out = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(b"IHDR");
    ihdr.extend_from_slice(&px.to_be_bytes());
    ihdr.extend_from_slice(&px.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    out.extend_from_slice(&13u32.to_be_bytes());
    out.extend_from_slice(&ihdr);
    out.extend_from_slice(&crc32fast::hash(&ihdr).to_be_bytes());

    let idat = [b'I', b'D', b'A', b'T', 0x78, 0x9c, payload_byte, 0x00, 0x01];
    out.extend_from_slice(&((idat.len() - 4) as u32).to_be_bytes());
    out.extend_from_slice(&idat);
    out.extend_from_slice(&crc32fast::hash(&idat).to_be_bytes());

    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(b"IEND");
    out.extend_from_slice(&crc32fast::hash(b"IEND").to_be_bytes());
    out
}

fn make_plte_png(width: u32, height: u32) -> Vec<u8> {
    fn push_chunk(out: &mut Vec<u8>, tag: &[u8; 4], payload: &[u8]) {
        out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        out.extend_from_slice(tag);
        out.extend_from_slice(payload);
        let mut crc_buf = Vec::with_capacity(4 + payload.len());
        crc_buf.extend_from_slice(tag);
        crc_buf.extend_from_slice(payload);
        out.extend_from_slice(&crc32fast::hash(&crc_buf).to_be_bytes());
    }
    let mut png = Vec::new();
    png.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 3, 0, 0, 0]);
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

#[test]
fn hid_bridge_sink_returns_false_when_idle_and_logs_drops_and_parse_errors_rate_limited() {
    let (dir, st, _stop) = make_test_state("hid-obs");
    let sink = HidBridgeSink {
        state: Arc::clone(&st),
    };
    let mut tracker = TouchTracker::new(TouchConfig::default());
    let touch_rep = tracker
        .feed(&[TouchContact {
            slot: 0,
            down: true,
            x: 10,
            y: 20,
        }])
        .report
        .unwrap();

    assert!(!sink.send_knob_report(&[0, 0, 0, 1]));
    assert!(!sink.send_touch_report(&touch_rep));
    assert!(!sink.send_knob_report(&[0, 0, 0, 2]));
    sink.on_parse_error(b"M keyframe\x00bad");
    sink.on_parse_error(b"T 1 999 240");

    let diag = log::snapshot_diag(0, 0);
    assert!(
        diag.lines
            .iter()
            .any(|l| l.contains("HID_DROP_NO_SESSION: kind=knob suppressed=0"))
    );
    assert!(
        diag.lines
            .iter()
            .any(|l| l.contains("HID_PARSE_ERR: len=14 preview=\"M keyframe.bad\" suppressed=0"))
    );
    assert_eq!(st.hid.suppressed_log_counts(), (2, 1));

    let tx = ReverseEventSender::new();
    let boost_touch = TimeSyncBoostHandle::new();
    let boost_knob = TimeSyncBoostHandle::new();
    assert!(!boost_touch.is_boosted(Instant::now()));
    assert!(send_touch_with_boost(
        &tx,
        Some(&boost_touch),
        &[1, 10, 0, 20, 0],
        true,
        true,
        Duration::from_secs(3),
    ));
    assert!(
        boost_touch.is_boosted(Instant::now()),
        "touch HID send must arm TimeSync radio keep-awake boost"
    );
    assert!(!boost_knob.is_boosted(Instant::now()));
    assert!(send_knob_with_boost(
        &tx,
        Some(&boost_knob),
        &[0, 0, 0, 1],
        Duration::from_secs(3),
    ));
    assert!(
        boost_knob.is_boosted(Instant::now()),
        "knob HID send must arm TimeSync radio keep-awake boost"
    );

    assert!(tx.send_hid_report_static(HID_KNOB_UUID, &[0, 0, 0, 1]));
    assert!(tx.send_touch_hid_report_classified(HID_TOUCH_UUID, &[1, 0, 0, 0, 0], true, false));
    tx.close();
    let boost_closed = TimeSyncBoostHandle::new();
    assert!(!send_touch_with_boost(
        &tx,
        Some(&boost_closed),
        &[1, 0, 0, 0, 0],
        true,
        false,
        Duration::from_secs(3),
    ));
    assert!(!send_knob_with_boost(
        &tx,
        Some(&boost_closed),
        &[0, 0, 0, 1],
        Duration::from_secs(3),
    ));
    assert!(
        !boost_closed.is_boosted(Instant::now()),
        "closed event channel must not arm TimeSync boost"
    );
    assert!(!tx.send_hid_report_static(HID_KNOB_UUID, &[0, 0, 0, 1]));
    assert!(!tx.send_touch_hid_report_classified(HID_TOUCH_UUID, &[1, 0, 0, 0, 0], true, false));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn synthetic_touch_pulse_routing_and_host_screen_timesync_updates() {
    // Synthetic touch pulses (AcHomePulse) route cleanly on open channels and fail closed when closed.
    let tx_pulse = ReverseEventSender::new();
    let touch_step = HidPulseStep::Report {
        uuid: HID_TOUCH_UUID,
        payload: vec![1, 42, 0, 184, 1],
    };
    let knob_step = HidPulseStep::Report {
        uuid: HID_KNOB_UUID,
        payload: vec![0x04, 0, 0, 0],
    };
    let media_step = HidPulseStep::Report {
        uuid: HID_MEDIA_UUID,
        payload: vec![0x04],
    };
    assert!(send_pulse_step_to_tx(&tx_pulse, &touch_step));
    assert!(send_pulse_step_to_tx(&tx_pulse, &knob_step));
    assert!(send_pulse_step_to_tx(&tx_pulse, &media_step));
    tx_pulse.close();
    assert!(!send_pulse_step_to_tx(&tx_pulse, &touch_step));

    // Host ChangeModes screen transfers:
    // - Take (1) / Borrow (3) clear screen_active
    // - Unborrow (4) triggers only a self-expiring boost (never latches screen_active=true)
    // - Untake (2) restores screen_active=true and triggers boost
    let boost_modes = TimeSyncBoostHandle::new();
    boost_modes.set_screen_active(true);
    apply_host_screen_timesync_update(Some(3), &boost_modes, Duration::from_secs(3));
    assert!(!boost_modes.is_screen_active());
    apply_host_screen_timesync_update(Some(4), &boost_modes, Duration::from_secs(3));
    assert!(
        !boost_modes.is_screen_active(),
        "Unborrow must not latch screen_active=true (permanentEntity may be Accessory)"
    );
    assert!(boost_modes.is_boosted(Instant::now()));
    apply_host_screen_timesync_update(Some(2), &boost_modes, Duration::from_secs(3));
    assert!(boost_modes.is_screen_active());
    apply_host_screen_timesync_update(Some(1), &boost_modes, Duration::from_secs(3));
    assert!(!boost_modes.is_screen_active());
}

#[test]
fn oem_icons_monotonic_gen_invalidates_info_cache_and_logs_empty_ready_err() {
    let (dir, st, _stop) = make_test_state_with("oem-gen", |dir, cfg, _| {
        cfg.oem_icon_dir = dir.join("empty-assets");
    });
    assert_ne!(crate::AIRPLAY_FEATURES & (1 << 20), 0);
    assert_ne!(crate::AIRPLAY_FEATURES & (1 << 26), 0);
    let rtsp_cb = DaemonRtspCallbacks {
        state: Arc::clone(&st),
    };

    let empty_info = rtsp_cb.info_bplist_bytes();
    let dec_empty = bplist::decode(&empty_info).expect("decode empty-icon /info");
    assert!(dec_empty.get("oemIcons").is_none());
    let fmts = dec_empty
        .get("audioFormats")
        .and_then(bplist::Plist::as_array)
        .unwrap();
    assert_eq!(fmts.len(), 9);
    assert!(
        fmts.iter()
            .any(|f| f.get("type").and_then(bplist::Plist::as_u64) == Some(102))
    );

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
    assert_eq!(st.info.oem_icons_gen(), 1);
    let info_a = rtsp_cb.info_bplist_bytes();
    assert!(
        info_a
            .windows(bytes_a.len())
            .any(|w| w == bytes_a.as_slice())
    );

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
    assert_eq!(st.info.oem_icons_gen(), 2);
    let info_b = rtsp_cb.info_bplist_bytes();
    assert_ne!(info_a, info_b);
    assert!(
        info_b
            .windows(bytes_b.len())
            .any(|w| w == bytes_b.as_slice())
    );

    let _ = rtsp_cb.on_disable_bluetooth(
        1,
        None,
        "198.51.100.10".parse().unwrap(),
        "aa:bb:cc:dd:ee:ff",
    );
    let evs = st.continuity_out.drain_all();
    assert!(evs.iter().any(|e| matches!(
        e,
        ContinuityEvent::DisableBluetooth { device_id } if device_id == "aa:bb:cc:dd:ee:ff"
    )));

    let diag = log::snapshot_diag(0, 0);
    for expected in [
        "OEM_ICONS_EMPTY:",
        "OEM_ICON_ERR: source=ipc",
        "OEM_ICONS_READY: source=ipc label=\"Vehicle\" count=1",
        "DISABLE_BLUETOOTH: device_id=aa:bb:cc:dd:ee:ff action=",
    ] {
        assert!(
            diag.lines.iter().any(|l| l.contains(expected)),
            "expected `{expected}` in flight recorder"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn airplay_features_in_info_plist_include_canonical_carplay_bits() {
    let (dir, st, _stop) = make_test_state("airplay-feat");
    let info_cfg = st.build_info_config();
    assert_eq!(info_cfg.features, crate::AIRPLAY_FEATURES);
    assert_ne!(info_cfg.features & (1 << 20), 0);
    assert_ne!(info_cfg.features & (1 << 26), 0);
    assert_ne!(info_cfg.features & (1 << 32), 0);
    assert_ne!(info_cfg.features & (1 << 37), 0);
    assert_ne!(info_cfg.features & (1 << 38), 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn set_oem_icons_rewarms_arc_info_cache_for_plte_and_forget_cleans_rfcomm_channels_and_wake_file() {
    let (dir, st, _stop) = make_test_state_with("plte-wake", |dir, cfg, _| {
        cfg.oem_icon_dir = dir.join("empty-icons");
    });
    let icon_path = dir.join("oem-120.png");
    std::fs::write(&icon_path, make_plte_png(120, 120)).unwrap();

    let before = st.cached_info_bplist_bytes();
    let png_len = std::fs::metadata(&icon_path).unwrap().len() as usize;
    st.apply_oem_icons_from_ipc(
        "Vehicle".to_string(),
        vec![OemIconDescriptor {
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

    let peer_cache = PairingStoreBtPeerCache::new(Arc::clone(&st.store));
    peer_cache
        .set_rfcomm_channel("AA:BB:CC:DD:EE:01", 19)
        .unwrap();
    peer_cache
        .set_rfcomm_channel("AA:BB:CC:DD:EE:02", 1)
        .unwrap();
    st.touch_carplay_incoming();
    assert!(dir.join("carplay-incoming").exists());

    st.handle_continuity_command(ContinuityCommand::ForgetDevice {
        bt_mac: Some("AA:BB:CC:DD:EE:01".into()),
        controller_id: None,
    });
    assert!(!dir.join("carplay-incoming").exists());
    assert_eq!(peer_cache.rfcomm_channel("AA:BB:CC:DD:EE:01"), None);
    assert_eq!(peer_cache.rfcomm_channel("AA:BB:CC:DD:EE:02"), Some(1));

    st.touch_carplay_incoming();
    assert!(dir.join("carplay-incoming").exists());
    st.handle_continuity_command(ContinuityCommand::ClearPairings);
    assert!(!dir.join("carplay-incoming").exists());
    assert_eq!(peer_cache.rfcomm_channel("AA:BB:CC:DD:EE:02"), None);

    let _ = std::fs::remove_dir_all(&dir);
}

fn assert_all_send_hid_detail_formats() {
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
}

#[test]
fn send_hid_and_disconnect_session_emit_always_on_life_logs() {
    log::set_verbose(false);
    assert_all_send_hid_detail_formats();

    let pulses = HidPulseQueue::new(Arc::new(WakeNotifier::new().unwrap()));
    let tx = ReverseEventSender::new();
    assert!(dispatch_continuity_hid(
        Some(tx.clone()),
        &pulses,
        CarPlayHidAction::AcBack { pressed: true },
        (40, 440),
        true,
    ));
    assert!(dispatch_continuity_hid(
        Some(tx.clone()),
        &pulses,
        CarPlayHidAction::AcHomePulse,
        (40, 440),
        true,
    ));
    assert!(dispatch_continuity_hid(
        Some(tx.clone()),
        &pulses,
        CarPlayHidAction::SiriVoicePulse,
        (40, 440),
        true,
    ));
    let t0 = Instant::now();
    let mut fired: Vec<(&'static str, &'static str)> = Vec::new();
    for dt_ms in [0u64, 105, 125, 235] {
        pulses.tick(t0 + Duration::from_millis(dt_ms), |_step, label, edge| {
            fired.push((label, edge));
            true
        });
    }
    assert_eq!(
        fired,
        vec![
            ("acHomePulse", "down"),
            ("acHomePulse", "up"),
            ("siriVoicePulse", "down"),
            ("siriVoicePulse", "up"),
        ]
    );
    tx.close();
    assert!(!dispatch_continuity_hid(
        Some(tx),
        &pulses,
        CarPlayHidAction::AcBack { pressed: false },
        (40, 440),
        true,
    ));
    assert!(!dispatch_continuity_hid(
        None,
        &pulses,
        CarPlayHidAction::PlayPausePulse,
        (40, 440),
        true,
    ));

    let (dir, st, stop) = make_test_state("hid-log");
    st.handle_continuity_command(ContinuityCommand::SendHid {
        action: CarPlayHidAction::SiriVoicePulse,
    });
    st.handle_continuity_command(ContinuityCommand::DisconnectSession {
        clear_bt_last: false,
        bt_mac: None,
    });

    let diag = log::snapshot_diag(0, 0);
    for expected in [
        "SEND_HID: action=acBack sent=true pressed=true",
        "SEND_HID: action=acBack sent=false pressed=false",
        "SEND_HID: action=playPausePulse sent=false",
        "SEND_HID: action=siriVoicePulse sent=false",
        "DISCONNECT_SESSION: reason=ipc_command clear_bt_last=false bt_mac=None",
    ] {
        assert!(
            diag.lines.iter().any(|l| l.contains(expected)),
            "missing `{expected}` in flight recorder"
        );
    }

    st.handle_continuity_command(ContinuityCommand::SetNavSplit {
        enabled: true,
        hold: true,
    });
    assert_eq!(st.media.nav_split_state(), (true, true));
    st.handle_continuity_command(ContinuityCommand::SetNavSplit {
        enabled: false,
        hold: true,
    });
    assert_eq!(st.media.nav_split_state(), (false, false));
    let diag2 = log::snapshot_diag(0, 0);
    assert!(
        diag2
            .lines
            .iter()
            .any(|l| l.contains("SET_NAV_SPLIT: enabled=true hold=true"))
    );

    stop.store(true, Ordering::SeqCst);
    let _ = std::fs::remove_dir_all(&dir);
}
