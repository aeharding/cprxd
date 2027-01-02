// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::bplist::{self, Plist};

fn sample_info_config() -> AccessoryInfoConfig {
    AccessoryInfoConfig {
        device_id_mac: "02:11:22:33:44:56".into(),
        bt_mac: "02:11:22:33:44:55".into(),
        features: 0x0000_C061_6817_8280,
        status_flags: 0x04,
        model: "CarPlay".into(),
        name: "CarPlay".into(),
        source_version: "366.0".into(),
        protocol_version: "1.1".into(),
        pi_uuid: "11111111-2222-4333-8444-555555555555".into(),
        pk_bytes: [0xAB; 32],
        night_mode: true,
        initial_main_audio: InitialMainAudioPolicy::ControllerAnytime,
        right_hand_drive: false,
        display_width: 800,
        display_height: 480,
        display_width_mm: None,
        display_height_mm: None,
        display_features: DISPLAY_FEATURES_DEFAULT,
        max_fps: 60,
        primary_input_device: 3,
        hid_multitouch: true,
        oem_icon_label: "Car".into(),
        oem_icons: Vec::new(),
    }
}

fn find_audio_format<'a>(fmts: &'a [Plist], stream_type: u64, audio_type: &str) -> &'a Plist {
    fmts.iter()
        .find(|f| {
            f.get("type").and_then(Plist::as_u64) == Some(stream_type)
                && f.get("audioType").and_then(Plist::as_str) == Some(audio_type)
        })
        .unwrap_or_else(|| panic!("audioFormat ({stream_type}, {audio_type}) must be present"))
}

#[test]
fn info_bplist_encodes_all_required_carplay_keys_and_decodes_cleanly() {
    let cfg = sample_info_config();
    let pl = build_info_plist(&cfg);
    let raw = bplist::encode(&pl).expect("encode /info bplist00");
    let dec = bplist::decode(&raw).expect("decode /info bplist00");
    assert_eq!(
        dec.get("hidDevices")
            .and_then(Plist::as_array)
            .unwrap()
            .len(),
        5
    );
    let fmts = dec.get("audioFormats").and_then(Plist::as_array).unwrap();
    assert_eq!(fmts.len(), 9);
    for f in fmts {
        let out_mask = f
            .get("audioOutputFormats")
            .and_then(Plist::as_u64)
            .unwrap_or(0);
        let has_aac = (out_mask & (FMT_AAC_LC_44100_STEREO | FMT_AAC_LC_48000_STEREO)) != 0;
        let has_opus =
            (out_mask & (FMT_OPUS_16000_MONO | FMT_OPUS_24000_MONO | FMT_OPUS_48000_MONO)) != 0;
        assert!(
            !(has_aac && has_opus),
            "never mix AAC-LC and Opus in one audioFormat entry"
        );
        if let Some(in_mask) = f.get("audioInputFormats").and_then(Plist::as_u64) {
            assert!(
                in_mask != 0,
                "omit audioInputFormats on output-only entries"
            );
        }
    }

    let expected_sr =
        FMT_PCM_16000_MONO | FMT_PCM_24000_MONO | FMT_OPUS_16000_MONO | FMT_OPUS_24000_MONO;
    let sr = find_audio_format(fmts, 100, "speechRecognition");
    assert_eq!(
        sr.get("audioInputFormats").and_then(Plist::as_u64),
        Some(expected_sr)
    );
    assert_eq!(
        sr.get("audioOutputFormats").and_then(Plist::as_u64),
        Some(expected_sr)
    );

    let alt_101 = find_audio_format(fmts, 101, "default");
    let expected_alt = FMT_PCM_48000_STEREO | FMT_PCM_44100_STEREO | FMT_OPUS_48000_MONO;
    assert_eq!(
        alt_101.get("audioOutputFormats").and_then(Plist::as_u64),
        Some(expected_alt),
        "AltAudio 101 must advertise full-band 48 kHz Opus alongside 44.1/48 kHz PCM (matching 100/alert)"
    );
    assert_eq!(
        alt_101
            .get("audioOutputFormats")
            .and_then(Plist::as_u64)
            .unwrap()
            & (FMT_OPUS_16000_MONO | FMT_OPUS_24000_MONO),
        0,
        "AltAudio 101 must omit narrowband 16/24 kHz Opus so peers negotiate full-band 48 kHz"
    );

    let default_100 = find_audio_format(fmts, 100, "default");
    assert_eq!(
        default_100.get("audioInputFormats").and_then(Plist::as_u64),
        Some(expected_sr)
    );
    assert_eq!(
        default_100
            .get("audioOutputFormats")
            .and_then(Plist::as_u64),
        Some(expected_sr)
    );
    assert_eq!(
        dec.get("audioLatencies")
            .and_then(Plist::as_array)
            .unwrap()
            .len(),
        9
    );
    assert_eq!(dec.get("nightMode").and_then(Plist::as_bool), Some(true));
    let disp = &dec.get("displays").and_then(Plist::as_array).unwrap()[0];
    assert_eq!(disp.get("widthPixels").and_then(Plist::as_u64), Some(800));
    assert_eq!(disp.get("heightPixels").and_then(Plist::as_u64), Some(480));
    assert_eq!(
        disp.get("primaryInputDevice").and_then(Plist::as_u64),
        Some(3)
    );
    assert_eq!(
        disp.get("features").and_then(Plist::as_u64),
        Some(u64::from(DISPLAY_FEATURES_DEFAULT))
    );
    assert_eq!(disp.get("features").and_then(Plist::as_u64), Some(10));
}

#[test]
fn info_bplist_respects_display_features_override_and_falls_back_from_zero() {
    let mut cfg = AccessoryInfoConfig {
        features: 0x0000_0061_4444_0380,
        source_version: "320.20".into(),
        protocol_version: "1.0".into(),
        night_mode: false,
        display_features: DISPLAY_FEATURE_HIGHFI_TOUCH,
        ..sample_info_config()
    };
    let pl = build_info_plist(&cfg);
    let disp = &pl.get("displays").and_then(Plist::as_array).unwrap()[0];
    assert_eq!(disp.get("features").and_then(Plist::as_u64), Some(8));

    cfg.display_features = 0;
    let pl_default = build_info_plist(&cfg);
    let disp_default = &pl_default
        .get("displays")
        .and_then(Plist::as_array)
        .unwrap()[0];
    assert_eq!(
        disp_default.get("features").and_then(Plist::as_u64),
        Some(10)
    );
}

fn find_mode_resource(modes: &Plist, resource_id: u64) -> &Plist {
    modes
        .get("resources")
        .and_then(Plist::as_array)
        .unwrap()
        .iter()
        .find(|r| r.get("resourceID").and_then(Plist::as_u64) == Some(resource_id))
        .expect("resource entry present")
}

fn find_initial_perm(modes: &Plist, resource_id: u64) -> Option<u64> {
    modes
        .get("initialPermanentEntity")
        .and_then(Plist::as_array)
        .unwrap()
        .iter()
        .find(|r| r.get("resourceID").and_then(Plist::as_u64) == Some(resource_id))
        .and_then(|r| r.get("permanentEntity"))
        .and_then(Plist::as_u64)
}

#[test]
fn info_bplist_initial_main_audio_policy_withholds_main_audio_without_touching_screen() {
    let ready_pl = build_info_plist(&sample_info_config());
    let ready_modes = ready_pl.get("modes").expect("modes present");
    let ready_audio = find_mode_resource(ready_modes, 2);
    assert_eq!(
        ready_audio.get("transferType").and_then(Plist::as_u64),
        Some(1)
    );
    assert_eq!(
        ready_audio.get("transferPriority").and_then(Plist::as_u64),
        Some(100)
    );
    assert_eq!(
        ready_audio.get("takeConstraint").and_then(Plist::as_u64),
        Some(100)
    );
    assert_eq!(
        ready_audio.get("borrowConstraint").and_then(Plist::as_u64),
        Some(100)
    );
    assert_eq!(find_initial_perm(ready_modes, 2), Some(1));
    assert_eq!(find_initial_perm(ready_modes, 1), Some(1));

    let unready_cfg = AccessoryInfoConfig {
        initial_main_audio: InitialMainAudioPolicy::AccessoryBorrowNever,
        ..sample_info_config()
    };
    let unready_pl = build_info_plist(&unready_cfg);
    let unready_modes = unready_pl.get("modes").expect("modes present");
    let unready_audio = find_mode_resource(unready_modes, 2);
    assert_eq!(
        unready_audio.get("transferType").and_then(Plist::as_u64),
        Some(3)
    );
    assert_eq!(
        unready_audio
            .get("transferPriority")
            .and_then(Plist::as_u64),
        Some(500)
    );
    assert_eq!(
        unready_audio
            .get("unborrowConstraint")
            .and_then(Plist::as_u64),
        Some(1000)
    );
    assert!(unready_audio.get("takeConstraint").is_none());
    assert!(unready_audio.get("borrowConstraint").is_none());
    assert_eq!(find_initial_perm(unready_modes, 2), Some(1));

    // MainScreen must remain untouched while MainAudio is withheld.
    let screen = find_mode_resource(unready_modes, 1);
    assert_eq!(screen.get("transferType").and_then(Plist::as_u64), Some(1));
    assert_eq!(
        screen.get("transferPriority").and_then(Plist::as_u64),
        Some(100)
    );
    assert_eq!(
        screen.get("takeConstraint").and_then(Plist::as_u64),
        Some(100)
    );
    assert_eq!(
        screen.get("borrowConstraint").and_then(Plist::as_u64),
        Some(100)
    );
    assert_eq!(find_initial_perm(unready_modes, 1), Some(1));
}

#[test]
fn info_bplist_scales_physical_size_and_honors_explicit_mm_overrides() {
    let hd = AccessoryInfoConfig {
        display_width: 1280,
        display_height: 720,
        display_width_mm: None,
        display_height_mm: None,
        ..sample_info_config()
    };
    let hd_pl = build_info_plist(&hd);
    let hd_disp = &hd_pl.get("displays").and_then(Plist::as_array).unwrap()[0];
    assert_eq!(
        hd_disp.get("widthPhysical").and_then(Plist::as_u64),
        Some(250)
    );
    assert_eq!(
        hd_disp.get("heightPhysical").and_then(Plist::as_u64),
        Some(141)
    );

    let custom = AccessoryInfoConfig {
        display_width: 800,
        display_height: 480,
        display_width_mm: Some(156),
        display_height_mm: Some(93),
        ..sample_info_config()
    };
    let custom_pl = build_info_plist(&custom);
    let custom_disp = &custom_pl.get("displays").and_then(Plist::as_array).unwrap()[0];
    assert_eq!(
        custom_disp.get("widthPhysical").and_then(Plist::as_u64),
        Some(156)
    );
    assert_eq!(
        custom_disp.get("heightPhysical").and_then(Plist::as_u64),
        Some(93)
    );
}
