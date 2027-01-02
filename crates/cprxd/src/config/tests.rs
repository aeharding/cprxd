// SPDX-License-Identifier: GPL-3.0-or-later
//! Unit tests for `EnvConfig` environment defaults, redaction, and CLI overrides.

use super::*;

#[test]
fn debug_redacts_wifi_passphrase() {
    let mut cfg = EnvConfig::from_env();
    cfg.pass = SecretString::new("super-secret-psk-9999".into());
    let s = format!("{cfg:?}");
    assert!(s.contains("[REDACTED]"));
    assert!(!s.contains("super-secret-psk-9999"));
}

#[test]
fn parse_display_features_accepts_decimal_and_hex_and_rejects_zero_or_invalid() {
    assert_eq!(DISPLAY_FEATURES_DEFAULT, 0x0A);
    assert_eq!(parse_display_features("10"), Some(10));
    assert_eq!(parse_display_features("0x0A"), Some(10));
    assert_eq!(parse_display_features(" 0X0e "), Some(14));
    assert_eq!(parse_display_features("8"), Some(8));
    assert_eq!(parse_display_features("0"), None);
    assert_eq!(parse_display_features("0x0"), None);
    assert_eq!(parse_display_features("0x10000"), None);
    assert_eq!(parse_display_features("bogus"), None);
    assert_eq!(parse_display_features(""), None);
}

#[test]
fn touch_drag_inflight_ev_ac_vo_and_timesync_screen_defaults_and_clamping() {
    let cfg = EnvConfig::from_env();
    assert_eq!(cfg.display.touch_drag_inflight, 1);
    assert!(!cfg.options.ev_ac_vo);
    assert_eq!(cfg.timesync_cfg.active_screen_interval_ms, 120);
    assert_eq!(parse_touch_drag_inflight("0"), Some(1));
    assert_eq!(parse_touch_drag_inflight("1"), Some(1));
    assert_eq!(parse_touch_drag_inflight("3"), Some(3));
    assert_eq!(parse_touch_drag_inflight("99"), Some(6));
    assert_eq!(parse_touch_drag_inflight("bad"), None);
    assert!(parse_bool_str("1", false));
    assert!(parse_bool_str("true", false));
    assert!(!parse_bool_str("0", false));
    assert!(!parse_bool_str("bogus", false));
}

#[test]
fn cli_flags_configure_sidecar_sockets_geometry_and_reject_unknown_options() {
    let mut cfg = EnvConfig::from_env();
    assert_eq!(cfg.run_dir, PathBuf::from("/run/cprxd"));
    assert_eq!(cfg.control_sock, PathBuf::from("/run/cprxd/control.sock"));
    assert_eq!(cfg.hid_sock, PathBuf::from("/run/cprxd/hid.sock"));
    assert_eq!(cfg.gps_sock, PathBuf::from("/run/cprxd/gps.sock"));
    assert!(!cfg.audio.nav_split);
    assert_eq!(cfg.mfi_reset_gpio, None);
    assert_eq!((cfg.display.width, cfg.display.height), (800, 480));
    assert_eq!((cfg.display.width_mm, cfg.display.height_mm), (None, None));
    assert_eq!(cfg.display.features, 10);

    let args: Vec<String> = [
        "--run-dir",
        "/tmp/test-cprxd",
        "--vpu-sock=/run/host/vpu-stream.sock",
        "--width",
        "1280",
        "--height=720",
        "--width-mm",
        "220",
        "--height-mm=124",
        "--channel=11",
        "--nav-split",
        "--mfi-reset-gpio",
        "16",
    ]
    .iter()
    .map(|s| (*s).to_string())
    .collect();
    cfg.apply_cli_args(&args).unwrap();

    assert_eq!(cfg.run_dir, PathBuf::from("/tmp/test-cprxd"));
    assert_eq!(
        cfg.control_sock,
        PathBuf::from("/tmp/test-cprxd/control.sock")
    );
    assert_eq!(cfg.hid_sock, PathBuf::from("/tmp/test-cprxd/hid.sock"));
    assert_eq!(cfg.gps_sock, PathBuf::from("/tmp/test-cprxd/gps.sock"));
    assert_eq!(
        cfg.vpu_stream_sock,
        PathBuf::from("/run/host/vpu-stream.sock")
    );
    assert_eq!((cfg.display.width, cfg.display.height), (1280, 720));
    assert_eq!(
        (cfg.display.width_mm, cfg.display.height_mm),
        (Some(220), Some(124))
    );
    assert_eq!(cfg.channel, 11);
    assert!(cfg.audio.nav_split);
    assert_eq!(cfg.mfi_reset_gpio, Some(16));

    cfg.apply_cli_args(&["--mfi-reset-gpio=none".into(), "--no-nav-split".into()])
        .unwrap();
    assert_eq!(cfg.mfi_reset_gpio, None);
    assert!(!cfg.audio.nav_split);

    cfg.apply_cli_args(&["--gps-sock=/tmp/custom-gps.sock".into()])
        .unwrap();
    assert_eq!(cfg.gps_sock, PathBuf::from("/tmp/custom-gps.sock"));

    // Fail-closed unknown, legacy, and out-of-range CLI checks
    for bad in [
        vec!["--width".into(), "100".into()],
        vec!["--width-mm".into(), "10".into()],
        vec!["--mfi-reset-gpio".into(), "bogus".into()],
        vec!["--channel".into(), "0".into()],
        vec!["--channel".into(), "15".into()],
        vec!["--debug-udp".into()],
        vec!["--decoder".into(), "/bin/true".into()],
        vec!["--mfi-cert-cache".into(), "/tmp/x".into()],
        vec!["--bt-cache".into(), "/tmp/x".into()],
        vec!["--bt-coex-path".into(), "none".into()],
        vec!["--bt-coex-path=none".into()],
        vec!["--bose-split".into()],
        vec!["--bogus-flag".into()],
    ] {
        assert!(
            cfg.apply_cli_args(&bad).is_err(),
            "expected {bad:?} to fail"
        );
    }
}

#[test]
fn cli_flags_configure_persistent_stores_sim_and_telephony_aec() {
    let mut cfg = EnvConfig::from_env();
    cfg.apply_cli_args(&[
        "--homekit".into(),
        "/persist/carplay/homekit.bin".into(),
        "--bt-lib-dir".into(),
        "/persist/bluetooth".into(),
    ])
    .unwrap();
    assert_eq!(cfg.bt_lib_dir, PathBuf::from("/persist/bluetooth"));
    assert_eq!(
        cfg.homekit_path,
        PathBuf::from("/persist/carplay/homekit.bin")
    );
    assert!(!cfg.sim.enabled);
    assert_eq!(cfg.sim.script, None);
    assert!(!cfg.sim.auto_attach);

    // Simulator CLI flags: valid with --sim, fail-closed without --sim
    let mut cfg_sim = EnvConfig::from_env();
    assert!(
        cfg_sim
            .apply_cli_args(&["--sim-script".into(), "/tmp/demo.sim".into()])
            .is_err()
    );
    assert!(
        EnvConfig::from_env()
            .apply_cli_args(&["--sim-auto-attach".into()])
            .is_err()
    );
    cfg_sim
        .apply_cli_args(&[
            "--sim".into(),
            "--run-dir".into(),
            "/tmp/cprxd-sim-test".into(),
            "--sim-script=/tmp/demo.sim".into(),
            "--sim-auto-attach".into(),
        ])
        .unwrap();
    assert!(cfg_sim.sim.enabled);
    assert_eq!(cfg_sim.sim.script, Some(PathBuf::from("/tmp/demo.sim")));
    assert!(cfg_sim.sim.auto_attach);
    assert_eq!(
        cfg_sim.control_sock,
        PathBuf::from("/tmp/cprxd-sim-test/control.sock")
    );
    assert_eq!(
        cfg_sim.hid_sock,
        PathBuf::from("/tmp/cprxd-sim-test/hid.sock")
    );

    // Pre-ACC audio-output-unready and telephony AEC flags
    let mut cfg_call = EnvConfig::from_env();
    assert!(!cfg_call.audio.start_audio_output_unready);
    assert!(cfg_call.audio.telephony_aec);
    cfg_call
        .apply_cli_args(&[
            "--start-audio-output-unready".into(),
            "--telephony-aec".into(),
            "off".into(),
        ])
        .unwrap();
    assert!(cfg_call.audio.start_audio_output_unready);
    assert!(!cfg_call.audio.telephony_aec);
    cfg_call
        .apply_cli_args(&["--telephony-aec=on".into()])
        .unwrap();
    assert!(cfg_call.audio.telephony_aec);
    cfg_call
        .apply_cli_args(&["--no-telephony-aec".into()])
        .unwrap();
    assert!(!cfg_call.audio.telephony_aec);
    assert!(
        cfg_call
            .apply_cli_args(&["--telephony-aec".into(), "maybe".into()])
            .is_err()
    );
}
