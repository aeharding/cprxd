// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

#[test]
fn fallback_period_bounds_card_dev_parsing_and_stage_errors_preserve_context() {
    assert_eq!(parse_alsa_card_dev("hw:0,0"), (0, 0));
    assert_eq!(parse_alsa_card_dev("plughw:1,2"), (1, 2));
    assert_eq!(parse_alsa_card_dev("default"), (0, 0));
    assert_eq!(ALSA_PLAYBACK_PERIOD_FRAMES, 480);
    assert_eq!(ALSA_PLAYBACK_PERIODS, 6);
    assert_eq!(fallback_period_bounds(480), (240, 1024));
    assert_eq!(fallback_period_bounds(128), (128, 1024));
    assert_eq!(fallback_period_bounds(768), (384, 1536));

    for stage in ["open", "HW_PARAMS_exact", "SW_PARAMS", "PREPARE"] {
        let err = alsa_stage_error(
            stage,
            "/dev/snd/pcmC0D0p",
            io::Error::new(io::ErrorKind::PermissionDenied, "denied"),
        );
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        let s = err.to_string();
        assert!(s.contains(&format!("stage={stage}")), "got: {s}");
        assert!(s.contains("path=/dev/snd/pcmC0D0p"), "got: {s}");
    }

    let exact = io::Error::new(io::ErrorKind::InvalidInput, "bad exact");
    let fb = alsa_fallback_stage_error(
        "HW_PARAMS_fallback",
        "/dev/snd/pcmC0D0p",
        &exact,
        io::Error::new(io::ErrorKind::ResourceBusy, "busy"),
    );
    assert_eq!(fb.kind(), io::ErrorKind::ResourceBusy);
    let msg = fb.to_string();
    assert!(msg.contains("stage=HW_PARAMS_fallback"), "got: {msg}");
    assert!(msg.contains("HW_PARAMS_exact=bad exact"), "got: {msg}");
}
