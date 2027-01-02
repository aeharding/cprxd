// SPDX-License-Identifier: GPL-3.0-or-later
//! Domain-grouped unit and integration tests for `crate::session`.

mod audio_and_modes;
mod bt_handoff;
mod continuity_loop;
mod forget_device;
mod identity_overhaul;
mod identity_races;
mod location_and_time;
mod main_audio_hold;
mod multi_phone_policy;
mod oem_icons_and_hid;
mod pairing_and_disconnect;
mod route_guidance;

use super::*;
use std::path::PathBuf;

pub(super) fn temp_test_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "cprx-{tag}-{}-{}",
        std::process::id(),
        log::mono_us()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

pub(super) fn make_test_state_with(
    tag: &str,
    configure: impl FnOnce(&PathBuf, &mut EnvConfig, &mut PairingStore),
) -> (PathBuf, Arc<SharedRuntimeState>, Arc<AtomicBool>) {
    let dir = temp_test_dir(tag);
    let mut cfg = EnvConfig::from_env();
    cfg.run_dir = dir.clone();
    cfg.homekit_path = dir.join("homekit.bin");
    cfg.control_sock = dir.join("control.sock");
    cfg.gps_sock = dir.join("gps.sock");
    let mut store = PairingStore::generate_fresh(cfg.homekit_path.clone()).unwrap();
    configure(&dir, &mut cfg, &mut store);
    let store = Arc::new(Mutex::new(store));
    let stop = Arc::new(AtomicBool::new(false));
    let st = SharedRuntimeState::new(RuntimeInit {
        cfg,
        stop: Arc::clone(&stop),
        wifi_mac_upper: "02:11:22:33:44:56".into(),
        wifi_bssid: [2, 0x11, 0x22, 0x33, 0x44, 0x56],
        bt_mac_upper: "02:11:22:33:44:55".into(),
        bt_mac_bytes: [2, 0x11, 0x22, 0x33, 0x44, 0x55],
        store,
        session_ctl: ActiveSessionControl::new(),
    })
    .unwrap();
    (dir, st, stop)
}

pub(super) fn make_test_state(tag: &str) -> (PathBuf, Arc<SharedRuntimeState>, Arc<AtomicBool>) {
    make_test_state_with(tag, |_, _, _| {})
}
