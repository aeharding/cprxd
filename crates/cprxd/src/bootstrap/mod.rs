// SPDX-License-Identifier: GPL-3.0-or-later
//! Daemon subsystem bootstrap and clean signal-driven shutdown orchestration.

#[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
mod bluez;
mod self_test;

pub(crate) use self_test::{run_self_test_mfi, run_self_test_neon};

use crate::config::EnvConfig;
use crate::session::{
    DaemonMixerCallbacks, DaemonRtspCallbacks, HidBridgeSink, RuntimeInit, SharedRuntimeState,
    spawn_continuity_loop,
};
#[cfg(target_os = "linux")]
use crate::{AIRPLAY_FEATURES, cprx_info, log};
use crate::{cprx_err, cprx_life, ipc, session};
use cprx_hap::aead;
use cprx_hid::hid_bridge::spawn_hid_bridge;
use cprx_hid::touch::TouchConfig;
use cprx_iap2::bt_cache::parse_mac;
use cprx_media::mixer::AudioMixerHandle;
use cprx_mfi::MfiProvider;
#[cfg(target_os = "linux")]
use cprx_rtsp::carplay_ctrl::CarPlayCtrlInviter;
#[cfg(target_os = "linux")]
use cprx_rtsp::mdns::MdnsServiceConfig;
use cprx_rtsp::netinfo::{
    DEFAULT_FALLBACK_MAC, format_mac_upper_colon, parse_mac_str, read_iface_index_sysfs,
    read_iface_mac_sysfs,
};
use cprx_rtsp::server::{ActiveSessionControl, spawn_rtsp_server};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(target_os = "linux")]
struct WifiIfaceSnapshot {
    mac: [u8; 6],
    if_index: u32,
    mac_upper: String,
}

fn init_mfi_provider_async(cfg: &EnvConfig) -> Option<Arc<dyn MfiProvider>> {
    #[cfg(target_os = "linux")]
    {
        let bus = cfg.mfi_bus.clone();
        let bus_done = cfg.mfi_bus.clone();
        let reset_gpio = cfg.mfi_reset_gpio;
        let lazy = cprx_mfi::LazyMfiProvider::spawn(
            move || {
                cprx_mfi::linux::LinuxMfiI2c::open_cached(&bus, cprx_mfi::MFI_I2C_ADDR, reset_gpio)
                    .map(|m| m.into_shared())
                    .map_err(|e| format!("{e}"))
            },
            move |res| match res {
                Ok(m) => match (m.chip_info(), m.certificate_der()) {
                    (Ok(info), Ok(cert)) => {
                        log::emit_boot_stage("mfi_ready", Some(&bus_done));
                        cprx_life!(
                            "MFI_READY",
                            "bus={} reset_gpio={:?} ver=0x{:02x} proto={}.{} cert_len={}",
                            bus_done,
                            reset_gpio,
                            info.device_version,
                            info.proto_major,
                            info.proto_minor,
                            cert.len()
                        );
                    }
                    (Err(e), _) | (_, Err(e)) => {
                        cprx_life!("CARPLAY_MFI_ERROR", "bus={} err={e}", bus_done);
                    }
                },
                Err(e) => {
                    cprx_life!("CARPLAY_MFI_ERROR", "bus={} err={e}", bus_done);
                }
            },
        );
        Some(lazy as Arc<dyn MfiProvider>)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = cfg;
        None
    }
}

fn spawn_audio_mixer(cfg: &EnvConfig, state: &Arc<SharedRuntimeState>, stop: &Arc<AtomicBool>) {
    #[cfg(target_os = "linux")]
    let mixer = AudioMixerHandle::spawn(
        cfg.audio.nav_split,
        cprx_media::alsa::linux::LazyAlsaPlayback::new(&cfg.audio.alsa_dev),
        Arc::new(DaemonMixerCallbacks {
            state: Arc::clone(state),
        }),
        Arc::clone(stop),
    );
    #[cfg(not(target_os = "linux"))]
    let mixer = {
        struct NullSink;
        impl cprx_media::alsa::StereoPlaybackSink for NullSink {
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
        AudioMixerHandle::spawn(
            cfg.audio.nav_split,
            NullSink,
            Arc::new(DaemonMixerCallbacks {
                state: Arc::clone(state),
            }),
            Arc::clone(stop),
        )
    };
    state.set_audio_mixer(mixer);
}

fn spawn_hid_subsystem(
    cfg: &EnvConfig,
    state: &Arc<SharedRuntimeState>,
    stop: &Arc<AtomicBool>,
) -> Option<std::thread::JoinHandle<()>> {
    let touch_cfg = TouchConfig {
        multitouch: cfg.display.hid_mt,
        display_width: cfg.display.width,
        display_height: cfg.display.height,
        coalesce_drags: cfg.display.touch_coalesce,
    };
    match spawn_hid_bridge(
        &cfg.hid_sock,
        touch_cfg,
        state.hid_pulses(),
        HidBridgeSink {
            state: Arc::clone(state),
        },
        Arc::clone(stop),
    ) {
        Ok(h) => {
            cprx_life!(
                "HID_LISTENING",
                "unix={} geom={}x{} mt={} coalesce={} drag_inflight={}",
                cfg.hid_sock.display(),
                cfg.display.width,
                cfg.display.height,
                cfg.display.hid_mt,
                cfg.display.touch_coalesce,
                cfg.display.touch_drag_inflight
            );
            Some(h)
        }
        Err(e) => {
            cprx_err!("HID bridge bind failed on {}: {e}", cfg.hid_sock.display());
            None
        }
    }
}

#[cfg(target_os = "linux")]
fn spawn_mdns_subsystem(
    cfg: &EnvConfig,
    wifi: WifiIfaceSnapshot,
    store: &Arc<std::sync::Mutex<cprx_hap::store::PairingStore>>,
    session_ctl: &ActiveSessionControl,
    state: &Arc<SharedRuntimeState>,
    stop: &Arc<AtomicBool>,
) {
    let invite_logged = Arc::new(AtomicBool::new(false));
    let state_for_inviter = Arc::clone(state);
    let inviter = CarPlayCtrlInviter::spawn(
        wifi.mac,
        wifi.if_index,
        session_ctl.clone(),
        Arc::clone(stop),
        move || state_for_inviter.should_suppress_ctrl_invite(),
        move |ev| SharedRuntimeState::log_ctrl_invite_event(ev, &invite_logged),
    );
    state.set_ctrl_inviter(inviter.clone());

    let (pi_uuid, pk_hex) = {
        let s = store.lock().unwrap_or_else(|p| p.into_inner());
        (s.device_id().to_string(), s.public_key_hex())
    };
    let mdns_cfg = MdnsServiceConfig {
        iface: cfg.iface.clone(),
        instance_name: cfg.bt_alias.clone(),
        host_label: "cprxd".into(),
        port: cfg.rtsp_port,
        device_id_mac: wifi.mac_upper,
        features: AIRPLAY_FEATURES,
        flags: 0x04,
        model: "CarPlay".into(),
        srcvers: "320.20".into(),
        protovers: "1.0".into(),
        pi_uuid,
        pk_hex,
    };
    let state_for_mdns = Arc::clone(state);
    let inviter_for_ann = inviter.clone();
    let inviter_for_stale = inviter.clone();
    let state_for_ann = Arc::clone(state);
    let state_for_ctrl = Arc::clone(state);
    let explicit_bssid = cfg.bssid.as_deref().and_then(parse_mac_str);
    let ctrl_found_logged = Arc::new(AtomicBool::new(false));
    let mdns_ctl = cprx_rtsp::mdns::spawn_mdns_responder(
        mdns_cfg,
        Arc::clone(stop),
        move || state_for_mdns.can_advertise_mdns(),
        move |info| {
            inviter_for_ann.update_iface(info.mac, info.if_index);
            state_for_ann
                .update_wifi_iface(info.mac_upper_colon(), explicit_bssid.unwrap_or(info.mac));
            log::emit_boot_stage("mdns_announced", Some("_airplay._tcp"));
            cprx_life!(
                "MDNS_ANNOUNCED",
                "iface={} if_index={} ipv4={:?} ipv6={:?}",
                info.iface,
                info.if_index,
                info.ipv4,
                info.ipv6_link_local
            );
        },
        move |peer| {
            if state_for_ctrl.session_ctl.is_active() {
                return;
            }
            if !state_for_ctrl.should_invite_mdns_peer(&peer) {
                state_for_ctrl.log_reconnect_suppressed("mdns_ctrl", &peer.instance);
                return;
            }
            if !ctrl_found_logged.swap(true, Ordering::Relaxed) {
                log::emit_boot_stage("mdns_ctrl_found", Some(&peer.instance));
            }
            let _ = state_for_ctrl.prepare_mdns_ctrl_handoff(&peer);
            cprx_info!(
                "mDNS discovered _carplay-ctrl peer={} bt_id={:?} port={} addrs={:?}",
                peer.instance,
                peer.bt_id,
                peer.port,
                peer.addrs
            );
            inviter.on_peer(peer);
        },
        move |detail| {
            cprx_life!("MDNS_TRACE", "{detail}");
        },
    );
    let mdns_for_stale = mdns_ctl.clone();
    inviter_for_stale.set_on_stale_port(move |_peer, _port| {
        mdns_for_stale.refresh_ctrl_peer();
    });
    state.set_mdns_ctl(mdns_ctl);
}

fn log_daemon_start(cfg: &EnvConfig) {
    cprx_life!(
        "DAEMON_START",
        "version={} neon={} bluez_dbus={} iface={} hci={} channel={} ssid={:?} rtsp_port={} geom={}x{} disp_feat=0x{:x} run_dir={} vpu_sock={} primary_input={:?} alsa_dev={} nav_split={} audio_ready={} telephony_aec={}",
        env!("CARGO_PKG_VERSION"),
        aead::neon_enabled(),
        cfg!(all(target_os = "linux", feature = "bluez-dbus")),
        cfg.iface,
        cfg.hci,
        cfg.channel,
        cfg.ssid,
        cfg.rtsp_port,
        cfg.display.width,
        cfg.display.height,
        cfg.display.features,
        cfg.run_dir.display(),
        cfg.vpu_stream_sock.display(),
        cfg.display.primary_input,
        cfg.audio.alsa_dev,
        cfg.audio.nav_split,
        !cfg.audio.start_audio_output_unready,
        cfg.audio.telephony_aec
    );
}

pub(crate) fn run_daemon(
    cfg: EnvConfig,
    shutdown: &AtomicBool,
    dump_diag: &AtomicBool,
) -> ExitCode {
    log_daemon_start(&cfg);

    if let Err(e) = ipc::ensure_run_dir(&cfg.run_dir) {
        cprx_err!("Failed to prepare run_dir {}: {e}", cfg.run_dir.display());
        return ExitCode::FAILURE;
    }
    if let Err(e) = aead::self_test() {
        cprx_err!("AEAD self-test failed: {e}");
        return ExitCode::FAILURE;
    }
    let store = match session::load_pairing_store(&cfg.homekit_path) {
        Ok(s) => s,
        Err(e) => {
            cprx_err!("PairingStore failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    // Start MFi 2.0C I2C init IN PARALLEL with BT, RTSP, and mDNS.
    let mfi = init_mfi_provider_async(&cfg);
    // Resolve interface MAC lock-free from sysfs (zero `ioctl(SIOCGIFADDR)` / `rtnl_lock()` stall).
    let iface_mac = read_iface_mac_sysfs(&cfg.iface).unwrap_or(DEFAULT_FALLBACK_MAC);
    let wifi_bssid = cfg
        .bssid
        .as_deref()
        .and_then(parse_mac_str)
        .unwrap_or(iface_mac);
    let wifi_mac_upper = format_mac_upper_colon(iface_mac);
    let bt_mac_upper = cfg.bt_mac.clone().unwrap_or_else(|| wifi_mac_upper.clone());
    let bt_mac_bytes = parse_mac(&bt_mac_upper).unwrap_or(wifi_bssid);

    let stop = Arc::new(AtomicBool::new(false));
    let session_ctl = ActiveSessionControl::new();
    let state = match SharedRuntimeState::new(RuntimeInit {
        cfg: cfg.clone(),
        stop: Arc::clone(&stop),
        wifi_mac_upper: wifi_mac_upper.clone(),
        wifi_bssid,
        bt_mac_upper,
        bt_mac_bytes,
        store: Arc::clone(&store),
        session_ctl: session_ctl.clone(),
    }) {
        Ok(s) => s,
        Err(e) => {
            cprx_err!("Runtime wakeup notifier init failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    // 1. Start Direct-RFCOMM cold-boot fast path + BlueZ D-Bus manager FIRST.
    #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
    bluez::spawn_bluez_subsystem(&cfg, wifi_bssid, &store, mfi.as_ref(), &state, &stop);

    // 2. Start ALSA mixer before Control NDJSON IPC server (defense-in-depth alongside atomic
    //    `MediaRuntimeState` routing+mixer locking), then HID bridge, RTSP server, and mDNS.
    spawn_audio_mixer(&cfg, &state, &stop);
    let control_handle = match spawn_continuity_loop(Arc::clone(&state), Arc::clone(&stop)) {
        Ok(h) => h,
        Err(e) => {
            cprx_err!("Control IPC server startup failed: {e}");
            stop.store(true, Ordering::SeqCst);
            state.signal_shutdown_wakes();
            return ExitCode::FAILURE;
        }
    };
    let hid_handle = spawn_hid_subsystem(&cfg, &state, &stop);

    let iface_index = read_iface_index_sysfs(&cfg.iface);
    let rtsp_cb = Arc::new(DaemonRtspCallbacks {
        state: Arc::clone(&state),
    });
    if let Err(e) = spawn_rtsp_server(
        cfg.rtsp_port,
        iface_index,
        Arc::clone(&store),
        mfi,
        rtsp_cb,
        session_ctl.clone(),
        Arc::clone(&stop),
    ) {
        cprx_err!("RTSP server bind failed on port {}: {e}", cfg.rtsp_port);
        stop.store(true, Ordering::SeqCst);
        state.signal_shutdown_wakes();
        let _ = control_handle.join();
        if let Some(h) = hid_handle {
            let _ = h.join();
        }
        return ExitCode::FAILURE;
    }
    cprx_life!("RTSP_LISTENING", "port={}", cfg.rtsp_port);

    #[cfg(target_os = "linux")]
    spawn_mdns_subsystem(
        &cfg,
        WifiIfaceSnapshot {
            mac: iface_mac,
            if_index: iface_index,
            mac_upper: wifi_mac_upper,
        },
        &store,
        &session_ctl,
        &state,
        &stop,
    );

    // Pre-warm GET /info bplist AFTER BlueZ/mDNS/RTSP are already running.
    state.warm_info_cache();

    while !shutdown.load(Ordering::Relaxed) {
        if dump_diag.swap(false, Ordering::SeqCst) {
            state.dump_diag(false);
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }

    cprx_life!("DAEMON_SHUTDOWN", "reason=signal");
    stop.store(true, Ordering::SeqCst);
    session_ctl.disconnect_for_shutdown();
    state.clear_carplay_incoming();
    state.restore_bt_coex("shutdown");
    state.signal_shutdown_wakes();
    if let Some(h) = hid_handle {
        let _ = h.join();
    }
    let _ = control_handle.join();
    ExitCode::SUCCESS
}
