// SPDX-License-Identifier: GPL-3.0-or-later
//! `cprxd` — Clean-room Wireless CarPlay Receiver Daemon (GPL-3.0-or-later).

mod config;
mod ipc;
mod log;
mod oem_icons;

use config::EnvConfig;
use cprx_hap::aead;
use cprx_hap::store::PairingStore;
use cprx_mfi::MfiProvider;
use cprx_rtsp::mdns::MdnsServiceConfig;
use cprx_rtsp::netinfo::{parse_mac_str, query_iface};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

/// Default AirPlay Wireless CarPlay 64-bit features bitmask (L16 PCM + AAC-LC + HAP, no HEVC).
pub const AIRPLAY_FEATURES_BASE: u64 = (1 << 7)   // SCREEN
    | (1 << 9)   // AUDIO
    | (7 << 15)  // AUDIO_METADATA_{ARTWORK,PROGRESS,TEXT}
    | (1 << 18)  // AUDIO_PCM
    | (1 << 20)  // AUDIO_AAC_LC
    | (1 << 27)  // PAIRING
    | (1 << 29)  // UNIFIED_METADATA
    | (1 << 30)  // UNIFIED_BONJOUR
    | (1 << 32)  // CAR
    | (1 << 37)  // CARPLAY_CONTROL
    | (1 << 38)  // HK_PAIRING_AND_ENCRYPT
    | (1 << 46)  // SUPPORTS_HK_PAIRING_AND_ACCESS_CONTROL
    | (1 << 47); // SUPPORTS_HK_PEER_MANAGEMENT

static SHUTDOWN: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: libc::c_int) {
    SHUTDOWN.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() {
    unsafe {
        libc::signal(libc::SIGTERM, handle_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, handle_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
}

fn run_self_test_neon() -> ExitCode {
    let t0 = log::mono_us();
    match aead::self_test() {
        Ok(()) => {
            let key = [0x42u8; 32];
            let nonce = aead::hap_counter_nonce(0);
            let mut buf = vec![0x5Au8; 256 * 1024];
            let bench_t0 = log::mono_us();
            let mut tag = [0u8; 16];
            for _ in 0..4 {
                tag = aead::seal_in_place(&key, &nonce, b"aad", &mut buf);
            }
            let elapsed_us = log::mono_us().saturating_sub(bench_t0).max(1);
            let mb_s = (1_048_576.0 / (elapsed_us as f64)) * 1_000_000.0 / (1024.0 * 1024.0);
            cprx_life!(
                "SELF_TEST_NEON_PASS",
                "neon={} vectors=ok 1MiB_us={} throughput_MiB_s={:.1} tag0={:02x} total_us={}",
                aead::neon_enabled(),
                elapsed_us,
                mb_s,
                tag[0],
                log::mono_us().saturating_sub(t0)
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            cprx_err!("SELF_TEST_NEON_FAIL: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "linux")]
fn run_self_test_mfi(cfg: &EnvConfig) -> ExitCode {
    let t0 = log::mono_us();
    let mfi = match cprx_mfi::linux::LinuxMfiI2c::open_cached(
        &cfg.mfi_bus,
        Some(cprx_mfi::MFI_RESET_GPIO),
    ) {
        Ok(m) => m,
        Err(e) => {
            cprx_life!("CARPLAY_MFI_ERROR", "stage=init bus={} err={e}", cfg.mfi_bus);
            return ExitCode::FAILURE;
        }
    };
    let info = mfi.chip_info();
    let cert_len = mfi.certificate_der().len();
    let t_cert = log::mono_us().saturating_sub(t0);

    let challenge = [0x42u8; 20];
    let t_sign0 = log::mono_us();
    match mfi.sign_challenge(&challenge) {
        Ok(sig) => {
            let t_sign = log::mono_us().saturating_sub(t_sign0);
            cprx_life!(
                "SELF_TEST_MFI_PASS",
                "bus={} dev_ver=0x{:02x} fw=0x{:02x} proto={}.{} dev_id=0x{:08x} cert_len={} sig_len={} init_ms={} sign_ms={}",
                cfg.mfi_bus,
                info.device_version,
                info.firmware_version,
                info.proto_major,
                info.proto_minor,
                info.device_id,
                cert_len,
                sig.len(),
                t_cert / 1000,
                t_sign / 1000
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            cprx_life!("CARPLAY_MFI_ERROR", "stage=sign bus={} err={e}", cfg.mfi_bus);
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn run_self_test_mfi(_cfg: &EnvConfig) -> ExitCode {
    cprx_err!("--self-test-mfi requires Linux I2C");
    ExitCode::FAILURE
}

fn init_mfi_provider(cfg: &EnvConfig) -> Option<Arc<dyn MfiProvider>> {
    #[cfg(target_os = "linux")]
    {
        match cprx_mfi::linux::LinuxMfiI2c::open_cached(
            &cfg.mfi_bus,
            Some(cprx_mfi::MFI_RESET_GPIO),
        ) {
            Ok(m) => {
                let info = m.chip_info();
                cprx_life!(
                    "MFI_READY",
                    "bus={} ver=0x{:02x} proto={}.{} cert_len={}",
                    cfg.mfi_bus,
                    info.device_version,
                    info.proto_major,
                    info.proto_minor,
                    m.certificate_der().len()
                );
                Some(m.into_shared())
            }
            Err(e) => {
                cprx_life!("CARPLAY_MFI_ERROR", "bus={} err={e}", cfg.mfi_bus);
                None
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = cfg;
        None
    }
}

fn main() -> ExitCode {
    install_signal_handlers();
    let cfg = EnvConfig::from_env();
    log::set_verbose(cfg.verbose);

    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!(
            "cprxd {} (GPL-3.0-or-later, neon={})",
            env!("CARGO_PKG_VERSION"),
            aead::neon_enabled()
        );
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|a| a == "--self-test-neon") {
        return run_self_test_neon();
    }
    if args.iter().any(|a| a == "--self-test-mfi") {
        return run_self_test_mfi(&cfg);
    }
    if args.iter().any(|a| a == "--self-test") {
        if run_self_test_neon() != ExitCode::SUCCESS {
            return ExitCode::FAILURE;
        }
        return run_self_test_mfi(&cfg);
    }

    cprx_life!(
        "DAEMON_START",
        "version={} neon={} iface={} rtsp_port={} primary_input={:?}",
        env!("CARGO_PKG_VERSION"),
        aead::neon_enabled(),
        cfg.iface,
        cfg.rtsp_port,
        cfg.primary_input
    );

    if let Err(e) = aead::self_test() {
        cprx_err!("AEAD self-test failed: {e}");
        return ExitCode::FAILURE;
    }

    let store = match PairingStore::load_with_bench_override(&cfg.homekit_path) {
        Ok(s) => {
            cprx_life!(
                "PAIRING_STORE_READY",
                "format={:?} device_id={} paired_controllers={}",
                s.format(),
                s.device_id(),
                s.paired_count()
            );
            s
        }
        Err(e) => {
            cprx_err!("PairingStore failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    let mfi = init_mfi_provider(&cfg);
    let iface_info = query_iface(&cfg.iface);
    let wifi_bssid = cfg
        .bssid
        .as_deref()
        .and_then(parse_mac_str)
        .unwrap_or(iface_info.mac);

    let stop = Arc::new(AtomicBool::new(false));

    // Spawn clean-room mDNS responder (_airplay._tcp + _carplay-ctrl._tcp browser)
    #[cfg(target_os = "linux")]
    {
        let mdns_cfg = MdnsServiceConfig {
            iface: cfg.iface.clone(),
            instance_name: cfg.bt_alias.clone(),
            host_label: "Greenlight".into(),
            port: cfg.rtsp_port,
            device_id_mac: iface_info.mac_upper_colon(),
            features: AIRPLAY_FEATURES_BASE,
            flags: 0x04,
            model: "Greenlight,1".into(),
            srcvers: "366.0".into(),
            protovers: "1.1".into(),
            pi_uuid: store.device_id().to_string(),
            pk_hex: store.public_key_hex(),
        };
        cprx_rtsp::mdns::spawn_mdns_responder(
            mdns_cfg,
            Arc::clone(&stop),
            |info| {
                log::emit_boot_stage("mdns_announced", Some("_airplay._tcp"));
                cprx_life!(
                    "MDNS_ANNOUNCED",
                    "iface={} ipv4={:?} ipv6={:?}",
                    info.iface,
                    info.ipv4,
                    info.ipv6_link_local
                );
            },
            |peer| {
                cprx_info!(
                    "mDNS discovered _carplay-ctrl peer={} bt_id={:?} port={} addrs={:?}",
                    peer.instance,
                    peer.bt_id,
                    peer.port,
                    peer.addrs
                );
            },
        );
    }

    // Spawn BlueZ D-Bus iAP2 bootstrap manager (when MFi hardware and bluez-dbus feature present)
    #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
    let _bt_ctl = mfi.as_ref().map(|mfi_arc| {
        let bt_cfg = cprx_iap2::bluez::dbus_impl::BluezConfig {
            hci: cfg.hci.clone(),
            alias: cfg.bt_alias.clone(),
            bt_cache_path: cfg.bt_cache_path.clone(),
            explicit_bt_mac: cfg.bt_mac.clone(),
            wifi_bssid,
            wifi_ssid: cfg.ssid.clone(),
            wifi_passphrase: cfg.pass.as_str().to_string(),
            wifi_channel: cfg.channel,
            firmware_version: env!("CARGO_PKG_VERSION").to_string(),
        };
        cprx_iap2::bluez::dbus_impl::spawn_bluez_manager(
            bt_cfg,
            Arc::clone(mfi_arc),
            Arc::clone(&stop),
            |ev| match ev {
                cprx_iap2::bluez::dbus_impl::BtStatusEvent::HciReady { adapter_mac } => {
                    log::emit_boot_stage("hci0_ready", Some(&adapter_mac));
                    cprx_life!("BT_HCI_READY", "adapter_mac={adapter_mac}");
                }
                cprx_iap2::bluez::dbus_impl::BtStatusEvent::PageSent { peer_mac } => {
                    log::emit_boot_stage("bt_page_sent", Some(&peer_mac));
                    cprx_info!("BT active page sent to {peer_mac}");
                }
                cprx_iap2::bluez::dbus_impl::BtStatusEvent::AclConnected { peer_mac } => {
                    log::emit_boot_stage("bt_acl_connected", Some(&peer_mac));
                    cprx_life!("BT_IAP2_CONNECTED", "peer_mac={peer_mac}");
                }
                cprx_iap2::bluez::dbus_impl::BtStatusEvent::Iap2Event { peer_mac, event } => {
                    cprx_life!("BT_IAP2_EVENT", "peer_mac={peer_mac} event={event:?}");
                }
                cprx_iap2::bluez::dbus_impl::BtStatusEvent::Error(msg) => {
                    cprx_err!("BT_ERROR: {msg}");
                }
            },
        )
    });

    let _icons = oem_icons::load_oem_icons_from_dir(&cfg.oem_icon_dir);
    let _ = wifi_bssid;
    while !SHUTDOWN.load(Ordering::Relaxed) {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    stop.store(true, Ordering::SeqCst);
    std::thread::sleep(std::time::Duration::from_millis(150));
    cprx_life!("DAEMON_EXIT", "reason=signal");
    ExitCode::SUCCESS
}
