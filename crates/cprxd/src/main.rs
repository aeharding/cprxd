// SPDX-License-Identifier: GPL-3.0-or-later
//! `cprxd` — Clean-room Wireless CarPlay Receiver Daemon (GPL-3.0-or-later).

#[cfg(all(
    target_arch = "arm",
    target_os = "linux",
    not(all(feature = "bluez-dbus", feature = "arm-neon"))
))]
compile_error!(
    "ARMv7 Linux cprxd MUST be built with `--features bluez-dbus,arm-neon` \
     (use scripts/build-armhf-repro.sh) so Wireless CarPlay iAP2/EIR profiles \
     and NEON ChaCha20/L16 SIMD cannot be silently compiled out"
);

mod config;
mod ipc;
mod log;
mod oem_icons;
mod session;
#[cfg(feature = "sim")]
mod sim;

use config::EnvConfig;
use cprx_hap::aead;
use cprx_hap::store::PairingStore;
use cprx_hid::hid_bridge::spawn_hid_bridge;
use cprx_hid::resampler::TouchResamplerConfig;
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
use session::{
    DaemonMixerCallbacks, DaemonRtspCallbacks, HidBridgeSink, SharedRuntimeState,
    spawn_continuity_loop,
};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// Feature bit `20` (`AUDIO_AAC_LC`): enabled by default alongside `MainHighAudio (102)` so iOS
/// `mediaserverd` creates both `AudioMain` and `AudioAlt` CarPlay HAL devices; cleared when
/// `--no-advertise-aac-lc` / `CPRX_ADVERTISE_AAC_LC=0` is set.
pub const AIRPLAY_FEATURE_AUDIO_AAC_LC: u64 = 1 << 20;

/// Bit 26 (`AUDIO_AES_128_MFI_SAP_V1`) in AirPlay `features`: triggers `POST /auth-setup` MFi-SAP
/// on reconnect. Enabled by default (`CPRX_MFI_SAP_BIT26=1`); set `CPRX_MFI_SAP_BIT26=0` for A/B
/// benchmarking of HAP-only reconnect latency.
pub const AIRPLAY_FEATURE_MFI_SAP_V1: u64 = 1 << 26;

/// Classic Wireless CarPlay HAP 64-bit features bitmask (`0x44540380,0x61`).
///
/// Deliberately omits AirPlay 2 bits `46`/`47`/`48` (which cause iOS 15 CoreUtils to require
/// AirPlay 2 `psi=` instead of CarPlay `pi=`) and omits `HEVC` (`42`) and `AAC-ELD` (`21`).
pub const AIRPLAY_FEATURES_BASE: u64 = (1 << 7)   // SCREEN
    | (1 << 8)   // ROTATE
    | (1 << 9)   // AUDIO
    | (1 << 18)  // AUDIO_PCM
    | AIRPLAY_FEATURE_AUDIO_AAC_LC
    | (1 << 22)  // AUDIO_UNENCRYPTED
    | AIRPLAY_FEATURE_MFI_SAP_V1
    | (1 << 30)  // UNIFIED_BONJOUR
    | (1 << 32)  // CAR
    | (1 << 37)  // CARPLAY_CONTROL
    | (1 << 38); // HK_PAIRING_AND_ENCRYPT

/// Returns the AirPlay `features` bitmask matching `advertise_aac_lc` and `mfi_sap_bit26` so mDNS
/// TXT records and `GET /info` stay in strict lockstep.
pub const fn airplay_features_for_config(advertise_aac_lc: bool, mfi_sap_bit26: bool) -> u64 {
    let mut feats = AIRPLAY_FEATURES_BASE;
    if !advertise_aac_lc {
        feats &= !AIRPLAY_FEATURE_AUDIO_AAC_LC;
    }
    if !mfi_sap_bit26 {
        feats &= !AIRPLAY_FEATURE_MFI_SAP_V1;
    }
    feats
}

static SHUTDOWN: AtomicBool = AtomicBool::new(false);
static DUMP_DIAG: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: libc::c_int) {
    SHUTDOWN.store(true, Ordering::SeqCst);
}

extern "C" fn handle_sigusr1(_sig: libc::c_int) {
    DUMP_DIAG.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() {
    unsafe {
        libc::signal(
            libc::SIGTERM,
            handle_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGINT,
            handle_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGUSR1,
            handle_sigusr1 as *const () as libc::sighandler_t,
        );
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
            cprx_life!(
                "CARPLAY_MFI_ERROR",
                "stage=init bus={} err={e}",
                cfg.mfi_bus
            );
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
            cprx_life!(
                "CARPLAY_MFI_ERROR",
                "stage=sign bus={} err={e}",
                cfg.mfi_bus
            );
            ExitCode::FAILURE
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn run_self_test_mfi(_cfg: &EnvConfig) -> ExitCode {
    cprx_err!("--self-test-mfi requires Linux I2C");
    ExitCode::FAILURE
}

fn init_mfi_provider_async(cfg: &EnvConfig) -> Option<Arc<dyn MfiProvider>> {
    #[cfg(target_os = "linux")]
    {
        let bus = cfg.mfi_bus.clone();
        let bus_done = cfg.mfi_bus.clone();
        let cert_cache = cfg.mfi_cert_cache.clone();
        let from_cache = Arc::new(AtomicBool::new(false));
        let from_cache_init = Arc::clone(&from_cache);
        let lazy = cprx_mfi::LazyMfiProvider::spawn(
            move || {
                cprx_mfi::linux::LinuxMfiI2c::open_cached_with_cert_cache(
                    &bus,
                    Some(cprx_mfi::MFI_RESET_GPIO),
                    cert_cache.as_deref(),
                )
                .map(|m| {
                    from_cache_init.store(m.cert_from_disk_cache(), Ordering::Release);
                    m.into_shared()
                })
                .map_err(|e| format!("{e}"))
            },
            move |res| match res {
                Ok(m) => {
                    let info = m.chip_info();
                    let cache_status = if from_cache.load(Ordering::Acquire) {
                        "hit"
                    } else {
                        "miss"
                    };
                    log::emit_boot_stage("mfi_ready", Some(&bus_done));
                    cprx_life!(
                        "MFI_READY",
                        "bus={} ver=0x{:02x} proto={}.{} cert_len={} cert_cache={}",
                        bus_done,
                        info.device_version,
                        info.proto_major,
                        info.proto_minor,
                        m.certificate_der().len(),
                        cache_status
                    );
                }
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

fn main() -> ExitCode {
    install_signal_handlers();

    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!(
            "cprxd {} (GPL-3.0-or-later)\n\
             Clean-room Wireless CarPlay Receiver Daemon\n\n\
             USAGE:\n\
               cprxd [OPTIONS]\n\n\
             OPTIONS:\n\
               -h, --help                     Print this usage message and exit\n\
               -V, --version                  Print version, NEON, and BlueZ D-Bus status\n\
               --self-test                    Run NEON ChaCha20-Poly1305 + MFi 2.0C self-tests\n\
               --self-test-neon               Run ChaCha20-Poly1305 vector & throughput self-test\n\
               --self-test-mfi                Run MFi 2.0C I2C certificate & signing self-test\n\
               --run-dir <dir>                Runtime socket directory (default /run/cprxd, mode 0750)\n\
               --control-sock <path>          Unix SOCK_STREAM control socket (default <run-dir>/control.sock)\n\
               --hid-sock <path>              Unix SOCK_DGRAM HID socket (default <run-dir>/hid.sock)\n\
               --gps-sock <path>              Unix SOCK_DGRAM NMEA GPS socket (default <run-dir>/gps.sock)\n\
               --vpu-sock <path>              H.264 Annex-B video sink socket (e.g. /run/mzd/vpu-stream.sock)\n\
               --bt-coex-path <auto|none|p>   Wi-Fi/BT coex mode (default auto; use 'none' when host owns sysfs)\n\
               --width <px>                   Display width in pixels (320..=3840, default 800)\n\
               --height <px>                  Display height in pixels (240..=2160, default 480)\n\
               --bose-split / --no-bose-split Enable/disable 20 ms Bose L-nav / R-media split (default off)\n\
               --advertise-aac-lc             Advertise MainHighAudio stream_type=102 AAC-LC (default on)\n\
               --no-advertise-aac-lc          Disable MainHighAudio stream_type=102 advertisement (PCM 100 fallback)\n\
               --start-audio-output-unready   Start with audio_output_ready=false until IPC set_audio_output_ready(true)\n\
               --telephony-aec <on|off>       Enable/disable pure-Rust telephony echo canceller (default on)\n\
               --no-telephony-aec             Disable telephony echo canceller\n\
               --iface <ifname>               Wi-Fi AP interface (default wlan0)\n\
               --hci <hci>                    BlueZ HCI adapter (default hci0)\n\
               --ssid <ssid>                  Wi-Fi AP SSID advertised via iAP2 (passphrase via CPRX_PASS)\n\
               --channel <1..=14>             Wi-Fi AP 2.4 GHz channel advertised via iAP2 (default 6)\n\
               --name <alias>                 Accessory / Bluetooth friendly name (default CarPlay)\n\
               --alsa-dev <dev>               ALSA playback/capture device (default hw:0,0)\n\
               --rtsp-port <port>             AirPlay RTSP control TCP port (default 7000)\n\
               --mfi-bus <path>               MFi 2.0C I2C device path (default /dev/i2c-2)\n\
               --mfi-cert-cache <path|none>   Verified factory MFi DER cert cache (default <homekit-dir>/mfi-cert.bin)\n\
               --homekit <path>               Persistent HAP identity store (.bin or .json)\n\
               --bt-cache <path>              Cached last-paired BT MAC file\n\
               --bt-lib-dir <dir>             BlueZ persistent state dir for direct-MGMT [LinkKey] reads (default /var/lib/bluetooth)\n\
               --oem-icon-dir <dir>           Directory of validated square OEM return icon PNGs\n\
               --oem-icon-label <label>       Label under OEM return icon (default Car)\n\
               --sim                          Run standalone simulated CarPlay daemon (no phone/BT/Wi-Fi/MFi)\n\
               --sim-script <path>            Run line-oriented scenario script in --sim mode\n\
               --sim-auto-attach              Auto-attach simulated phone 100 ms after first control client\n\
               -v, --verbose                  Enable verbose INFO logs\n\n\
             Configured via CLI flags and CPRX_* environment variables (docs/IPC_V1.md).\n\
             Send SIGUSR1 or Control command DumpDiag to dump the bounded 64 KiB flight recorder.",
            env!("CARGO_PKG_VERSION")
        );
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        println!(
            "cprxd {} (GPL-3.0-or-later, neon={}, bluez_dbus={})",
            env!("CARGO_PKG_VERSION"),
            aead::neon_enabled(),
            cfg!(all(target_os = "linux", feature = "bluez-dbus"))
        );
        return ExitCode::SUCCESS;
    }
    let cfg = match EnvConfig::from_env_and_args(&args[1..]) {
        Ok(c) => c,
        Err(e) => {
            cprx_err!("CLI config error: {e}");
            return ExitCode::FAILURE;
        }
    };
    log::set_verbose(cfg.verbose);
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
    if cfg.sim_mode {
        #[cfg(feature = "sim")]
        return sim::run_sim(&cfg, &SHUTDOWN, &DUMP_DIAG);
        #[cfg(not(feature = "sim"))]
        {
            cprx_err!(
                "--sim is disabled in this minimal embedded build (rebuild with `--features sim`)"
            );
            return ExitCode::FAILURE;
        }
    }

    cprx_life!(
        "DAEMON_START",
        "version={} neon={} bluez_dbus={} iface={} hci={} channel={} ssid={:?} rtsp_port={} geom={}x{} disp_feat=0x{:x} coex={:?} run_dir={} vpu_sock={} primary_input={:?} ev_stop_wait={} touch_resample={} alsa_dev={} aac_lc={} mfi_sap_bit26={} bose_nav_split={} audio_ready={} telephony_aec={} bt_agent={} bt_disc={}",
        env!("CARGO_PKG_VERSION"),
        aead::neon_enabled(),
        cfg!(all(target_os = "linux", feature = "bluez-dbus")),
        cfg.iface,
        cfg.hci,
        cfg.channel,
        cfg.ssid,
        cfg.rtsp_port,
        cfg.display_width,
        cfg.display_height,
        cfg.display_features,
        cfg.bt_coex_mode,
        cfg.run_dir.display(),
        cfg.vpu_stream_sock.display(),
        cfg.primary_input,
        cfg.ev_stop_wait,
        cfg.touch_resample,
        cfg.alsa_dev,
        cfg.advertise_aac_lc,
        cfg.mfi_sap_bit26,
        cfg.bose_nav_split,
        !cfg.start_audio_output_unready,
        cfg.telephony_aec,
        cfg.bt_manage_agent,
        cfg.bt_manage_discoverable
    );

    if let Err(e) = ipc::ensure_run_dir(&cfg.run_dir) {
        cprx_err!("Failed to prepare run_dir {}: {e}", cfg.run_dir.display());
        return ExitCode::FAILURE;
    }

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
            Arc::new(Mutex::new(s))
        }
        Err(e) => {
            cprx_err!("PairingStore failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    // Start MFi 2.0C GPIO wake + I2C cert read IN PARALLEL with BT, RTSP, and mDNS!
    let mfi = init_mfi_provider_async(&cfg);
    // Resolve interface MAC strictly lock-free from sysfs (`/sys/class/net/<iface>/address`)
    // — ZERO `ioctl(SIOCGIFADDR)` / Linux `rtnl_lock()` stall while wireless AP firmware comes up!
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

    let state = SharedRuntimeState::new(
        cfg.clone(),
        Arc::clone(&stop),
        wifi_mac_upper.clone(),
        wifi_bssid,
        bt_mac_upper,
        bt_mac_bytes,
        Arc::clone(&store),
        session_ctl.clone(),
    );
    if let Some(ref mfi_arc) = mfi {
        state.set_mfi_provider(Arc::clone(mfi_arc));
    }

    // 1. Start Direct-RFCOMM cold-boot fast path + BlueZ D-Bus manager FIRST (fires within
    //    ~5–15 ms of DAEMON_START before mixer/HID/RTSP/mDNS and without waiting on dbus-daemon!)
    #[cfg(all(target_os = "linux", feature = "bluez-dbus"))]
    if let Some(mfi_arc) = mfi.as_ref() {
        let bt_cfg = cprx_iap2::bluez::dbus_impl::BluezConfig {
            hci: cfg.hci.clone(),
            alias: cfg.bt_alias.clone(),
            bt_cache_path: cfg.bt_cache_path.clone(),
            bt_lib_dir: cfg.bt_lib_dir.clone(),
            explicit_bt_mac: cfg.bt_mac.clone(),
            wifi_bssid,
            wifi_ssid: cfg.ssid.clone(),
            wifi_passphrase: cfg.pass.as_str().to_string(),
            wifi_channel: cfg.channel,
            firmware_version: env!("CARGO_PKG_VERSION").to_string(),
            manage_agent: cfg.bt_manage_agent,
            manage_discoverable: cfg.bt_manage_discoverable,
            audio_output_ready: Arc::clone(&state.audio_output_ready),
        };
        let state_bt = Arc::clone(&state);
        let ctl = cprx_iap2::bluez::dbus_impl::spawn_bluez_manager(
            bt_cfg,
            Arc::clone(mfi_arc),
            Arc::clone(&stop),
            move |ev| match ev {
                cprx_iap2::bluez::dbus_impl::BtStatusEvent::WaitingHci {
                    hci,
                    elapsed_s,
                    bluez_online,
                } => {
                    cprx_life!(
                        "BT_WAITING_HCI",
                        "hci={hci} elapsed_s={elapsed_s} bluez_online={bluez_online}"
                    );
                }
                cprx_iap2::bluez::dbus_impl::BtStatusEvent::ProfilesReady => {
                    state_bt.try_persist_mfi_cert_cache();
                    log::emit_boot_stage("bluez_profiles_ready", None);
                }
                cprx_iap2::bluez::dbus_impl::BtStatusEvent::AdapterPairingWindow { active } => {
                    state_bt.set_bt_pairing_window(active);
                    cprx_life!("BT_PAIRING_WINDOW", "active={active}");
                }
                cprx_iap2::bluez::dbus_impl::BtStatusEvent::HciReady { adapter_mac } => {
                    if let Some(bytes) = parse_mac(&adapter_mac) {
                        state_bt.update_bt_adapter_mac(adapter_mac.clone(), bytes);
                    }
                    log::emit_boot_stage("hci0_ready", Some(&adapter_mac));
                    cprx_life!("BT_HCI_READY", "adapter_mac={adapter_mac}");
                }
                cprx_iap2::bluez::dbus_impl::BtStatusEvent::PageSent { peer_mac } => {
                    log::emit_boot_stage("bt_page_sent", Some(&peer_mac));
                    cprx_info!("BT active page sent to {peer_mac}");
                }
                cprx_iap2::bluez::dbus_impl::BtStatusEvent::DirectRfcomm {
                    peer_mac,
                    channel,
                    outcome,
                } => {
                    cprx_life!(
                        "BT_DIRECT_RFCOMM",
                        "peer_mac={peer_mac} ch={channel} outcome={outcome}"
                    );
                }
                cprx_iap2::bluez::dbus_impl::BtStatusEvent::AclConnected { peer_mac } => {
                    state_bt.record_bt_peer_mac(&peer_mac);
                    // iOS `wifid` begins scanning/joining the CarPlay Wi-Fi AP immediately on BT iAP2
                    // connection; boost mDNS right away so `_airplay._tcp` is already cached!
                    state_bt.boost_mdns_discovery();
                    log::emit_boot_stage("iap2_connected", Some(&peer_mac));
                    log::emit_boot_stage("bt_acl_connected", Some(&peer_mac));
                    cprx_life!("BT_IAP2_CONNECTED", "peer_mac={peer_mac}");
                }
                cprx_iap2::bluez::dbus_impl::BtStatusEvent::RfcommClosed {
                    peer_mac,
                    wifi_creds_sent,
                    close_reason,
                    elapsed_ms,
                    unacked,
                } => {
                    cprx_life!(
                        "BT_RFCOMM_CLOSED",
                        "peer_mac={peer_mac} wifi_creds_sent={wifi_creds_sent} close_reason={} elapsed_ms={elapsed_ms} unacked={unacked}",
                        close_reason.as_str()
                    );
                    state_bt.on_bt_rfcomm_closed();
                    if wifi_creds_sent {
                        state_bt.notify_post_creds_rfcomm_closed();
                    }
                }
                cprx_iap2::bluez::dbus_impl::BtStatusEvent::AclDisconnected {
                    peer_mac,
                    confirmed,
                    elapsed_ms,
                    via,
                    error,
                } => {
                    if let Some(err) = error {
                        cprx_err!(
                            "BT_ACL_DISCONNECT: reason=async_request peer={peer_mac} via={via} confirmed={confirmed} elapsed_ms={elapsed_ms} err={err}"
                        );
                    } else {
                        cprx_life!(
                            "BT_ACL_DISCONNECT",
                            "reason=async_request peer={peer_mac} via={via} confirmed={confirmed} elapsed_ms={elapsed_ms}"
                        );
                    }
                }
                cprx_iap2::bluez::dbus_impl::BtStatusEvent::Iap2Event { peer_mac, event } => {
                    match event {
                        cprx_iap2::control::Iap2Event::Authenticated => {
                            log::emit_boot_stage("iap2_auth_ok", Some(&peer_mac));
                        }
                        cprx_iap2::control::Iap2Event::BtCallActivity { active } => {
                            state_bt.set_bt_call_active(active);
                        }
                        cprx_iap2::control::Iap2Event::WifiCredentialsDeferred { call_active } => {
                            cprx_life!(
                                "CALL_HIJACK_DEFER",
                                "stage=bt_wifi_creds peer_mac={peer_mac} call_active={call_active}"
                            );
                        }
                        cprx_iap2::control::Iap2Event::WifiCredentialsSent => {
                            state_bt.clear_bt_call_active();
                            state_bt.record_bt_peer_mac(&peer_mac);
                            state_bt.touch_carplay_incoming();
                            log::emit_boot_stage("iap2_wifi_sent", Some(&peer_mac));
                            // Pause BT paging (45 s unpaired / 20 s paired), boost mDNS, wait
                            // directly for RFCOMM close (15 ms acked / 550 ms cap), then
                            // immediately disconnect BT ACL via kernel `MGMT_OP_DISCONNECT`
                            // (~16–155 ms) BEFORE dropping bt_coex=0!
                            state_bt.schedule_post_creds_handoff(Some(peer_mac.clone()));
                        }
                        _ => {}
                    }
                    cprx_life!("BT_IAP2_EVENT", "peer_mac={peer_mac} event={event:?}");
                }
                cprx_iap2::bluez::dbus_impl::BtStatusEvent::Error(msg) => {
                    cprx_err!("BT_ERROR: {msg}");
                }
            },
        );
        if let Ok(mut g) = state.bt_ctl.lock() {
            *g = Some(ctl);
        }
    }

    // 2. Start Control NDJSON IPC server loop (/run/cprxd/control.sock, 0660)
    spawn_continuity_loop(Arc::clone(&state), Arc::clone(&stop));

    // 1a. Start shared 48 kHz stereo real-time ALSA mixer (lazy open/close + AltAudioState + Bose L/R split)
    #[cfg(target_os = "linux")]
    {
        let sink = cprx_media::alsa::linux::LazyAlsaPlayback::new(&cfg.alsa_dev);
        let mixer = AudioMixerHandle::spawn(
            cfg.bose_nav_split,
            sink,
            Arc::new(DaemonMixerCallbacks {
                state: Arc::clone(&state),
            }),
            Arc::clone(&stop),
        );
        state.set_audio_mixer(mixer);
    }
    #[cfg(not(target_os = "linux"))]
    {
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
        let mixer = AudioMixerHandle::spawn(
            cfg.bose_nav_split,
            NullSink,
            Arc::new(DaemonMixerCallbacks {
                state: Arc::clone(&state),
            }),
            Arc::clone(&stop),
        );
        state.set_audio_mixer(mixer);
    }

    // 1b. Start Unix SOCK_DGRAM HID bridge (/run/cprxd/hid.sock, 0660) with 50->60 Hz
    //     PLL-locked PWL-EMA touch resampler
    let rs_cfg = TouchResamplerConfig {
        enabled: cfg.touch_resample,
        multitouch: cfg.hid_mt,
        latency_us: cfg.touch_rs_latency_us,
        max_pred_us: cfg.touch_rs_max_pred_us,
        display_width: cfg.display_width,
        display_height: cfg.display_height,
    };
    if let Err(e) = spawn_hid_bridge(
        &cfg.hid_sock,
        rs_cfg,
        cfg.touch_rs_phase_us,
        Arc::clone(&state.pll),
        HidBridgeSink {
            state: Arc::clone(&state),
        },
        Arc::clone(&stop),
    ) {
        cprx_err!("HID bridge bind failed on {}: {e}", cfg.hid_sock.display());
    } else {
        cprx_life!(
            "HID_LISTENING",
            "unix={} geom={}x{} resample={} mt={} coalesce={} knob_pipelined={}",
            cfg.hid_sock.display(),
            cfg.display_width,
            cfg.display_height,
            cfg.touch_resample,
            cfg.hid_mt,
            cfg.touch_coalesce,
            !cfg.ev_stop_wait
        );
    }

    // 2. Start AirPlay CarPlay RTSP/1.0 TCP server on [::]:7000 (lock-free sysfs ifindex, zero rtnl_lock!)
    let iface_index = read_iface_index_sysfs(&cfg.iface);
    let rtsp_cb = Arc::new(DaemonRtspCallbacks {
        state: Arc::clone(&state),
    });
    if let Err(e) = spawn_rtsp_server(
        cfg.rtsp_port,
        iface_index,
        Arc::clone(&store),
        mfi.clone(),
        rtsp_cb,
        session_ctl.clone(),
        Arc::clone(&stop),
    ) {
        cprx_err!("RTSP server bind failed on port {}: {e}", cfg.rtsp_port);
        return ExitCode::FAILURE;
    }
    cprx_life!("RTSP_LISTENING", "port={}", cfg.rtsp_port);

    // 3. Start mDNS responder (_airplay._tcp + _carplay-ctrl._tcp browser & HTTP invite)
    #[cfg(target_os = "linux")]
    {
        let invite_logged = Arc::new(AtomicBool::new(false));
        let invite_logged_c = Arc::clone(&invite_logged);
        let state_for_inviter = Arc::clone(&state);
        let inviter = CarPlayCtrlInviter::spawn(
            iface_mac,
            iface_index,
            session_ctl.clone(),
            Arc::clone(&stop),
            move || state_for_inviter.should_suppress_ctrl_invite(),
            move |msg| {
                if msg.starts_with("CARPLAY_CTRL_INVITE_ERR:") {
                    cprx_err!("{msg}");
                } else {
                    if msg.contains("CARPLAY_CTRL_INVITE:")
                        && msg.contains("200")
                        && !invite_logged_c.swap(true, Ordering::Relaxed)
                    {
                        log::emit_boot_stage("ctrl_invite_ok", None);
                    }
                    cprx_life!("CARPLAY_CTRL", "{msg}");
                }
            },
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
            device_id_mac: wifi_mac_upper,
            features: airplay_features_for_config(cfg.advertise_aac_lc, cfg.mfi_sap_bit26),
            flags: 0x04,
            model: "CarPlay".into(),
            srcvers: "320.20".into(),
            protovers: "1.0".into(),
            pi_uuid,
            pk_hex,
        };
        let state_for_mdns = Arc::clone(&state);
        let inviter_for_ann = inviter.clone();
        let inviter_for_stale = inviter.clone();
        let state_for_ann = Arc::clone(&state);
        let state_for_ctrl = Arc::clone(&state);
        let explicit_bssid = cfg.bssid.as_deref().and_then(parse_mac_str);
        let ctrl_found_logged = Arc::new(AtomicBool::new(false));
        let mdns_ctl = cprx_rtsp::mdns::spawn_mdns_responder(
            mdns_cfg,
            Arc::clone(&stop),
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
        if let Ok(mut g) = state.mdns_ctl.lock() {
            *g = Some(mdns_ctl);
        }
    }

    // 5. Load OEM icons + pre-warm GET /info bplist AFTER BlueZ/mDNS/RTSP are already running
    //    so cold-boot BT paging fires in ~5–15 ms with zero disk/CPU contention!
    state.prewarm_info_cache();

    while !SHUTDOWN.load(Ordering::Relaxed) {
        if DUMP_DIAG.swap(false, Ordering::SeqCst) {
            state.dump_diag(false);
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }

    cprx_life!("DAEMON_SHUTDOWN", "reason=signal");
    stop.store(true, Ordering::SeqCst);
    state.signal_shutdown_wakes();
    session_ctl.disconnect_for_shutdown();
    state.clear_carplay_incoming();
    state.restore_bt_coex("shutdown");
    std::thread::sleep(std::time::Duration::from_millis(200));
    ExitCode::SUCCESS
}
