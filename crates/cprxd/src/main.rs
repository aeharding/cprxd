// SPDX-License-Identifier: GPL-3.0-or-later
//! `cprxd` — Clean-room Wireless CarPlay Receiver Daemon (GPL-3.0-or-later).

#[cfg(all(
    target_arch = "arm",
    target_os = "linux",
    not(all(feature = "bluez-dbus", feature = "arm-neon"))
))]
compile_error!(
    "ARMv7 Linux cprxd MUST be built with `--features bluez-dbus,arm-neon` \
     (use cargo xtask build-armhf) so Wireless CarPlay iAP2/EIR profiles \
     and NEON ChaCha20/L16 SIMD cannot be silently compiled out"
);

mod bootstrap;
mod config;
mod ipc;
mod log;
mod oem_icons;
mod session;
#[cfg(feature = "sim")]
mod sim;

use config::EnvConfig;
use cprx_hap::aead;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};

/// Classic Wireless CarPlay HAP 64-bit features bitmask (`0x44540380,0x61`).
///
/// Advertises both `AUDIO_AAC_LC` (bit 20) and `AUDIO_AES_128_MFI_SAP_V1` (bit 26), while
/// deliberately omitting AirPlay 2 bits `46`/`47`/`48` (which cause CoreUtils to require
/// AirPlay 2 `psi=` instead of CarPlay `pi=`), `HEVC` (`42`), and `AAC-ELD` (`21`).
pub const AIRPLAY_FEATURES: u64 = (1 << 7)   // SCREEN
    | (1 << 8)   // ROTATE
    | (1 << 9)   // AUDIO
    | (1 << 18)  // AUDIO_PCM
    | (1 << 20)  // AUDIO_AAC_LC
    | (1 << 22)  // AUDIO_UNENCRYPTED
    | (1 << 26)  // AUDIO_AES_128_MFI_SAP_V1
    | (1 << 30)  // UNIFIED_BONJOUR
    | (1 << 32)  // CAR
    | (1 << 37)  // CARPLAY_CONTROL
    | (1 << 38); // HK_PAIRING_AND_ENCRYPT

static SHUTDOWN: AtomicBool = AtomicBool::new(false);
static DUMP_DIAG: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_signal(_sig: libc::c_int) {
    SHUTDOWN.store(true, Ordering::SeqCst);
}

extern "C" fn handle_sigusr1(_sig: libc::c_int) {
    DUMP_DIAG.store(true, Ordering::SeqCst);
}

fn install_signal_handlers() {
    // SAFETY: `handle_signal` and `handle_sigusr1` are async-signal-safe (only performing atomic
    // stores) and `SIG_IGN` is a valid POSIX signal disposition for `SIGPIPE`.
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

fn print_help() {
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
           --vpu-sock <path>              H.264 Annex-B video sink socket (default <run-dir>/vpu-stream.sock)\n\
           --width <px>                   Display width in pixels (320..=3840, default 800)\n\
           --height <px>                  Display height in pixels (240..=2160, default 480)\n\
           --width-mm <mm>                Display physical width in mm (50..=600, optional)\n\
           --height-mm <mm>               Display physical height in mm (50..=600, optional)\n\
           --nav-split / --no-nav-split   Enable/disable 20 ms L-nav / R-media split (default off)\n\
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
           --mfi-reset-gpio <num|none>    Optional Linux sysfs GPIO number to pulse active-low for MFi wake (default none)\n\
           --homekit <path>               Persistent JSON HAP identity & Bluetooth peer store\n\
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
}

fn print_version() {
    println!(
        "cprxd {} (GPL-3.0-or-later, neon={}, bluez_dbus={})",
        env!("CARGO_PKG_VERSION"),
        aead::neon_enabled(),
        cfg!(all(target_os = "linux", feature = "bluez-dbus"))
    );
}

fn main() -> ExitCode {
    install_signal_handlers();

    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print_help();
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|a| a == "--version" || a == "-V") {
        print_version();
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
        return bootstrap::run_self_test_neon();
    }
    if args.iter().any(|a| a == "--self-test-mfi") {
        return bootstrap::run_self_test_mfi(&cfg);
    }
    if args.iter().any(|a| a == "--self-test") {
        if bootstrap::run_self_test_neon() != ExitCode::SUCCESS {
            return ExitCode::FAILURE;
        }
        return bootstrap::run_self_test_mfi(&cfg);
    }
    if cfg.sim.enabled {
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

    bootstrap::run_daemon(cfg, &SHUTDOWN, &DUMP_DIAG)
}
