// SPDX-License-Identifier: GPL-3.0-or-later
//! Complete CLI and `CPRX_*` environment runtime configuration (`docs/IPC_V1.md` §7).
//!
//! Priority order (highest first):
//! 1. CLI flags (`--run-dir`, `--control-sock`, `--hid-sock`, `--gps-sock`, `--vpu-sock`, `--bt-coex-path`,
//!    `--width`, `--height`, `--bose-split`, ...)
//! 2. `CPRX_*` environment variables
//! 3. Head-unit-agnostic Linux defaults (`/run/cprxd/{control,hid,gps}.sock`, `800x480`)
//!
//! Redacts Wi-Fi passphrase in `Debug` and fails closed on `CPRX_BENCH_GPS`
//! (only exact `"1"` enables bench mock GNSS).

use cprx_rtsp::info::DISPLAY_FEATURES_DEFAULT;
use cprx_rtsp::timesync::TimeSyncConfig;
use std::env;
use std::fmt;
use std::path::PathBuf;
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const DEFAULT_RUN_DIR: &str = "/run/cprxd";
pub const DEFAULT_WIDTH: u16 = 800;
pub const DEFAULT_HEIGHT: u16 = 480;
pub const MIN_WIDTH: u16 = 320;
pub const MAX_WIDTH: u16 = 3840;
pub const MIN_HEIGHT: u16 = 240;
pub const MAX_HEIGHT: u16 = 2160;

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(s: String) -> Self {
        Self(s)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrimaryInput {
    TouchScreen = 1,
    Touchpad = 2,
    Knob = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnobMode {
    Full,
    AppleDial,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcHomeMode {
    SoftHome,
    Consumer,
    Menu,
    RequestUi,
    Knob,
}

/// Strategy for Wi-Fi/BT TDM coexistence control (`--bt-coex-path=auto|none|<path>`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BtCoexMode {
    /// Auto-discover `/sys/.../wl12xx*/bt_coex_state` and also emit `RadioPriority` on `control.sock`.
    Auto,
    /// Never touch sysfs directly; delegate hardware coex to the host supervisor via `RadioPriority`.
    None,
    /// Write directly to an explicit sysfs path and also emit `RadioPriority`.
    Explicit(PathBuf),
}

impl BtCoexMode {
    pub fn parse(raw: &str) -> Self {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto") {
            Self::Auto
        } else if trimmed.eq_ignore_ascii_case("none")
            || trimmed.eq_ignore_ascii_case("off")
            || trimmed.eq_ignore_ascii_case("disabled")
        {
            Self::None
        } else {
            Self::Explicit(PathBuf::from(trimmed))
        }
    }
}

#[derive(Clone)]
pub struct EnvConfig {
    pub run_dir: PathBuf,
    pub control_sock: PathBuf,
    pub hid_sock: PathBuf,
    pub gps_sock: PathBuf,
    pub vpu_stream_sock: PathBuf,
    pub bt_coex_mode: BtCoexMode,
    pub display_width: u16,
    pub display_height: u16,
    pub display_features: u32,
    pub primary_input: PrimaryInput,
    pub iface: String,
    pub ssid: String,
    pub pass: SecretString,
    pub oem_icon_dir: PathBuf,
    pub oem_icon_label: String,
    pub homekit_path: PathBuf,
    pub bt_cache_path: PathBuf,
    pub bt_lib_dir: PathBuf,
    pub mfi_cert_cache: Option<PathBuf>,
    pub hci: String,
    pub bt_mac: Option<String>,
    pub bt_alias: String,
    pub bssid: Option<String>,
    pub channel: u8,
    pub mfi_bus: String,
    pub oem_return_take_screen: bool,
    pub ev_ac_vo: bool,
    pub ev_stop_wait: bool,
    pub timesync_cfg: TimeSyncConfig,
    pub touch_resample: bool,
    pub touch_rs_latency_us: u64,
    pub touch_rs_max_pred_us: u64,
    pub touch_rs_phase_us: u64,
    pub touch_coalesce: bool,
    pub screen_rcvbuf: u32,
    pub mic_tx_sndbuf: u32,
    pub advertise_aac_lc: bool,
    pub mfi_sap_bit26: bool,
    pub bose_nav_split: bool,
    pub max_fps: u8,
    pub hid_mt: bool,
    pub knob_mode: KnobMode,
    pub ac_home_mode: AcHomeMode,
    pub soft_home_xy: (u16, u16),
    pub right_hand_drive: bool,
    pub wifi_iap2: bool,
    pub iap2_route_guidance: bool,
    pub iap2_call_state: bool,
    pub bt_disable_on_iap2: bool,
    pub bt_manage_agent: bool,
    pub bt_manage_discoverable: bool,
    pub bench_gps: bool,
    pub verbose: bool,
    pub sim_mode: bool,
    pub sim_script: Option<PathBuf>,
    pub sim_auto_attach: bool,
    pub start_audio_output_unready: bool,
    pub telephony_aec: bool,
    pub rtsp_port: u16,
    pub alsa_dev: String,
}

impl fmt::Debug for EnvConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnvConfig")
            .field("run_dir", &self.run_dir)
            .field("control_sock", &self.control_sock)
            .field("hid_sock", &self.hid_sock)
            .field("gps_sock", &self.gps_sock)
            .field("vpu_stream_sock", &self.vpu_stream_sock)
            .field("bt_coex_mode", &self.bt_coex_mode)
            .field("display_width", &self.display_width)
            .field("display_height", &self.display_height)
            .field("display_features", &self.display_features)
            .field("primary_input", &self.primary_input)
            .field("iface", &self.iface)
            .field("ssid", &self.ssid)
            .field("pass", &"[REDACTED]")
            .field("oem_icon_dir", &self.oem_icon_dir)
            .field("homekit_path", &self.homekit_path)
            .field("bt_cache_path", &self.bt_cache_path)
            .field("bt_lib_dir", &self.bt_lib_dir)
            .field("mfi_cert_cache", &self.mfi_cert_cache)
            .field("bt_alias", &self.bt_alias)
            .field("channel", &self.channel)
            .field("mfi_bus", &self.mfi_bus)
            .field("oem_return_take_screen", &self.oem_return_take_screen)
            .field("ev_ac_vo", &self.ev_ac_vo)
            .field("touch_resample", &self.touch_resample)
            .field("advertise_aac_lc", &self.advertise_aac_lc)
            .field("mfi_sap_bit26", &self.mfi_sap_bit26)
            .field("bose_nav_split", &self.bose_nav_split)
            .field("bt_manage_agent", &self.bt_manage_agent)
            .field("bt_manage_discoverable", &self.bt_manage_discoverable)
            .field("bench_gps", &self.bench_gps)
            .field("verbose", &self.verbose)
            .field("sim_mode", &self.sim_mode)
            .field("sim_script", &self.sim_script)
            .field("sim_auto_attach", &self.sim_auto_attach)
            .field(
                "start_audio_output_unready",
                &self.start_audio_output_unready,
            )
            .field("telephony_aec", &self.telephony_aec)
            .finish()
    }
}

fn env_var(name: &str) -> Option<String> {
    env::var(name).ok().filter(|s| !s.is_empty())
}

fn parse_bool_str(val: &str, default: bool) -> bool {
    match val.trim() {
        "1" | "true" | "TRUE" | "yes" | "on" => true,
        "0" | "false" | "FALSE" | "no" | "off" => false,
        _ => default,
    }
}

fn parse_strict_on_off(raw: &str, flag: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(format!("invalid {flag} '{raw}' (expected on|off)")),
    }
}

/// Parses `CPRX_MFI_SAP_BIT26` (`"0"`/`"false"` clears AirPlay feature bit 26
/// `AUDIO_AES_128_MFI_SAP_V1`; default `true` preserves bit 26).
pub fn parse_mfi_sap_bit26(val: Option<&str>) -> bool {
    val.map(|v| parse_bool_str(v, true)).unwrap_or(true)
}

fn parse_bool_env(name: &str, default: bool) -> bool {
    env_var(name)
        .map(|v| parse_bool_str(&v, default))
        .unwrap_or(default)
}

/// Fail-closed GNSS bench opt-in: ONLY exact `"1"` returns `true`.
pub fn bench_gps_enabled_from(val: Option<&str>) -> bool {
    val == Some("1")
}

fn default_soft_home_xy(width: u16, height: u16, right_hand_drive: bool) -> (u16, u16) {
    if width == DEFAULT_WIDTH && height == DEFAULT_HEIGHT {
        return if right_hand_drive {
            (758, 440)
        } else {
            (42, 440)
        };
    }
    let dx = ((u32::from(width) * 42) / u32::from(DEFAULT_WIDTH)) as u16;
    let y = ((u32::from(height) * 440) / u32::from(DEFAULT_HEIGHT)).min(u32::from(height)) as u16;
    if right_hand_drive {
        (width.saturating_sub(dx), y)
    } else {
        (dx, y)
    }
}

fn parse_dimension(raw: &str, min: u16, max: u16, name: &str) -> Result<u16, String> {
    let v = raw
        .trim()
        .parse::<u16>()
        .map_err(|_| format!("invalid {name} '{raw}' (expected {min}..={max})"))?;
    if !(min..=max).contains(&v) {
        return Err(format!("{name} {v} out of range ({min}..={max})"));
    }
    Ok(v)
}

/// Returns the default MFi factory certificate cache sibling path alongside `homekit.bin`.
pub fn default_mfi_cert_cache_path(homekit_path: &std::path::Path) -> PathBuf {
    match homekit_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join("mfi-cert.bin"),
        _ => PathBuf::from("mfi-cert.bin"),
    }
}

/// Parses `CPRX_DISPLAY_FEATURES` (decimal or `0x`-prefixed hex bitmask in `1..=0xFFFF`).
pub fn parse_display_features(raw: &str) -> Option<u32> {
    let s = raw.trim();
    let v = if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok()?
    } else {
        s.parse::<u32>().ok()?
    };
    if (1..=0xFFFF).contains(&v) {
        Some(v)
    } else {
        None
    }
}

impl EnvConfig {
    pub fn from_env() -> Self {
        let run_dir = PathBuf::from(
            env_var("CPRX_RUN_DIR")
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| DEFAULT_RUN_DIR.into()),
        );
        let control_sock = env_var("CPRX_CONTROL_SOCK")
            .map(PathBuf::from)
            .unwrap_or_else(|| run_dir.join("control.sock"));
        let hid_sock = env_var("CPRX_HID_SOCK")
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| run_dir.join("hid.sock"));
        let gps_sock = env_var("CPRX_GPS_SOCK")
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| run_dir.join("gps.sock"));
        let vpu_stream_sock = env_var("CPRX_VPU_SOCK")
            .map(PathBuf::from)
            .unwrap_or_else(|| run_dir.join("vpu-stream.sock"));
        let bt_coex_mode = env_var("CPRX_BT_COEX_PATH")
            .map(|s| BtCoexMode::parse(&s))
            .unwrap_or(BtCoexMode::Auto);

        let display_width = env_var("CPRX_WIDTH")
            .and_then(|s| parse_dimension(&s, MIN_WIDTH, MAX_WIDTH, "CPRX_WIDTH").ok())
            .unwrap_or(DEFAULT_WIDTH);
        let display_height = env_var("CPRX_HEIGHT")
            .and_then(|s| parse_dimension(&s, MIN_HEIGHT, MAX_HEIGHT, "CPRX_HEIGHT").ok())
            .unwrap_or(DEFAULT_HEIGHT);
        let display_features = env_var("CPRX_DISPLAY_FEATURES")
            .and_then(|s| parse_display_features(&s))
            .unwrap_or(DISPLAY_FEATURES_DEFAULT);

        let primary_input = match env_var("CPRX_PRIMARY_INPUT").as_deref() {
            Some("touch") => PrimaryInput::TouchScreen,
            Some("touchpad") => PrimaryInput::Touchpad,
            _ => PrimaryInput::Knob,
        };
        let knob_mode = match env_var("CPRX_KNOB_MODE").as_deref() {
            Some("apple_dial") => KnobMode::AppleDial,
            _ => KnobMode::Full,
        };
        let ac_home_mode = match env_var("CPRX_AC_HOME_MODE").as_deref() {
            Some("consumer") => AcHomeMode::Consumer,
            Some("menu") => AcHomeMode::Menu,
            Some("request_ui") => AcHomeMode::RequestUi,
            Some("knob") => AcHomeMode::Knob,
            _ => AcHomeMode::SoftHome,
        };
        let right_hand_drive = parse_bool_env("CPRX_RIGHT_HAND_DRIVE", false);
        let default_home_xy = default_soft_home_xy(display_width, display_height, right_hand_drive);
        let soft_home_xy = env_var("CPRX_SOFT_HOME_XY")
            .and_then(|s| {
                let (xs, ys) = s.split_once(',')?;
                let x = xs.trim().parse::<u16>().ok()?.min(display_width);
                let y = ys.trim().parse::<u16>().ok()?.min(display_height);
                Some((x, y))
            })
            .unwrap_or(default_home_xy);
        let channel = env_var("CPRX_CHANNEL")
            .and_then(|s| s.parse::<u8>().ok())
            .filter(|&c| (1..=14).contains(&c))
            .unwrap_or(6);
        let max_fps = env_var("CPRX_MAX_FPS")
            .and_then(|s| s.parse::<u8>().ok())
            .filter(|&f| f == 30 || f == 60)
            .unwrap_or(60);

        let bench_gps = bench_gps_enabled_from(env::var("CPRX_BENCH_GPS").ok().as_deref());

        let homekit_path = PathBuf::from(
            env_var("CPRX_HOMEKIT").unwrap_or_else(|| "/var/lib/cprxd/homekit.bin".into()),
        );
        let mfi_cert_cache = match env_var("CPRX_MFI_CERT_CACHE") {
            Some(v)
                if v.trim().eq_ignore_ascii_case("none")
                    || v.trim().eq_ignore_ascii_case("off") =>
            {
                None
            }
            Some(v) => Some(PathBuf::from(v)),
            None => Some(default_mfi_cert_cache_path(&homekit_path)),
        };

        Self {
            run_dir,
            control_sock,
            hid_sock,
            gps_sock,
            vpu_stream_sock,
            bt_coex_mode,
            display_width,
            display_height,
            display_features,
            primary_input,
            iface: env_var("CPRX_IFACE").unwrap_or_else(|| "wlan0".into()),
            ssid: env_var("CPRX_SSID").unwrap_or_else(|| "CarPlay-AP".into()),
            pass: SecretString::new(env_var("CPRX_PASS").unwrap_or_default()),
            oem_icon_dir: PathBuf::from(
                env_var("CPRX_OEM_ICON_DIR").unwrap_or_else(|| "/usr/share/cprxd/assets".into()),
            ),
            oem_icon_label: env_var("CPRX_OEM_ICON_LABEL").unwrap_or_else(|| "Car".into()),
            homekit_path,
            bt_cache_path: PathBuf::from(
                env_var("CPRX_BT_CACHE").unwrap_or_else(|| "/var/lib/cprxd/bt-last.txt".into()),
            ),
            bt_lib_dir: PathBuf::from(
                env_var("CPRX_BT_LIB_DIR").unwrap_or_else(|| "/var/lib/bluetooth".into()),
            ),
            mfi_cert_cache,
            hci: env_var("CPRX_HCI").unwrap_or_else(|| "hci0".into()),
            bt_mac: env_var("CPRX_BT_MAC").filter(|s| !s.trim().is_empty()),
            bt_alias: env_var("CPRX_NAME").unwrap_or_else(|| "CarPlay".into()),
            bssid: env_var("CPRX_BSSID").filter(|s| !s.trim().is_empty()),
            channel,
            mfi_bus: env_var("CPRX_MFI_BUS").unwrap_or_else(|| "/dev/i2c-2".into()),
            oem_return_take_screen: parse_bool_env("CPRX_OEM_RETURN_TAKE_SCREEN", false),
            ev_ac_vo: parse_bool_env("CPRX_EV_AC_VO", true),
            // Default false = bounded pipelined POST /command (6 in-flight, strict TCP FIFO order)
            // so rapid Commander rotary detents stream at hardware rate; set CPRX_EV_STOP_WAIT=1
            // for strict 1-in-flight stop-and-wait fallback.
            ev_stop_wait: parse_bool_env("CPRX_EV_STOP_WAIT", false),
            timesync_cfg: TimeSyncConfig {
                startup_interval_ms: env_var("CPRX_TIMESYNC_STARTUP_MS")
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(TimeSyncConfig::default().startup_interval_ms),
                boost_interval_ms: env_var("CPRX_TIMESYNC_BOOST_MS")
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(TimeSyncConfig::default().boost_interval_ms),
                steady_interval_ms: env_var("CPRX_TIMESYNC_STEADY_MS")
                    .and_then(|s| s.parse::<u32>().ok())
                    .unwrap_or(TimeSyncConfig::default().steady_interval_ms),
                ..TimeSyncConfig::default()
            }
            .sanitized(),
            // Default false = 0 ms raw passthrough (preserving pre-Up fling flush without +12..29 ms
            // lookback/PLL drag lag); set CPRX_TOUCH_RESAMPLE=1 to opt into 60 Hz PWL-EMA resampling.
            touch_resample: parse_bool_env("CPRX_TOUCH_RESAMPLE", false),
            touch_rs_latency_us: env_var("CPRX_TOUCH_RS_LATENCY_US")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(10_000)
                .min(25_000),
            touch_rs_max_pred_us: env_var("CPRX_TOUCH_RS_MAX_PRED_US")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(8_000)
                .min(15_000),
            touch_rs_phase_us: env_var("CPRX_TOUCH_RS_PHASE_US")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0)
                .min(16_666),
            touch_coalesce: parse_bool_env("CPRX_TOUCH_COALESCE", true),
            screen_rcvbuf: env_var("CPRX_SCREEN_RCVBUF")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0),
            mic_tx_sndbuf: env_var("CPRX_MIC_TX_SNDBUF")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(32_768),
            // Default true so iOS `mediaserverd` registers both `AudioMain` (`MainHighAudio 102`
            // AAC-LC 44.1/48 kHz) and `AudioAlt` (`AltAudio 101` Opus) CarPlay HAL devices; set
            // CPRX_ADVERTISE_AAC_LC=0 or `--no-advertise-aac-lc` to disable as an escape hatch.
            advertise_aac_lc: parse_bool_env("CPRX_ADVERTISE_AAC_LC", true),
            // Default true (bit 26 SET); `"0"`/`"false"` clears AUDIO_AES_128_MFI_SAP_V1 for A/B testing.
            mfi_sap_bit26: parse_mfi_sap_bit26(env_var("CPRX_MFI_SAP_BIT26").as_deref()),
            bose_nav_split: parse_bool_env("CPRX_BOSE_SPLIT", false),
            max_fps,
            hid_mt: parse_bool_env("CPRX_HID_MT", true),
            knob_mode,
            ac_home_mode,
            soft_home_xy,
            right_hand_drive,
            wifi_iap2: parse_bool_env("CPRX_WIFI_IAP2", true),
            iap2_route_guidance: parse_bool_env("CPRX_IAP2_ROUTE_GUIDANCE", true),
            iap2_call_state: parse_bool_env("CPRX_IAP2_CALL_STATE", true),
            bt_disable_on_iap2: parse_bool_env("CPRX_BT_DISABLE_ON_IAP2", true),
            bt_manage_agent: parse_bool_env("CPRX_BT_MANAGE_AGENT", false),
            bt_manage_discoverable: parse_bool_env("CPRX_BT_MANAGE_DISCOVERABLE", false),
            bench_gps,
            verbose: parse_bool_env("CPRX_VERBOSE", false),
            sim_mode: false,
            sim_script: None,
            sim_auto_attach: false,
            start_audio_output_unready: parse_bool_env("CPRX_START_AUDIO_OUTPUT_UNREADY", false),
            telephony_aec: parse_bool_env("CPRX_TELEPHONY_AEC", true),
            rtsp_port: env_var("CPRX_RTSP_PORT")
                .and_then(|s| s.parse::<u16>().ok())
                .filter(|&p| p > 0)
                .unwrap_or(7000),
            alsa_dev: env_var("CPRX_ALSA_DEV").unwrap_or_else(|| "hw:0,0".into()),
        }
    }

    /// Applies CLI flag overrides on top of `self` (`args` excludes `argv[0]`).
    /// Supports both `--flag value` and `--flag=value` forms; fails closed on unknown flags.
    pub fn apply_cli_args(&mut self, args: &[String]) -> Result<(), String> {
        let mut run_dir_overridden = false;
        let mut control_sock_overridden = env_var("CPRX_CONTROL_SOCK").is_some();
        let mut hid_sock_overridden =
            env_var("CPRX_HID_SOCK").is_some_and(|s| !s.trim().is_empty());
        let mut gps_sock_overridden =
            env_var("CPRX_GPS_SOCK").is_some_and(|s| !s.trim().is_empty());
        let mut vpu_sock_overridden = env_var("CPRX_VPU_SOCK").is_some();
        let mut homekit_overridden = false;
        let mut mfi_cert_cache_overridden = env_var("CPRX_MFI_CERT_CACHE").is_some();
        let mut dims_overridden = false;
        let explicit_soft_home = env_var("CPRX_SOFT_HOME_XY").is_some();

        let mut i = 0usize;
        while i < args.len() {
            let arg = args[i].as_str();
            let (flag, inline_val) = match arg.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (arg, None),
            };
            let next_val =
                |idx: &mut usize, inline: Option<&str>, name: &str| -> Result<String, String> {
                    if let Some(v) = inline {
                        if v.is_empty() {
                            return Err(format!("missing value for {name}"));
                        }
                        return Ok(v.to_string());
                    }
                    *idx += 1;
                    args.get(*idx)
                        .cloned()
                        .filter(|s| !s.is_empty())
                        .ok_or_else(|| format!("missing value for {name}"))
                };

            match flag {
                "-h" | "--help" | "-V" | "--version" | "--self-test" | "--self-test-neon"
                | "--self-test-mfi" => {}
                "--run-dir" => {
                    let v = next_val(&mut i, inline_val, "--run-dir")?;
                    self.run_dir = PathBuf::from(v);
                    run_dir_overridden = true;
                }
                "--control-sock" => {
                    let v = next_val(&mut i, inline_val, "--control-sock")?;
                    self.control_sock = PathBuf::from(v);
                    control_sock_overridden = true;
                }
                "--hid-sock" => {
                    let v = next_val(&mut i, inline_val, "--hid-sock")?;
                    self.hid_sock = PathBuf::from(v);
                    hid_sock_overridden = true;
                }
                "--gps-sock" => {
                    let v = next_val(&mut i, inline_val, "--gps-sock")?;
                    self.gps_sock = PathBuf::from(v);
                    gps_sock_overridden = true;
                }
                "--vpu-sock" => {
                    let v = next_val(&mut i, inline_val, "--vpu-sock")?;
                    self.vpu_stream_sock = PathBuf::from(v);
                    vpu_sock_overridden = true;
                }
                "--bt-coex-path" => {
                    let v = next_val(&mut i, inline_val, "--bt-coex-path")?;
                    self.bt_coex_mode = BtCoexMode::parse(&v);
                }
                "--width" => {
                    let v = next_val(&mut i, inline_val, "--width")?;
                    self.display_width = parse_dimension(&v, MIN_WIDTH, MAX_WIDTH, "--width")?;
                    dims_overridden = true;
                }
                "--height" => {
                    let v = next_val(&mut i, inline_val, "--height")?;
                    self.display_height = parse_dimension(&v, MIN_HEIGHT, MAX_HEIGHT, "--height")?;
                    dims_overridden = true;
                }
                "--bose-split" => {
                    self.bose_nav_split =
                        inline_val.map(|v| parse_bool_str(v, true)).unwrap_or(true);
                }
                "--no-bose-split" => {
                    self.bose_nav_split = false;
                }
                "--advertise-aac-lc" => {
                    self.advertise_aac_lc =
                        inline_val.map(|v| parse_bool_str(v, true)).unwrap_or(true);
                }
                "--no-advertise-aac-lc" => {
                    self.advertise_aac_lc = false;
                }
                "--iface" => {
                    self.iface = next_val(&mut i, inline_val, "--iface")?;
                }
                "--hci" => {
                    self.hci = next_val(&mut i, inline_val, "--hci")?;
                }
                "--ssid" => {
                    self.ssid = next_val(&mut i, inline_val, "--ssid")?;
                }
                "--channel" => {
                    let v = next_val(&mut i, inline_val, "--channel")?;
                    let ch = v
                        .trim()
                        .parse::<u8>()
                        .ok()
                        .filter(|&c| (1..=14).contains(&c))
                        .ok_or_else(|| format!("invalid --channel '{v}' (expected 1..=14)"))?;
                    self.channel = ch;
                }
                "--name" => {
                    self.bt_alias = next_val(&mut i, inline_val, "--name")?;
                }
                "--alsa-dev" => {
                    self.alsa_dev = next_val(&mut i, inline_val, "--alsa-dev")?;
                }
                "--rtsp-port" => {
                    let v = next_val(&mut i, inline_val, "--rtsp-port")?;
                    let port = v
                        .parse::<u16>()
                        .ok()
                        .filter(|&p| p > 0)
                        .ok_or_else(|| format!("invalid --rtsp-port '{v}'"))?;
                    self.rtsp_port = port;
                }
                "--mfi-bus" => {
                    self.mfi_bus = next_val(&mut i, inline_val, "--mfi-bus")?;
                }
                "--homekit" => {
                    self.homekit_path = PathBuf::from(next_val(&mut i, inline_val, "--homekit")?);
                    homekit_overridden = true;
                }
                "--bt-cache" => {
                    self.bt_cache_path = PathBuf::from(next_val(&mut i, inline_val, "--bt-cache")?);
                }
                "--bt-lib-dir" => {
                    self.bt_lib_dir = PathBuf::from(next_val(&mut i, inline_val, "--bt-lib-dir")?);
                }
                "--mfi-cert-cache" => {
                    let v = next_val(&mut i, inline_val, "--mfi-cert-cache")?;
                    self.mfi_cert_cache = if v.trim().eq_ignore_ascii_case("none")
                        || v.trim().eq_ignore_ascii_case("off")
                    {
                        None
                    } else {
                        Some(PathBuf::from(v))
                    };
                    mfi_cert_cache_overridden = true;
                }
                "--oem-icon-dir" => {
                    self.oem_icon_dir =
                        PathBuf::from(next_val(&mut i, inline_val, "--oem-icon-dir")?);
                }
                "--oem-icon-label" => {
                    self.oem_icon_label = next_val(&mut i, inline_val, "--oem-icon-label")?;
                }
                "--verbose" | "-v" => {
                    self.verbose = true;
                }
                "--sim" => {
                    self.sim_mode = inline_val.map(|v| parse_bool_str(v, true)).unwrap_or(true);
                }
                "--sim-script" => {
                    self.sim_script =
                        Some(PathBuf::from(next_val(&mut i, inline_val, "--sim-script")?));
                }
                "--sim-auto-attach" => {
                    self.sim_auto_attach =
                        inline_val.map(|v| parse_bool_str(v, true)).unwrap_or(true);
                }
                "--start-audio-output-unready" => {
                    self.start_audio_output_unready =
                        inline_val.map(|v| parse_bool_str(v, true)).unwrap_or(true);
                }
                "--telephony-aec" => {
                    let v = next_val(&mut i, inline_val, "--telephony-aec")?;
                    self.telephony_aec = parse_strict_on_off(&v, "--telephony-aec")?;
                }
                "--no-telephony-aec" => {
                    self.telephony_aec = false;
                }
                other => {
                    return Err(format!("unknown option '{other}' (try --help)"));
                }
            }
            i += 1;
        }

        if run_dir_overridden {
            if !control_sock_overridden {
                self.control_sock = self.run_dir.join("control.sock");
            }
            if !hid_sock_overridden {
                self.hid_sock = self.run_dir.join("hid.sock");
            }
            if !gps_sock_overridden {
                self.gps_sock = self.run_dir.join("gps.sock");
            }
            if !vpu_sock_overridden {
                self.vpu_stream_sock = self.run_dir.join("vpu-stream.sock");
            }
        }
        if homekit_overridden && !mfi_cert_cache_overridden {
            self.mfi_cert_cache = Some(default_mfi_cert_cache_path(&self.homekit_path));
        }
        if dims_overridden && !explicit_soft_home {
            self.soft_home_xy = default_soft_home_xy(
                self.display_width,
                self.display_height,
                self.right_hand_drive,
            );
        } else {
            self.soft_home_xy = (
                self.soft_home_xy.0.min(self.display_width),
                self.soft_home_xy.1.min(self.display_height),
            );
        }

        if !self.sim_mode && (self.sim_script.is_some() || self.sim_auto_attach) {
            return Err("--sim-script and --sim-auto-attach require --sim".into());
        }

        Ok(())
    }

    pub fn from_env_and_args(args: &[String]) -> Result<Self, String> {
        let mut cfg = Self::from_env();
        cfg.apply_cli_args(args)?;
        Ok(cfg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bench_gps_is_strictly_fail_closed() {
        assert!(bench_gps_enabled_from(Some("1")));
        assert!(!bench_gps_enabled_from(None));
        assert!(!bench_gps_enabled_from(Some("")));
        assert!(!bench_gps_enabled_from(Some("0")));
        assert!(!bench_gps_enabled_from(Some("true")));
        assert!(!bench_gps_enabled_from(Some("yes")));
    }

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
    fn parse_mfi_sap_bit26_defaults_true_and_clears_on_false_or_zero() {
        assert!(parse_mfi_sap_bit26(None));
        assert!(parse_mfi_sap_bit26(Some("")));
        assert!(parse_mfi_sap_bit26(Some("1")));
        assert!(parse_mfi_sap_bit26(Some("true")));
        assert!(parse_mfi_sap_bit26(Some("TRUE")));
        assert!(parse_mfi_sap_bit26(Some("bogus")));
        assert!(!parse_mfi_sap_bit26(Some("0")));
        assert!(!parse_mfi_sap_bit26(Some("false")));
        assert!(!parse_mfi_sap_bit26(Some("FALSE")));
        assert!(!parse_mfi_sap_bit26(Some(" off ")));
        assert!(EnvConfig::from_env().mfi_sap_bit26);
    }

    #[test]
    fn cli_flags_configure_sidecar_sockets_coex_geometry_and_bose() {
        let mut cfg = EnvConfig::from_env();
        assert_eq!(cfg.run_dir, PathBuf::from("/run/cprxd"));
        assert_eq!(cfg.control_sock, PathBuf::from("/run/cprxd/control.sock"));
        assert_eq!(cfg.hid_sock, PathBuf::from("/run/cprxd/hid.sock"));
        assert_eq!(cfg.gps_sock, PathBuf::from("/run/cprxd/gps.sock"));
        assert!(!cfg.bose_nav_split);
        assert!(cfg.advertise_aac_lc);
        assert!(!cfg.touch_resample);
        assert_eq!(cfg.bt_coex_mode, BtCoexMode::Auto);
        assert_eq!((cfg.display_width, cfg.display_height), (800, 480));
        assert_eq!(cfg.display_features, 10);

        let args: Vec<String> = [
            "--run-dir",
            "/tmp/test-cprxd",
            "--vpu-sock=/run/mzd/vpu-stream.sock",
            "--bt-coex-path=none",
            "--width",
            "1280",
            "--height=720",
            "--channel=11",
            "--bose-split",
            "--advertise-aac-lc",
        ]
        .iter()
        .map(|s| s.to_string())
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
            PathBuf::from("/run/mzd/vpu-stream.sock")
        );
        assert_eq!(cfg.bt_coex_mode, BtCoexMode::None);
        assert_eq!((cfg.display_width, cfg.display_height), (1280, 720));
        assert_eq!(cfg.channel, 11);
        assert!(cfg.bose_nav_split);
        assert!(cfg.advertise_aac_lc);

        cfg.apply_cli_args(&["--no-advertise-aac-lc".into()])
            .unwrap();
        assert!(!cfg.advertise_aac_lc);
        cfg.apply_cli_args(&["--advertise-aac-lc=1".into()])
            .unwrap();
        assert!(cfg.advertise_aac_lc);
        cfg.apply_cli_args(&["--advertise-aac-lc=0".into()])
            .unwrap();
        assert!(!cfg.advertise_aac_lc);
        cfg.apply_cli_args(&["--gps-sock=/tmp/custom-gps.sock".into()])
            .unwrap();
        assert_eq!(cfg.gps_sock, PathBuf::from("/tmp/custom-gps.sock"));

        // Explicit sysfs path and fail-closed unknown/legacy/out-of-range checks
        assert_eq!(
            BtCoexMode::parse("/sys/bus/platform/devices/wl12xx/bt_coex_state"),
            BtCoexMode::Explicit(PathBuf::from(
                "/sys/bus/platform/devices/wl12xx/bt_coex_state"
            ))
        );
        assert!(
            cfg.apply_cli_args(&["--width".into(), "100".into()])
                .is_err()
        );
        assert!(
            cfg.apply_cli_args(&["--channel".into(), "0".into()])
                .is_err()
        );
        assert!(
            cfg.apply_cli_args(&["--channel".into(), "15".into()])
                .is_err()
        );
        assert!(cfg.apply_cli_args(&["--debug-udp".into()]).is_err());
        assert!(
            cfg.apply_cli_args(&["--decoder".into(), "/bin/true".into()])
                .is_err()
        );
        assert!(cfg.apply_cli_args(&["--bogus-flag".into()]).is_err());

        // Wave 13 CLI flags: --bt-lib-dir, --mfi-cert-cache, and --homekit sibling derivation
        let mut cfg2 = EnvConfig::from_env();
        cfg2.apply_cli_args(&[
            "--homekit".into(),
            "/persist/carplay/homekit.bin".into(),
            "--bt-lib-dir".into(),
            "/persist/bluetooth".into(),
        ])
        .unwrap();
        assert_eq!(cfg2.bt_lib_dir, PathBuf::from("/persist/bluetooth"));
        assert_eq!(
            cfg2.mfi_cert_cache,
            Some(PathBuf::from("/persist/carplay/mfi-cert.bin"))
        );
        cfg2.apply_cli_args(&["--mfi-cert-cache=none".into()])
            .unwrap();
        assert_eq!(cfg2.mfi_cert_cache, None);
        cfg2.apply_cli_args(&["--mfi-cert-cache".into(), "/tmp/custom-mfi.bin".into()])
            .unwrap();
        assert_eq!(
            cfg2.mfi_cert_cache,
            Some(PathBuf::from("/tmp/custom-mfi.bin"))
        );
        // Verify mfi_sap_bit26 remains default true (iOS 15.8.8 requires Bit 26!)
        // and ev_stop_wait defaults to false (bounded pipelined POST /command).
        assert!(cfg2.mfi_sap_bit26);
        assert!(!cfg2.ev_stop_wait);
        assert!(!cfg2.sim_mode);
        assert_eq!(cfg2.sim_script, None);
        assert!(!cfg2.sim_auto_attach);

        // Simulator CLI flags: valid with --sim, fail-closed without --sim
        let mut cfg_sim = EnvConfig::from_env();
        assert!(
            cfg_sim
                .apply_cli_args(&["--sim-script".into(), "/tmp/demo.sim".into()])
                .is_err()
        );
        let mut cfg_sim2 = EnvConfig::from_env();
        assert!(
            cfg_sim2
                .apply_cli_args(&["--sim-auto-attach".into()])
                .is_err()
        );

        let mut cfg_sim3 = EnvConfig::from_env();
        cfg_sim3
            .apply_cli_args(&[
                "--sim".into(),
                "--run-dir".into(),
                "/tmp/cprxd-sim-test".into(),
                "--sim-script=/tmp/demo.sim".into(),
                "--sim-auto-attach".into(),
            ])
            .unwrap();
        assert!(cfg_sim3.sim_mode);
        assert_eq!(cfg_sim3.sim_script, Some(PathBuf::from("/tmp/demo.sim")));
        assert!(cfg_sim3.sim_auto_attach);
        assert_eq!(
            cfg_sim3.control_sock,
            PathBuf::from("/tmp/cprxd-sim-test/control.sock")
        );
        assert_eq!(
            cfg_sim3.hid_sock,
            PathBuf::from("/tmp/cprxd-sim-test/hid.sock")
        );

        // Pre-ACC audio-output-unready and telephony AEC flags
        let mut cfg_call = EnvConfig::from_env();
        assert!(!cfg_call.start_audio_output_unready);
        assert!(cfg_call.telephony_aec);
        cfg_call
            .apply_cli_args(&[
                "--start-audio-output-unready".into(),
                "--telephony-aec".into(),
                "off".into(),
            ])
            .unwrap();
        assert!(cfg_call.start_audio_output_unready);
        assert!(!cfg_call.telephony_aec);
        cfg_call
            .apply_cli_args(&["--telephony-aec=on".into()])
            .unwrap();
        assert!(cfg_call.telephony_aec);
        cfg_call
            .apply_cli_args(&["--no-telephony-aec".into()])
            .unwrap();
        assert!(!cfg_call.telephony_aec);
        assert!(
            cfg_call
                .apply_cli_args(&["--telephony-aec".into(), "maybe".into()])
                .is_err()
        );
    }
}
