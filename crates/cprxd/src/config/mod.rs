// SPDX-License-Identifier: GPL-3.0-or-later
//! Complete CLI and `CPRX_*` environment runtime configuration (`docs/IPC_V1.md` §7).
//!
//! Priority order (highest first):
//! 1. CLI flags (`--run-dir`, `--control-sock`, `--hid-sock`, `--gps-sock`, `--vpu-sock`,
//!    `--width`, `--height`, `--nav-split`, ...)
//! 2. `CPRX_*` environment variables
//! 3. Head-unit-agnostic Linux defaults (`/run/cprxd/{control,hid,gps}.sock`, `800x480`)
//!
//! Redacts Wi-Fi passphrase in `Debug`.

mod cli;
#[cfg(test)]
mod tests;

use crate::cprx_err;
use cprx_rtsp::events::{EVENT_PIPELINE_MAX_INFLIGHT, EVENT_TOUCH_DRAG_DEFAULT_INFLIGHT};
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
pub const MIN_PHYSICAL_MM: u16 = 50;
pub const MAX_PHYSICAL_MM: u16 = 600;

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

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\"[REDACTED]\"")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrimaryInput {
    TouchScreen = 1,
    Touchpad = 2,
    Knob = 3,
}

#[derive(Debug, Clone)]
pub struct DisplayConfig {
    pub width: u16,
    pub height: u16,
    pub width_mm: Option<u16>,
    pub height_mm: Option<u16>,
    pub features: u32,
    pub max_fps: u8,
    pub primary_input: PrimaryInput,
    pub soft_home_xy: (u16, u16),
    pub screen_rcvbuf: u32,
    pub hid_mt: bool,
    pub touch_coalesce: bool,
    pub touch_drag_inflight: usize,
    pub right_hand_drive: bool,
}

impl DisplayConfig {
    fn from_env() -> Self {
        let width = env_var("CPRX_WIDTH")
            .and_then(|s| parse_dimension(&s, MIN_WIDTH, MAX_WIDTH, "CPRX_WIDTH").ok())
            .unwrap_or(DEFAULT_WIDTH);
        let height = env_var("CPRX_HEIGHT")
            .and_then(|s| parse_dimension(&s, MIN_HEIGHT, MAX_HEIGHT, "CPRX_HEIGHT").ok())
            .unwrap_or(DEFAULT_HEIGHT);
        let width_mm = env_var("CPRX_WIDTH_MM").and_then(|s| {
            parse_dimension(&s, MIN_PHYSICAL_MM, MAX_PHYSICAL_MM, "CPRX_WIDTH_MM")
                .inspect_err(|e| cprx_err!("CONFIG_ENV_IGNORED: {e}"))
                .ok()
        });
        let height_mm = env_var("CPRX_HEIGHT_MM").and_then(|s| {
            parse_dimension(&s, MIN_PHYSICAL_MM, MAX_PHYSICAL_MM, "CPRX_HEIGHT_MM")
                .inspect_err(|e| cprx_err!("CONFIG_ENV_IGNORED: {e}"))
                .ok()
        });
        let features = env_var("CPRX_DISPLAY_FEATURES")
            .and_then(|s| parse_display_features(&s))
            .unwrap_or(DISPLAY_FEATURES_DEFAULT);
        let primary_input = match env_var("CPRX_PRIMARY_INPUT").as_deref() {
            Some("touch") => PrimaryInput::TouchScreen,
            Some("touchpad") => PrimaryInput::Touchpad,
            _ => PrimaryInput::Knob,
        };
        let right_hand_drive = parse_bool_env("CPRX_RIGHT_HAND_DRIVE", false);
        let default_home_xy = default_soft_home_xy(width, height, right_hand_drive);
        let soft_home_xy = env_var("CPRX_SOFT_HOME_XY")
            .and_then(|s| {
                let (xs, ys) = s.split_once(',')?;
                let x = xs.trim().parse::<u16>().ok()?.min(width);
                let y = ys.trim().parse::<u16>().ok()?.min(height);
                Some((x, y))
            })
            .unwrap_or(default_home_xy);
        let max_fps = env_var("CPRX_MAX_FPS")
            .and_then(|s| s.parse::<u8>().ok())
            .filter(|&f| f == 30 || f == 60)
            .unwrap_or(60);
        Self {
            width,
            height,
            width_mm,
            height_mm,
            features,
            max_fps,
            primary_input,
            soft_home_xy,
            screen_rcvbuf: env_var("CPRX_SCREEN_RCVBUF")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0),
            hid_mt: parse_bool_env("CPRX_HID_MT", true),
            touch_coalesce: parse_bool_env("CPRX_TOUCH_COALESCE", true),
            touch_drag_inflight: env_var("CPRX_TOUCH_DRAG_INFLIGHT")
                .and_then(|s| parse_touch_drag_inflight(&s))
                .unwrap_or(EVENT_TOUCH_DRAG_DEFAULT_INFLIGHT),
            right_hand_drive,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AudioConfig {
    pub alsa_dev: String,
    pub mic_tx_sndbuf: u32,
    pub nav_split: bool,
    pub start_audio_output_unready: bool,
    pub telephony_aec: bool,
}

impl AudioConfig {
    fn from_env() -> Self {
        Self {
            alsa_dev: env_var("CPRX_ALSA_DEV").unwrap_or_else(|| "hw:0,0".into()),
            mic_tx_sndbuf: env_var("CPRX_MIC_TX_SNDBUF")
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(32_768),
            nav_split: parse_bool_env("CPRX_NAV_SPLIT", false),
            start_audio_output_unready: parse_bool_env("CPRX_START_AUDIO_OUTPUT_UNREADY", false),
            telephony_aec: parse_bool_env("CPRX_TELEPHONY_AEC", true),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Iap2Config {
    pub wifi_iap2: bool,
    pub route_guidance: bool,
    pub call_state: bool,
}

impl Iap2Config {
    fn from_env() -> Self {
        Self {
            wifi_iap2: parse_bool_env("CPRX_WIFI_IAP2", true),
            route_guidance: parse_bool_env("CPRX_IAP2_ROUTE_GUIDANCE", true),
            call_state: parse_bool_env("CPRX_IAP2_CALL_STATE", true),
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SessionOptions {
    pub oem_return_take_screen: bool,
    pub ev_ac_vo: bool,
    pub bt_disable_on_iap2: bool,
}

impl SessionOptions {
    fn from_env() -> Self {
        Self {
            oem_return_take_screen: parse_bool_env("CPRX_OEM_RETURN_TAKE_SCREEN", false),
            ev_ac_vo: parse_bool_env("CPRX_EV_AC_VO", false),
            bt_disable_on_iap2: parse_bool_env("CPRX_BT_DISABLE_ON_IAP2", true),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct SimConfig {
    pub enabled: bool,
    pub script: Option<PathBuf>,
    pub auto_attach: bool,
}

#[derive(Debug, Clone)]
pub struct EnvConfig {
    pub run_dir: PathBuf,
    pub control_sock: PathBuf,
    pub hid_sock: PathBuf,
    pub gps_sock: PathBuf,
    pub vpu_stream_sock: PathBuf,
    pub display: DisplayConfig,
    pub audio: AudioConfig,
    pub iap2: Iap2Config,
    pub options: SessionOptions,
    pub sim: SimConfig,
    pub iface: String,
    pub ssid: String,
    pub pass: SecretString,
    pub oem_icon_dir: PathBuf,
    pub oem_icon_label: String,
    pub homekit_path: PathBuf,
    pub bt_lib_dir: PathBuf,
    pub hci: String,
    pub bt_mac: Option<String>,
    pub bt_alias: String,
    pub bssid: Option<String>,
    pub channel: u8,
    pub mfi_bus: String,
    pub mfi_reset_gpio: Option<u32>,
    pub timesync_cfg: TimeSyncConfig,
    pub verbose: bool,
    pub rtsp_port: u16,
}

pub(super) fn env_var(name: &str) -> Option<String> {
    env::var(name).ok().filter(|s| !s.is_empty())
}

pub(super) fn parse_bool_str(val: &str, default: bool) -> bool {
    match val.trim() {
        "1" | "true" | "TRUE" | "yes" | "on" => true,
        "0" | "false" | "FALSE" | "no" | "off" => false,
        _ => default,
    }
}

fn parse_bool_env(name: &str, default: bool) -> bool {
    env_var(name)
        .map(|v| parse_bool_str(&v, default))
        .unwrap_or(default)
}

pub(super) fn parse_optional_gpio(raw: &str, name: &str) -> Result<Option<u32>, String> {
    let s = raw.trim();
    if s.eq_ignore_ascii_case("none") || s.eq_ignore_ascii_case("off") {
        return Ok(None);
    }
    s.parse::<u32>()
        .map(Some)
        .map_err(|_| format!("invalid {name} '{raw}' (expected GPIO number or 'none')"))
}

pub(super) fn default_soft_home_xy(width: u16, height: u16, right_hand_drive: bool) -> (u16, u16) {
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

pub(super) fn parse_dimension(raw: &str, min: u16, max: u16, name: &str) -> Result<u16, String> {
    let v = raw
        .trim()
        .parse::<u16>()
        .map_err(|_| format!("invalid {name} '{raw}' (expected {min}..={max})"))?;
    if !(min..=max).contains(&v) {
        return Err(format!("{name} {v} out of range ({min}..={max})"));
    }
    Ok(v)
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

/// Parses `CPRX_TOUCH_DRAG_INFLIGHT` (clamped `1..=EVENT_PIPELINE_MAX_INFLIGHT`).
pub fn parse_touch_drag_inflight(raw: &str) -> Option<usize> {
    raw.trim()
        .parse::<usize>()
        .ok()
        .map(|v| v.clamp(1, EVENT_PIPELINE_MAX_INFLIGHT))
}

fn timesync_from_env() -> TimeSyncConfig {
    let def = TimeSyncConfig::default();
    TimeSyncConfig {
        startup_interval_ms: env_var("CPRX_TIMESYNC_STARTUP_MS")
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(def.startup_interval_ms),
        boost_interval_ms: env_var("CPRX_TIMESYNC_BOOST_MS")
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(def.boost_interval_ms),
        active_screen_interval_ms: env_var("CPRX_TIMESYNC_SCREEN_MS")
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(def.active_screen_interval_ms),
        steady_interval_ms: env_var("CPRX_TIMESYNC_STEADY_MS")
            .and_then(|s| s.parse::<u32>().ok())
            .unwrap_or(def.steady_interval_ms),
        ..def
    }
    .sanitized()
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
        let channel = env_var("CPRX_CHANNEL")
            .and_then(|s| s.parse::<u8>().ok())
            .filter(|&c| (1..=14).contains(&c))
            .unwrap_or(6);
        let homekit_path = PathBuf::from(
            env_var("CPRX_HOMEKIT").unwrap_or_else(|| "/var/lib/cprxd/homekit.bin".into()),
        );
        let mfi_reset_gpio = env_var("CPRX_MFI_RESET_GPIO")
            .and_then(|s| {
                parse_optional_gpio(&s, "CPRX_MFI_RESET_GPIO")
                    .inspect_err(|e| cprx_err!("CONFIG_ENV_IGNORED: {e}"))
                    .ok()
            })
            .flatten();

        Self {
            run_dir,
            control_sock,
            hid_sock,
            gps_sock,
            vpu_stream_sock,
            display: DisplayConfig::from_env(),
            audio: AudioConfig::from_env(),
            iap2: Iap2Config::from_env(),
            options: SessionOptions::from_env(),
            sim: SimConfig::default(),
            iface: env_var("CPRX_IFACE").unwrap_or_else(|| "wlan0".into()),
            ssid: env_var("CPRX_SSID").unwrap_or_else(|| "CarPlay-AP".into()),
            pass: SecretString::new(env_var("CPRX_PASS").unwrap_or_default()),
            oem_icon_dir: PathBuf::from(
                env_var("CPRX_OEM_ICON_DIR").unwrap_or_else(|| "/usr/share/cprxd/assets".into()),
            ),
            oem_icon_label: env_var("CPRX_OEM_ICON_LABEL").unwrap_or_else(|| "Car".into()),
            homekit_path,
            bt_lib_dir: PathBuf::from(
                env_var("CPRX_BT_LIB_DIR").unwrap_or_else(|| "/var/lib/bluetooth".into()),
            ),
            hci: env_var("CPRX_HCI").unwrap_or_else(|| "hci0".into()),
            bt_mac: env_var("CPRX_BT_MAC").filter(|s| !s.trim().is_empty()),
            bt_alias: env_var("CPRX_NAME").unwrap_or_else(|| "CarPlay".into()),
            bssid: env_var("CPRX_BSSID").filter(|s| !s.trim().is_empty()),
            channel,
            mfi_bus: env_var("CPRX_MFI_BUS").unwrap_or_else(|| "/dev/i2c-2".into()),
            mfi_reset_gpio,
            timesync_cfg: timesync_from_env(),
            verbose: parse_bool_env("CPRX_VERBOSE", false),
            rtsp_port: env_var("CPRX_RTSP_PORT")
                .and_then(|s| s.parse::<u16>().ok())
                .filter(|&p| p > 0)
                .unwrap_or(7000),
        }
    }

    pub fn from_env_and_args(args: &[String]) -> Result<Self, String> {
        let mut cfg = Self::from_env();
        cfg.apply_cli_args(args)?;
        Ok(cfg)
    }
}
