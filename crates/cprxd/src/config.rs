// SPDX-License-Identifier: GPL-3.0-or-later
//! Complete runtime environment configuration (`docs/GREENLIGHT_IPC_ABI.md` §7).
//!
//! Redacts `gl_pass` in `Debug` and fails closed on `GREENLIGHT_BENCH_GPS` (only exact `"1"`
//! enables bench mock GNSS).

use std::env;
use std::fmt;
use std::path::PathBuf;
use zeroize::{Zeroize, ZeroizeOnDrop};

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

#[derive(Clone)]
pub struct EnvConfig {
    pub primary_input: PrimaryInput,
    pub iface: String,
    pub ssid: String,
    pub pass: SecretString,
    pub decoder: PathBuf,
    pub oem_icon_dir: PathBuf,
    pub oem_icon_label: String,
    pub continuity_sock: PathBuf,
    pub continuity_cmd_udp: String,
    pub continuity_evt_udp: String,
    pub vpu_stream_sock: PathBuf,
    pub homekit_path: PathBuf,
    pub bt_cache_path: PathBuf,
    pub hci: String,
    pub bt_mac: Option<String>,
    pub bt_alias: String,
    pub bssid: Option<String>,
    pub channel: u8,
    pub mfi_bus: String,
    pub oem_return_take_screen: bool,
    pub ev_ac_vo: bool,
    pub ev_stop_wait: bool,
    pub touch_resample: bool,
    pub touch_rs_latency_us: u64,
    pub touch_rs_max_pred_us: u64,
    pub touch_rs_phase_us: u64,
    pub touch_coalesce: bool,
    pub screen_rcvbuf: u32,
    pub mic_tx_sndbuf: u32,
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
    pub rtsp_port: u16,
    pub alsa_dev: String,
}

impl fmt::Debug for EnvConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EnvConfig")
            .field("primary_input", &self.primary_input)
            .field("iface", &self.iface)
            .field("ssid", &self.ssid)
            .field("pass", &"[REDACTED]")
            .field("decoder", &self.decoder)
            .field("oem_icon_dir", &self.oem_icon_dir)
            .field("continuity_sock", &self.continuity_sock)
            .field("vpu_stream_sock", &self.vpu_stream_sock)
            .field("homekit_path", &self.homekit_path)
            .field("bt_cache_path", &self.bt_cache_path)
            .field("bt_alias", &self.bt_alias)
            .field("channel", &self.channel)
            .field("mfi_bus", &self.mfi_bus)
            .field("oem_return_take_screen", &self.oem_return_take_screen)
            .field("ev_ac_vo", &self.ev_ac_vo)
            .field("touch_resample", &self.touch_resample)
            .field("bose_nav_split", &self.bose_nav_split)
            .field("bt_manage_agent", &self.bt_manage_agent)
            .field("bt_manage_discoverable", &self.bt_manage_discoverable)
            .field("bench_gps", &self.bench_gps)
            .field("verbose", &self.verbose)
            .finish()
    }
}

fn parse_bool_env(name: &str, default: bool) -> bool {
    match env::var(name).ok().as_deref() {
        Some("1") | Some("true") | Some("TRUE") | Some("yes") | Some("on") => true,
        Some("0") | Some("false") | Some("FALSE") | Some("no") | Some("off") => false,
        _ => default,
    }
}

/// Fail-closed GNSS bench opt-in: ONLY exact `"1"` returns `true`.
pub fn bench_gps_enabled_from(val: Option<&str>) -> bool {
    val == Some("1")
}

impl EnvConfig {
    pub fn from_env() -> Self {
        let primary_input = match env::var("GL_PRIMARY_INPUT").ok().as_deref() {
            Some("touch") => PrimaryInput::TouchScreen,
            Some("touchpad") => PrimaryInput::Touchpad,
            _ => PrimaryInput::Knob,
        };
        let knob_mode = match env::var("GL_KNOB_MODE").ok().as_deref() {
            Some("apple_dial") => KnobMode::AppleDial,
            _ => KnobMode::Full,
        };
        let ac_home_mode = match env::var("GL_AC_HOME_MODE").ok().as_deref() {
            Some("consumer") => AcHomeMode::Consumer,
            Some("menu") => AcHomeMode::Menu,
            Some("request_ui") => AcHomeMode::RequestUi,
            Some("knob") => AcHomeMode::Knob,
            _ => AcHomeMode::SoftHome,
        };
        let right_hand_drive = parse_bool_env("GL_RIGHT_HAND_DRIVE", false);
        let default_home_xy = if right_hand_drive { (758, 440) } else { (42, 440) };
        let soft_home_xy = env::var("GL_SOFT_HOME_XY")
            .ok()
            .and_then(|s| {
                let (xs, ys) = s.split_once(',')?;
                let x = xs.trim().parse::<u16>().ok()?.min(800);
                let y = ys.trim().parse::<u16>().ok()?.min(480);
                Some((x, y))
            })
            .unwrap_or(default_home_xy);
        let channel = env::var("GL_CHANNEL")
            .ok()
            .and_then(|s| s.parse::<u8>().ok())
            .filter(|&c| (1..=14).contains(&c))
            .unwrap_or(6);
        let max_fps = env::var("GL_MAX_FPS")
            .ok()
            .and_then(|s| s.parse::<u8>().ok())
            .filter(|&f| f == 30 || f == 60)
            .unwrap_or(60);

        Self {
            primary_input,
            iface: env::var("GL_IFACE").unwrap_or_else(|_| "wlan0".into()),
            ssid: env::var("GL_SSID").unwrap_or_else(|_| "Greenlight-CarPlay".into()),
            pass: SecretString::new(env::var("GL_PASS").unwrap_or_default()),
            decoder: PathBuf::from(
                env::var("GL_DECODER").unwrap_or_else(|_| "/usr/bin/greenlight-vpu".into()),
            ),
            oem_icon_dir: PathBuf::from(
                env::var("GL_OEM_ICON_DIR")
                    .unwrap_or_else(|_| "/usr/share/greenlight/assets".into()),
            ),
            oem_icon_label: env::var("GL_OEM_ICON_LABEL").unwrap_or_else(|_| "Mazda".into()),
            continuity_sock: PathBuf::from(
                env::var("GL_CONTINUITY_SOCK")
                    .unwrap_or_else(|_| "/run/greenlight/carplay-continuity.sock".into()),
            ),
            continuity_cmd_udp: env::var("GL_CONTINUITY_CMD_UDP")
                .unwrap_or_else(|_| "127.0.0.1:49877".into()),
            continuity_evt_udp: env::var("GL_CONTINUITY_EVT_UDP")
                .unwrap_or_else(|_| "127.0.0.1:49878".into()),
            vpu_stream_sock: PathBuf::from(
                env::var("GL_VPU_STREAM_SOCK")
                    .unwrap_or_else(|_| "/run/greenlight/vpu-stream.sock".into()),
            ),
            homekit_path: PathBuf::from(
                env::var("GL_HOMEKIT")
                    .unwrap_or_else(|_| "/var/lib/greenlight/carplay/homekit.bin".into()),
            ),
            bt_cache_path: PathBuf::from(
                env::var("GL_BT_CACHE")
                    .unwrap_or_else(|_| "/var/lib/greenlight/carplay/bt-last.txt".into()),
            ),
            hci: env::var("GL_HCI").unwrap_or_else(|_| "hci0".into()),
            bt_mac: env::var("GL_BT_MAC").ok().filter(|s| !s.trim().is_empty()),
            bt_alias: env::var("GL_BT_ALIAS").unwrap_or_else(|_| "Greenlight".into()),
            bssid: env::var("GL_BSSID").ok().filter(|s| !s.trim().is_empty()),
            channel,
            mfi_bus: env::var("GL_MFI_BUS").unwrap_or_else(|_| "/dev/i2c-2".into()),
            oem_return_take_screen: parse_bool_env("GL_OEM_RETURN_TAKE_SCREEN", false),
            ev_ac_vo: parse_bool_env("GL_EV_AC_VO", true),
            ev_stop_wait: parse_bool_env("GL_EV_STOP_WAIT", true),
            touch_resample: parse_bool_env("GL_TOUCH_RESAMPLE", true),
            touch_rs_latency_us: env::var("GL_TOUCH_RS_LATENCY_US")
                .ok()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(10_000)
                .min(25_000),
            touch_rs_max_pred_us: env::var("GL_TOUCH_RS_MAX_PRED_US")
                .ok()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(8_000)
                .min(15_000),
            touch_rs_phase_us: env::var("GL_TOUCH_RS_PHASE_US")
                .ok()
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0)
                .min(16_666),
            touch_coalesce: parse_bool_env("GL_TOUCH_COALESCE", true),
            screen_rcvbuf: env::var("GL_SCREEN_RCVBUF")
                .ok()
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0),
            mic_tx_sndbuf: env::var("GL_MIC_TX_SNDBUF")
                .ok()
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(32_768),
            bose_nav_split: parse_bool_env("GL_BOSE_NAV_SPLIT", true),
            max_fps,
            hid_mt: parse_bool_env("GL_HID_MT", true),
            knob_mode,
            ac_home_mode,
            soft_home_xy,
            right_hand_drive,
            wifi_iap2: parse_bool_env("GL_WIFI_IAP2", true),
            iap2_route_guidance: parse_bool_env("GL_IAP2_ROUTE_GUIDANCE", true),
            iap2_call_state: parse_bool_env("GL_IAP2_CALL_STATE", true),
            bt_disable_on_iap2: parse_bool_env("GL_BT_DISABLE_ON_IAP2", true),
            bt_manage_agent: parse_bool_env("GL_BT_MANAGE_AGENT", false),
            bt_manage_discoverable: parse_bool_env("GL_BT_MANAGE_DISCOVERABLE", false),
            bench_gps: bench_gps_enabled_from(env::var("GREENLIGHT_BENCH_GPS").ok().as_deref()),
            verbose: parse_bool_env("GL_VERBOSE", false),
            rtsp_port: env::var("GL_RTSP_PORT")
                .ok()
                .and_then(|s| s.parse::<u16>().ok())
                .filter(|&p| p > 0)
                .unwrap_or(7000),
            alsa_dev: env::var("GL_ALSA_DEV").unwrap_or_else(|_| "hw:0,0".into()),
        }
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
}
