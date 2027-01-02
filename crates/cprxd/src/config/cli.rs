// SPDX-License-Identifier: GPL-3.0-or-later
//! CLI argument parser and derived-path resolution for [`EnvConfig`].

use super::{
    EnvConfig, MAX_HEIGHT, MAX_PHYSICAL_MM, MAX_WIDTH, MIN_HEIGHT, MIN_PHYSICAL_MM, MIN_WIDTH,
    default_soft_home_xy, env_var, parse_bool_str, parse_dimension, parse_optional_gpio,
};
use std::path::PathBuf;

fn parse_strict_on_off(raw: &str, flag: &str) -> Result<bool, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(format!("invalid {flag} '{raw}' (expected on|off)")),
    }
}

struct CliCursor<'a> {
    args: &'a [String],
    idx: usize,
}

impl<'a> CliCursor<'a> {
    fn new(args: &'a [String]) -> Self {
        Self { args, idx: 0 }
    }

    fn current_flag(&self) -> Option<(&'a str, Option<&'a str>)> {
        let arg = self.args.get(self.idx)?.as_str();
        Some(match arg.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (arg, None),
        })
    }

    fn next_val(&mut self, inline: Option<&str>, name: &str) -> Result<String, String> {
        if let Some(v) = inline {
            if v.is_empty() {
                return Err(format!("missing value for {name}"));
            }
            return Ok(v.to_string());
        }
        self.idx += 1;
        self.args
            .get(self.idx)
            .cloned()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| format!("missing value for {name}"))
    }

    fn advance(&mut self) {
        self.idx += 1;
    }
}

#[derive(Default)]
struct CliOverrides {
    sockets: u8,
    dims_overridden: bool,
    explicit_soft_home: bool,
}

impl CliOverrides {
    const RUN_DIR: u8 = 1 << 0;
    const CONTROL_SOCK: u8 = 1 << 1;
    const HID_SOCK: u8 = 1 << 2;
    const GPS_SOCK: u8 = 1 << 3;
    const VPU_SOCK: u8 = 1 << 4;

    fn from_env() -> Self {
        let mut sockets = 0u8;
        if env_var("CPRX_CONTROL_SOCK").is_some() {
            sockets |= Self::CONTROL_SOCK;
        }
        if env_var("CPRX_HID_SOCK").is_some_and(|s| !s.trim().is_empty()) {
            sockets |= Self::HID_SOCK;
        }
        if env_var("CPRX_GPS_SOCK").is_some_and(|s| !s.trim().is_empty()) {
            sockets |= Self::GPS_SOCK;
        }
        if env_var("CPRX_VPU_SOCK").is_some() {
            sockets |= Self::VPU_SOCK;
        }
        Self {
            sockets,
            dims_overridden: false,
            explicit_soft_home: env_var("CPRX_SOFT_HOME_XY").is_some(),
        }
    }
}

impl EnvConfig {
    fn apply_path_flag(
        &mut self,
        flag: &str,
        inline_val: Option<&str>,
        cursor: &mut CliCursor<'_>,
        ov: &mut CliOverrides,
    ) -> Result<bool, String> {
        match flag {
            "--run-dir" => {
                self.run_dir = PathBuf::from(cursor.next_val(inline_val, "--run-dir")?);
                ov.sockets |= CliOverrides::RUN_DIR;
            }
            "--control-sock" => {
                self.control_sock = PathBuf::from(cursor.next_val(inline_val, "--control-sock")?);
                ov.sockets |= CliOverrides::CONTROL_SOCK;
            }
            "--hid-sock" => {
                self.hid_sock = PathBuf::from(cursor.next_val(inline_val, "--hid-sock")?);
                ov.sockets |= CliOverrides::HID_SOCK;
            }
            "--gps-sock" => {
                self.gps_sock = PathBuf::from(cursor.next_val(inline_val, "--gps-sock")?);
                ov.sockets |= CliOverrides::GPS_SOCK;
            }
            "--vpu-sock" => {
                self.vpu_stream_sock = PathBuf::from(cursor.next_val(inline_val, "--vpu-sock")?);
                ov.sockets |= CliOverrides::VPU_SOCK;
            }
            "--bt-coex-path" => {
                // Deprecated compatibility no-op: radio coex is strictly delegated via IPC.
                let _ = cursor.next_val(inline_val, "--bt-coex-path")?;
            }
            "--mfi-bus" => {
                self.mfi_bus = cursor.next_val(inline_val, "--mfi-bus")?;
            }
            "--mfi-reset-gpio" => {
                let v = cursor.next_val(inline_val, "--mfi-reset-gpio")?;
                self.mfi_reset_gpio = parse_optional_gpio(&v, "--mfi-reset-gpio")?;
            }
            "--homekit" => {
                self.homekit_path = PathBuf::from(cursor.next_val(inline_val, "--homekit")?);
            }
            "--bt-lib-dir" => {
                self.bt_lib_dir = PathBuf::from(cursor.next_val(inline_val, "--bt-lib-dir")?);
            }
            "--oem-icon-dir" => {
                self.oem_icon_dir = PathBuf::from(cursor.next_val(inline_val, "--oem-icon-dir")?);
            }
            "--oem-icon-label" => {
                self.oem_icon_label = cursor.next_val(inline_val, "--oem-icon-label")?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn apply_runtime_flag(
        &mut self,
        flag: &str,
        inline_val: Option<&str>,
        cursor: &mut CliCursor<'_>,
        ov: &mut CliOverrides,
    ) -> Result<bool, String> {
        match flag {
            "-h" | "--help" | "-V" | "--version" | "--self-test" | "--self-test-neon"
            | "--self-test-mfi" => {}
            "--width" => {
                let v = cursor.next_val(inline_val, "--width")?;
                self.display.width = parse_dimension(&v, MIN_WIDTH, MAX_WIDTH, "--width")?;
                ov.dims_overridden = true;
            }
            "--height" => {
                let v = cursor.next_val(inline_val, "--height")?;
                self.display.height = parse_dimension(&v, MIN_HEIGHT, MAX_HEIGHT, "--height")?;
                ov.dims_overridden = true;
            }
            "--width-mm" => {
                let v = cursor.next_val(inline_val, "--width-mm")?;
                self.display.width_mm = Some(parse_dimension(
                    &v,
                    MIN_PHYSICAL_MM,
                    MAX_PHYSICAL_MM,
                    "--width-mm",
                )?);
            }
            "--height-mm" => {
                let v = cursor.next_val(inline_val, "--height-mm")?;
                self.display.height_mm = Some(parse_dimension(
                    &v,
                    MIN_PHYSICAL_MM,
                    MAX_PHYSICAL_MM,
                    "--height-mm",
                )?);
            }
            "--nav-split" => {
                self.audio.nav_split = inline_val.map(|v| parse_bool_str(v, true)).unwrap_or(true);
            }
            "--no-nav-split" => self.audio.nav_split = false,
            "--iface" => self.iface = cursor.next_val(inline_val, "--iface")?,
            "--hci" => self.hci = cursor.next_val(inline_val, "--hci")?,
            "--ssid" => self.ssid = cursor.next_val(inline_val, "--ssid")?,
            "--channel" => {
                let v = cursor.next_val(inline_val, "--channel")?;
                self.channel = v
                    .trim()
                    .parse::<u8>()
                    .ok()
                    .filter(|&c| (1..=14).contains(&c))
                    .ok_or_else(|| format!("invalid --channel '{v}' (expected 1..=14)"))?;
            }
            "--name" => self.bt_alias = cursor.next_val(inline_val, "--name")?,
            "--alsa-dev" => self.audio.alsa_dev = cursor.next_val(inline_val, "--alsa-dev")?,
            "--rtsp-port" => {
                let v = cursor.next_val(inline_val, "--rtsp-port")?;
                self.rtsp_port = v
                    .parse::<u16>()
                    .ok()
                    .filter(|&p| p > 0)
                    .ok_or_else(|| format!("invalid --rtsp-port '{v}'"))?;
            }
            "--verbose" | "-v" => self.verbose = true,
            "--sim" => {
                self.sim.enabled = inline_val.map(|v| parse_bool_str(v, true)).unwrap_or(true);
            }
            "--sim-script" => {
                self.sim.script = Some(PathBuf::from(cursor.next_val(inline_val, "--sim-script")?));
            }
            "--sim-auto-attach" => {
                self.sim.auto_attach = inline_val.map(|v| parse_bool_str(v, true)).unwrap_or(true);
            }
            "--start-audio-output-unready" => {
                self.audio.start_audio_output_unready =
                    inline_val.map(|v| parse_bool_str(v, true)).unwrap_or(true);
            }
            "--telephony-aec" => {
                let v = cursor.next_val(inline_val, "--telephony-aec")?;
                self.audio.telephony_aec = parse_strict_on_off(&v, "--telephony-aec")?;
            }
            "--no-telephony-aec" => self.audio.telephony_aec = false,
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn finalize_cli_overrides(&mut self, ov: &CliOverrides) -> Result<(), String> {
        if (ov.sockets & CliOverrides::RUN_DIR) != 0 {
            if (ov.sockets & CliOverrides::CONTROL_SOCK) == 0 {
                self.control_sock = self.run_dir.join("control.sock");
            }
            if (ov.sockets & CliOverrides::HID_SOCK) == 0 {
                self.hid_sock = self.run_dir.join("hid.sock");
            }
            if (ov.sockets & CliOverrides::GPS_SOCK) == 0 {
                self.gps_sock = self.run_dir.join("gps.sock");
            }
            if (ov.sockets & CliOverrides::VPU_SOCK) == 0 {
                self.vpu_stream_sock = self.run_dir.join("vpu-stream.sock");
            }
        }
        if ov.dims_overridden && !ov.explicit_soft_home {
            self.display.soft_home_xy = default_soft_home_xy(
                self.display.width,
                self.display.height,
                self.display.right_hand_drive,
            );
        } else {
            self.display.soft_home_xy = (
                self.display.soft_home_xy.0.min(self.display.width),
                self.display.soft_home_xy.1.min(self.display.height),
            );
        }
        if !self.sim.enabled && (self.sim.script.is_some() || self.sim.auto_attach) {
            return Err("--sim-script and --sim-auto-attach require --sim".into());
        }
        Ok(())
    }

    /// Applies CLI flag overrides on top of `self` (`args` excludes `argv[0]`).
    /// Supports both `--flag value` and `--flag=value` forms; fails closed on unknown flags.
    pub fn apply_cli_args(&mut self, args: &[String]) -> Result<(), String> {
        let mut ov = CliOverrides::from_env();
        let mut cursor = CliCursor::new(args);
        while let Some((flag, inline_val)) = cursor.current_flag() {
            if !self.apply_path_flag(flag, inline_val, &mut cursor, &mut ov)?
                && !self.apply_runtime_flag(flag, inline_val, &mut cursor, &mut ov)?
            {
                return Err(format!("unknown option '{flag}' (try --help)"));
            }
            cursor.advance();
        }
        self.finalize_cli_overrides(&ov)
    }
}
