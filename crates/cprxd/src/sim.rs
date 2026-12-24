// SPDX-License-Identifier: GPL-3.0-or-later
//! Standalone simulated CarPlay daemon (`cprxd --sim`) for local UI and headless CI testing.
//!
//! Binds the exact production `v1` Unix sockets (`control.sock`, `hid.sock`, and `gps.sock`)
//! using the production `ipc.rs` and `cprx-hid` parsers with zero BlueZ, Wi-Fi SoftAP, ALSA,
//! or MFi hardware dependencies, and optionally feeds framed H.264 Annex-B keyframes to a
//! listening `--vpu-sock` decoder.

use crate::config::EnvConfig;
use crate::ipc::{
    BorrowReason, CallDirection, CallStatus, CarPlayCallState, CarPlayHidAction,
    CarPlayManeuverType, CarPlayRouteGuidance, CarPlayRouteState, ContinuityCommand,
    ContinuityEvent, ControlServer, DistanceUnits, Entity, GpsDgramServer, ModeChangeRequest,
    ModeStateSnapshot, ModeTransferType, NmeaSentenceMask, SpeechMode, SpeechState,
    TimeObservationSource, ensure_run_dir,
};
use crate::log;
use crate::session::{
    LocationForwarder, format_nmea_kinds, format_send_hid_detail, map_iap2_maneuver,
};
use crate::{cprx_err, cprx_life};
use cprx_hid::hid_bridge::{
    HidDatagram, MAX_HID_DATAGRAM_BYTES, bind_unix_dgram_safe, parse_hid_datagram_bounds,
};
use cprx_iap2::control::LocationMask;
use cprx_iap2::nmea::{NmeaBatchResult, parse_and_filter_nmea_batch, parse_nmea_datagram};
use std::collections::VecDeque;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::io::{AsRawFd, RawFd};
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

const DEFAULT_DEVICE_NAME: &str = "Simulated Phone";
const DEFAULT_BT_MAC: &str = "02:00:00:00:00:01";
const DEFAULT_PEER_IP: &str = "192.0.2.10";
const DEFAULT_CALL_UUID: &str = "00000000-0000-4000-8000-000000000001";
const DEFAULT_WAIT_CLIENT_TIMEOUT_MS: u64 = 30_000;
const AUTO_ATTACH_DELAY_MS: u64 = 100;
const MAX_STDIN_LINE_BYTES: usize = 4096;

/// Minimal valid H.264 Annex-B SPS (NAL 7) + PPS (NAL 8) + IDR (NAL 5) test frame.
const SYNTHETIC_H264_IDR: &[u8] = &[
    0x00, 0x00, 0x00, 0x01, 0x67, 0x42, 0xC0, 0x0A, 0xDD, 0xC4, // SPS
    0x00, 0x00, 0x00, 0x01, 0x68, 0xCE, 0x38, 0x80, // PPS
    0x00, 0x00, 0x00, 0x01, 0x65, 0x88, 0x84, 0x00, 0x33, 0xFF, // IDR
];

/// Parsed line-oriented simulator scenario / interactive trigger action.
#[derive(Clone, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub(crate) enum SimAction {
    WaitClient {
        timeout_ms: u64,
    },
    Sleep {
        ms: u64,
    },
    Attach {
        device_name: String,
        bt_mac: String,
    },
    Disconnect,
    Pairing {
        active: bool,
    },
    Call {
        status: CallStatus,
        caller: Option<String>,
    },
    AltAudio {
        active: bool,
    },
    RouteGuidance {
        state: CarPlayRouteState,
        maneuver: CarPlayManeuverType,
        raw_code: Option<u16>,
        distance_m: Option<u32>,
        road_name: Option<String>,
        current_road_name: Option<String>,
        destination_name: Option<String>,
        speed_limit_kph: Option<u16>,
        eta_seconds: Option<u32>,
    },
    OemExit,
    RadioPriority {
        wifi_priority: bool,
    },
    Location {
        active: bool,
        mask: LocationMask,
    },
    Speech {
        mode: Option<SpeechMode>,
    },
    Time {
        utc_ms: Option<i64>,
        utc_offset_min: Option<i16>,
        dst_offset_min: Option<i16>,
    },
    Quit,
}

/// Tokenizes one DSL line with single/double quote support and `#` comments outside quotes.
pub(crate) fn split_dsl_tokens(line: &str) -> Result<Vec<String>, &'static str> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = line.chars();

    while let Some(c) = chars.next() {
        match quote {
            Some(q) => {
                if c == q {
                    quote = None;
                } else if q == '"' && c == '\\' {
                    cur.push(chars.next().ok_or("trailing backslash inside quote")?);
                } else {
                    cur.push(c);
                }
            }
            None if c == '#' && !in_token => break,
            None if c.is_whitespace() => {
                if in_token {
                    out.push(std::mem::take(&mut cur));
                    in_token = false;
                }
            }
            None if c == '"' || c == '\'' => {
                quote = Some(c);
                in_token = true;
            }
            None => {
                cur.push(c);
                in_token = true;
            }
        }
    }
    if quote.is_some() {
        return Err("unterminated quote");
    }
    if in_token {
        out.push(cur);
    }
    Ok(out)
}

fn parse_on_off(tok: &str) -> Result<bool, &'static str> {
    match tok {
        "on" | "true" | "1" => Ok(true),
        "off" | "false" | "0" => Ok(false),
        _ => Err("expected on|off"),
    }
}

fn parse_maneuver_arg(tok: &str) -> Result<(CarPlayManeuverType, Option<u16>), &'static str> {
    if let Ok(code) = tok.parse::<u16>() {
        if code > 53 {
            return Err("maneuver code out of 0..=53");
        }
        return Ok((map_iap2_maneuver(code, None, None), Some(code)));
    }
    if let Some(rest) = tok.strip_prefix("roundabout_exit:") {
        let n = rest
            .parse::<u8>()
            .ok()
            .filter(|&v| (1..=19).contains(&v))
            .ok_or("invalid roundabout exit")?;
        return Ok((CarPlayManeuverType::RoundaboutExit { exit_number: n }, None));
    }
    let mv = match tok {
        "no_turn" => CarPlayManeuverType::NoTurn,
        "straight" => CarPlayManeuverType::Straight,
        "slight_left" => CarPlayManeuverType::SlightLeft,
        "left" => CarPlayManeuverType::Left,
        "sharp_left" => CarPlayManeuverType::SharpLeft,
        "slight_right" => CarPlayManeuverType::SlightRight,
        "right" => CarPlayManeuverType::Right,
        "sharp_right" => CarPlayManeuverType::SharpRight,
        "u_turn_left" => CarPlayManeuverType::UTurnLeft,
        "u_turn_right" => CarPlayManeuverType::UTurnRight,
        "roundabout_exit" => CarPlayManeuverType::RoundaboutExit { exit_number: 1 },
        "merge_left" => CarPlayManeuverType::MergeLeft,
        "merge_right" => CarPlayManeuverType::MergeRight,
        "keep_left" => CarPlayManeuverType::KeepLeft,
        "keep_right" => CarPlayManeuverType::KeepRight,
        "off_ramp_left" => CarPlayManeuverType::OffRampLeft,
        "off_ramp_right" => CarPlayManeuverType::OffRampRight,
        "arrive" => CarPlayManeuverType::Arrive,
        "arrive_left" => CarPlayManeuverType::ArriveLeft,
        "arrive_right" => CarPlayManeuverType::ArriveRight,
        "off_route" => CarPlayManeuverType::OffRoute,
        _ => return Err("unknown maneuver"),
    };
    Ok((mv, None))
}

fn is_route_guidance_flag(tok: &str) -> bool {
    matches!(tok, "--current-road" | "--dest" | "--speed-limit" | "--eta")
}

fn validate_sim_text(val: &str, err: &'static str) -> Result<String, &'static str> {
    if val.is_empty() || val.chars().any(char::is_control) {
        return Err(err);
    }
    Ok(val.to_string())
}

fn parse_route_guidance_args(args: &[String]) -> Result<SimAction, &'static str> {
    let first = args
        .first()
        .ok_or("route-guidance requires <state>")?
        .as_str();
    let state = match first {
        "active" => CarPlayRouteState::Active,
        "inactive" | "not_set" => CarPlayRouteState::NotSet,
        "rerouting" => CarPlayRouteState::Rerouting,
        "arrived" => CarPlayRouteState::Arrived,
        "paused" => CarPlayRouteState::Paused,
        "cancelled" => CarPlayRouteState::Cancelled,
        _ => return Err("unknown route-guidance state"),
    };

    let mut i = 1usize;
    let mut pos: Vec<&str> = Vec::with_capacity(3);
    while i < args.len() && pos.len() < 3 && !args[i].starts_with("--") {
        pos.push(args[i].as_str());
        i += 1;
    }

    let (maneuver, raw_code) = match pos.first() {
        Some(tok) => parse_maneuver_arg(tok)?,
        None if state == CarPlayRouteState::Active => (CarPlayManeuverType::Straight, None),
        None => (CarPlayManeuverType::NoTurn, None),
    };
    let distance_m = match pos.get(1) {
        Some(tok) => Some(tok.parse().map_err(|_| "invalid distance_m")?),
        None => None,
    };
    let road_name = match pos.get(2) {
        Some(tok) => Some(validate_sim_text(tok, "invalid road_name")?),
        None => None,
    };

    let mut current_road_name: Option<String> = None;
    let mut destination_name: Option<String> = None;
    let mut speed_limit_kph: Option<u16> = None;
    let mut eta_seconds: Option<u32> = None;

    while i < args.len() {
        let flag = args[i].as_str();
        match flag {
            "--current-road" => {
                if current_road_name.is_some() {
                    return Err("duplicate --current-road");
                }
                let val = args
                    .get(i + 1)
                    .filter(|v| !is_route_guidance_flag(v))
                    .ok_or("missing value for --current-road")?;
                current_road_name = Some(validate_sim_text(val, "invalid --current-road")?);
                i += 2;
            }
            "--dest" => {
                if destination_name.is_some() {
                    return Err("duplicate --dest");
                }
                let val = args
                    .get(i + 1)
                    .filter(|v| !is_route_guidance_flag(v))
                    .ok_or("missing value for --dest")?;
                destination_name = Some(validate_sim_text(val, "invalid --dest")?);
                i += 2;
            }
            "--speed-limit" => {
                if speed_limit_kph.is_some() {
                    return Err("duplicate --speed-limit");
                }
                let val = args.get(i + 1).ok_or("missing value for --speed-limit")?;
                speed_limit_kph = Some(val.parse().map_err(|_| "invalid --speed-limit")?);
                i += 2;
            }
            "--eta" => {
                if eta_seconds.is_some() {
                    return Err("duplicate --eta");
                }
                let val = args.get(i + 1).ok_or("missing value for --eta")?;
                eta_seconds = Some(val.parse().map_err(|_| "invalid --eta")?);
                i += 2;
            }
            _ => return Err("unknown route-guidance option"),
        }
    }

    Ok(SimAction::RouteGuidance {
        state,
        maneuver,
        raw_code,
        distance_m,
        road_name,
        current_road_name,
        destination_name,
        speed_limit_kph,
        eta_seconds,
    })
}

fn parse_location_args(args: &[String]) -> Result<SimAction, &'static str> {
    let first = args.first().ok_or("location requires on|off")?;
    let active = parse_on_off(first)?;
    if !active {
        if args.len() != 1 {
            return Err("location off takes no extra arguments");
        }
        return Ok(SimAction::Location {
            active: false,
            mask: LocationMask::default(),
        });
    }
    if args.len() == 1 {
        return Ok(SimAction::Location {
            active: true,
            mask: LocationMask {
                gpgga: true,
                gprmc: true,
                gphdt: true,
            },
        });
    }
    let mut mask = LocationMask::default();
    for tok in &args[1..] {
        match tok.to_ascii_lowercase().as_str() {
            "gga" | "gpgga" => mask.gpgga = true,
            "rmc" | "gprmc" => mask.gprmc = true,
            "hdt" | "gphdt" => mask.gphdt = true,
            _ => return Err("unknown location mask token (expected gga|rmc|hdt)"),
        }
    }
    Ok(SimAction::Location { active: true, mask })
}

/// Parses one simulator DSL line (`Ok(None)` for blank or comment lines; fail-closed on errors).
pub(crate) fn parse_sim_line(line: &str) -> Result<Option<SimAction>, &'static str> {
    let toks = split_dsl_tokens(line)?;
    if toks.is_empty() {
        return Ok(None);
    }
    let args = &toks[1..];
    let action = match toks[0].as_str() {
        "wait-client" if args.len() <= 1 => SimAction::WaitClient {
            timeout_ms: match args.first() {
                Some(s) => s.parse().map_err(|_| "invalid timeout_ms")?,
                None => DEFAULT_WAIT_CLIENT_TIMEOUT_MS,
            },
        },
        "sleep" if args.len() == 1 => SimAction::Sleep {
            ms: args[0].parse().map_err(|_| "invalid sleep ms")?,
        },
        "attach" if args.len() <= 2 => {
            let device_name = args
                .first()
                .cloned()
                .unwrap_or_else(|| DEFAULT_DEVICE_NAME.into());
            let bt_mac = args
                .get(1)
                .cloned()
                .unwrap_or_else(|| DEFAULT_BT_MAC.into());
            if device_name.is_empty()
                || device_name.chars().any(char::is_control)
                || bt_mac.is_empty()
                || bt_mac.len() > 32
                || bt_mac.chars().any(char::is_control)
            {
                return Err("invalid attach device_name or bt_mac");
            }
            SimAction::Attach {
                device_name,
                bt_mac,
            }
        }
        "disconnect" if args.is_empty() => SimAction::Disconnect,
        "pairing" if args.len() == 1 => SimAction::Pairing {
            active: parse_on_off(&args[0])?,
        },
        "call" if (1..=2).contains(&args.len()) => {
            let status = match args[0].as_str() {
                "idle" => CallStatus::Idle,
                "dialing" => CallStatus::Dialing,
                "incoming" | "ringing" => CallStatus::Incoming,
                "active" => CallStatus::Active,
                "holding" | "held" => CallStatus::Holding,
                "disconnecting" => CallStatus::Disconnecting,
                _ => return Err("unknown call state"),
            };
            SimAction::Call {
                status,
                caller: args.get(1).cloned(),
            }
        }
        "alt-audio" if args.len() == 1 => SimAction::AltAudio {
            active: parse_on_off(&args[0])?,
        },
        "route-guidance" if !args.is_empty() => parse_route_guidance_args(args)?,
        "oem-exit" if args.is_empty() => SimAction::OemExit,
        "radio-priority" if args.len() == 1 => SimAction::RadioPriority {
            wifi_priority: match args[0].as_str() {
                "wifi" => true,
                "bt" | "balanced" => false,
                _ => return Err("expected wifi|bt|balanced"),
            },
        },
        "location" if !args.is_empty() => parse_location_args(args)?,
        "speech" if args.len() == 1 => SimAction::Speech {
            mode: match args[0].as_str() {
                "off" => None,
                "speaking" => Some(SpeechMode::Speaking),
                "recognizing" => Some(SpeechMode::Recognizing),
                _ => return Err("expected off|speaking|recognizing"),
            },
        },
        "time" if (1..=3).contains(&args.len()) => {
            if args[0] == "off" {
                if args.len() != 1 {
                    return Err("time off takes no extra arguments");
                }
                SimAction::Time {
                    utc_ms: None,
                    utc_offset_min: None,
                    dst_offset_min: None,
                }
            } else {
                SimAction::Time {
                    utc_ms: Some(args[0].parse().map_err(|_| "invalid utc_ms")?),
                    utc_offset_min: match args.get(1) {
                        Some(s) => Some(s.parse().map_err(|_| "invalid utc_offset_min")?),
                        None => None,
                    },
                    dst_offset_min: match args.get(2) {
                        Some(s) => Some(s.parse().map_err(|_| "invalid dst_offset_min")?),
                        None => None,
                    },
                }
            }
        }
        "quit" if args.is_empty() => SimAction::Quit,
        _ => return Err("unknown command or invalid argument count"),
    };
    Ok(Some(action))
}

pub(crate) fn parse_sim_script(src: &str) -> Result<Vec<SimAction>, (usize, &'static str)> {
    let mut actions = Vec::new();
    for (idx, line) in src.lines().enumerate() {
        match parse_sim_line(line) {
            Ok(Some(act)) => actions.push(act),
            Ok(None) => {}
            Err(e) => return Err((idx + 1, e)),
        }
    }
    Ok(actions)
}

struct SimHidDgram {
    path: PathBuf,
    sock: UnixDatagram,
}

impl SimHidDgram {
    fn bind(path: &Path) -> io::Result<Self> {
        let sock = bind_unix_dgram_safe(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            sock,
        })
    }
}

impl Drop for SimHidDgram {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path).is_ok_and(|m| m.file_type().is_socket()) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

struct SimState {
    run_dir: PathBuf,
    vpu_sock_path: PathBuf,
    display_width: u16,
    display_height: u16,
    oem_return_take_screen: bool,
    connected: bool,
    device_name: Option<String>,
    bt_mac: Option<String>,
    last_device_name: String,
    last_bt_mac: String,
    paired_macs: Vec<String>,
    wifi_priority: bool,
    alt_audio_active: bool,
    location_active: bool,
    location_mask: LocationMask,
    location_fwd: LocationForwarder,
    audio_output_ready: bool,
    modes: ModeStateSnapshot,
    call: CarPlayCallState,
    guidance: Option<CarPlayRouteGuidance>,
    keyframe_requests: u32,
    hid_touch_count: u32,
    hid_knob_count: u32,
    hid_parse_err_count: u32,
    location_tx_batches: u32,
    location_tx_sentences: u32,
    location_rejected: u32,
    vpu_stream: Option<UnixStream>,
}

impl SimState {
    fn new(cfg: &EnvConfig) -> Self {
        Self {
            run_dir: cfg.run_dir.clone(),
            vpu_sock_path: cfg.vpu_stream_sock.clone(),
            display_width: cfg.display_width,
            display_height: cfg.display_height,
            oem_return_take_screen: cfg.oem_return_take_screen,
            connected: false,
            device_name: None,
            bt_mac: None,
            last_device_name: DEFAULT_DEVICE_NAME.into(),
            last_bt_mac: DEFAULT_BT_MAC.into(),
            paired_macs: Vec::new(),
            wifi_priority: false,
            alt_audio_active: false,
            location_active: false,
            location_mask: LocationMask::default(),
            location_fwd: LocationForwarder::default(),
            audio_output_ready: !cfg.start_audio_output_unready,
            modes: Self::base_modes(false),
            call: Self::idle_call(),
            guidance: None,
            keyframe_requests: 0,
            hid_touch_count: 0,
            hid_knob_count: 0,
            hid_parse_err_count: 0,
            location_tx_batches: 0,
            location_tx_sentences: 0,
            location_rejected: 0,
            vpu_stream: None,
        }
    }

    fn base_modes(connected: bool) -> ModeStateSnapshot {
        let owner = if connected {
            Entity::Controller
        } else {
            Entity::Accessory
        };
        ModeStateSnapshot {
            carplay_connected: connected,
            screen_owner: owner,
            screen_permanent_owner: owner,
            screen_borrowed: false,
            main_audio_owner: owner,
            main_audio_permanent_owner: owner,
            main_audio_borrowed: false,
            turn_by_turn: None,
            phone_call: None,
            speech: None,
            reverse_active: false,
        }
    }

    fn idle_call() -> CarPlayCallState {
        CarPlayCallState {
            status: CallStatus::Idle,
            call_uuid: None,
            display_name: None,
            started_mono_ms: None,
            direction: None,
            muted: false,
        }
    }

    fn empty_guidance(
        route_state: CarPlayRouteState,
        maneuver: CarPlayManeuverType,
    ) -> CarPlayRouteGuidance {
        CarPlayRouteGuidance {
            route_state,
            maneuver,
            distance_to_maneuver_m: None,
            distance_units: None,
            road_name: None,
            current_road_name: None,
            destination_name: None,
            speed_limit_kph: None,
            eta_seconds: None,
            distance_display: None,
            maneuver_state: None,
            driving_side_left: None,
            junction_type: None,
            junction_exit_angle_deg: None,
            maneuver_raw_code: None,
        }
    }

    fn session_event(&self) -> ContinuityEvent {
        ContinuityEvent::SessionState {
            connected: self.connected,
            device_name: if self.connected {
                self.device_name.clone()
            } else {
                None
            },
            wireless: true,
            peer_ip: if self.connected {
                Some(DEFAULT_PEER_IP.into())
            } else {
                None
            },
            bt_mac: if self.connected {
                self.bt_mac.clone()
            } else {
                None
            },
        }
    }

    fn location_event(active: bool, mask: LocationMask) -> ContinuityEvent {
        let mask = if active {
            mask
        } else {
            LocationMask::default()
        };
        ContinuityEvent::LocationControl {
            active,
            mask: NmeaSentenceMask {
                gpgga: mask.gpgga,
                gprmc: mask.gprmc,
                gpvtg: false,
                gphdt: mask.gphdt,
            },
        }
    }

    fn initial_control_events(&self) -> Vec<ContinuityEvent> {
        let mut evs = vec![
            ContinuityEvent::RadioPriority {
                wifi_priority: self.wifi_priority,
            },
            self.session_event(),
            ContinuityEvent::ModesChanged {
                snapshot: self.modes.clone(),
            },
        ];
        if self.connected {
            if self.alt_audio_active {
                evs.push(ContinuityEvent::AltAudioState { active: true });
            }
            if self.call.status != CallStatus::Idle {
                evs.push(ContinuityEvent::CallState {
                    call: self.call.clone(),
                });
            }
            if let Some(ref g) = self.guidance {
                evs.push(ContinuityEvent::RouteGuidance {
                    guidance: g.clone(),
                });
            }
            if self.location_active {
                evs.push(Self::location_event(true, self.location_mask));
            }
        }
        evs
    }

    fn touch_carplay_incoming(&self) {
        let p = self.run_dir.join("carplay-incoming");
        if fs::symlink_metadata(&p).is_ok() {
            return;
        }
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o644);
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let _ = opts.open(&p);
    }

    fn clear_carplay_incoming(&self) {
        let p = self.run_dir.join("carplay-incoming");
        if fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_file()) {
            let _ = fs::remove_file(&p);
        }
    }

    fn write_synthetic_vpu_keyframe(&mut self) {
        if self.vpu_stream.is_none()
            && let Ok(stream) = UnixStream::connect(&self.vpu_sock_path)
        {
            let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
            self.vpu_stream = Some(stream);
        }
        if let Some(ref mut stream) = self.vpu_stream {
            let len = (SYNTHETIC_H264_IDR.len() as u32).to_le_bytes();
            if stream.write_all(&len).is_err()
                || stream.write_all(SYNTHETIC_H264_IDR).is_err()
                || stream.flush().is_err()
            {
                self.vpu_stream = None;
            }
        }
    }

    fn emit(&self, server: &mut ControlServer, evt: ContinuityEvent) {
        server.broadcast_event(log::mono_ms(), &evt);
    }

    fn emit_modes(&self, server: &mut ControlServer) {
        self.emit(
            server,
            ContinuityEvent::ModesChanged {
                snapshot: self.modes.clone(),
            },
        );
    }

    fn clear_session_substates(&mut self, server: &mut ControlServer) {
        if self.alt_audio_active {
            self.alt_audio_active = false;
            self.emit(server, ContinuityEvent::AltAudioState { active: false });
        }
        if self.call.status != CallStatus::Idle {
            self.call = Self::idle_call();
            self.emit(
                server,
                ContinuityEvent::CallState {
                    call: self.call.clone(),
                },
            );
        }
        if self.guidance.take().is_some() {
            self.emit(
                server,
                ContinuityEvent::RouteGuidance {
                    guidance: Self::empty_guidance(
                        CarPlayRouteState::NotSet,
                        CarPlayManeuverType::NoTurn,
                    ),
                },
            );
        }
        let was_loc_active = self.location_active;
        self.location_active = false;
        self.location_mask = LocationMask::default();
        self.location_fwd.reset_session();
        if was_loc_active {
            self.emit(server, Self::location_event(false, LocationMask::default()));
        }
    }

    fn attach(&mut self, server: &mut ControlServer, device_name: String, bt_mac: String) {
        if self.connected {
            self.disconnect(server, "reattach");
        } else {
            self.clear_session_substates(server);
        }
        self.connected = true;
        self.device_name = Some(device_name.clone());
        self.bt_mac = Some(bt_mac.clone());
        self.last_device_name = device_name;
        self.last_bt_mac = bt_mac.clone();
        if !self
            .paired_macs
            .iter()
            .any(|m| m.eq_ignore_ascii_case(&bt_mac))
        {
            self.paired_macs.push(bt_mac);
        }
        self.wifi_priority = true;
        self.modes = Self::base_modes(true);
        log::inc_sessions_connected();
        self.touch_carplay_incoming();
        self.write_synthetic_vpu_keyframe();
        cprx_life!("SESSION_CONNECTED", "sim=true");
        self.emit(
            server,
            ContinuityEvent::RadioPriority {
                wifi_priority: true,
            },
        );
        self.emit(server, self.session_event());
        self.emit_modes(server);
    }

    fn disconnect(&mut self, server: &mut ControlServer, reason: &str) {
        let was_connected = self.connected;
        self.connected = false;
        self.device_name = None;
        self.bt_mac = None;
        self.vpu_stream = None;
        self.clear_carplay_incoming();
        self.clear_session_substates(server);
        self.modes = Self::base_modes(false);
        self.wifi_priority = false;
        if was_connected {
            cprx_life!("SESSION_DISCONNECTED", "sim=true reason={reason}");
        }
        self.emit(server, self.session_event());
        self.emit_modes(server);
        self.emit(
            server,
            ContinuityEvent::RadioPriority {
                wifi_priority: false,
            },
        );
    }

    fn apply_resource_transfer(
        owner: &mut Entity,
        perm: &mut Entity,
        borrowed: &mut bool,
        tr: crate::ipc::ResourceTransfer,
    ) {
        match tr.transfer {
            ModeTransferType::Take => {
                *owner = tr.entity;
                *perm = tr.entity;
                *borrowed = false;
            }
            ModeTransferType::Borrow => {
                *owner = tr.entity;
                *borrowed = *owner != *perm;
            }
            ModeTransferType::Unborrow => {
                *owner = *perm;
                *borrowed = false;
            }
        }
    }

    fn apply_mode_change(&mut self, req: &ModeChangeRequest) {
        if let Some(tr) = req.screen {
            Self::apply_resource_transfer(
                &mut self.modes.screen_owner,
                &mut self.modes.screen_permanent_owner,
                &mut self.modes.screen_borrowed,
                tr,
            );
            self.modes.reverse_active = tr.transfer == ModeTransferType::Borrow
                && tr.reason == Some(BorrowReason::ReverseCamera);
        }
        if let Some(tr) = req.main_audio {
            Self::apply_resource_transfer(
                &mut self.modes.main_audio_owner,
                &mut self.modes.main_audio_permanent_owner,
                &mut self.modes.main_audio_borrowed,
                tr,
            );
        }
        if let Some(tbt) = req.turn_by_turn {
            self.modes.turn_by_turn = tbt;
        }
        if let Some(call) = req.phone_call {
            self.modes.phone_call = call;
        }
        if let Some(sp) = req.speech {
            self.modes.speech = sp;
        }
    }

    fn set_call(&mut self, server: &mut ControlServer, status: CallStatus, caller: Option<String>) {
        self.call = if status == CallStatus::Idle {
            Self::idle_call()
        } else {
            CarPlayCallState {
                status,
                call_uuid: Some(DEFAULT_CALL_UUID.into()),
                display_name: caller.or_else(|| self.call.display_name.clone()),
                started_mono_ms: if status == CallStatus::Active {
                    Some(self.call.started_mono_ms.unwrap_or_else(log::mono_ms))
                } else {
                    None
                },
                direction: Some(match status {
                    CallStatus::Dialing => CallDirection::Outgoing,
                    CallStatus::Incoming => CallDirection::Incoming,
                    _ => self.call.direction.unwrap_or(CallDirection::Incoming),
                }),
                muted: false,
            }
        };
        self.modes.phone_call = if status == CallStatus::Idle {
            None
        } else {
            Some(Entity::Controller)
        };
        self.emit(
            server,
            ContinuityEvent::CallState {
                call: self.call.clone(),
            },
        );
        self.emit_modes(server);
    }

    fn handle_ipc_command(&mut self, server: &mut ControlServer, cmd: ContinuityCommand) {
        match cmd {
            ContinuityCommand::SetNightMode { enabled } => {
                self.emit(server, ContinuityEvent::NightModeAck { enabled });
            }
            ContinuityCommand::ChangeModes { request } => {
                if self.connected {
                    self.apply_mode_change(&request);
                    self.emit_modes(server);
                }
            }
            ContinuityCommand::RequestUi { .. } => {
                if self.connected && self.modes.screen_owner != Entity::Controller {
                    self.modes.screen_owner = Entity::Controller;
                    self.modes.screen_permanent_owner = Entity::Controller;
                    self.modes.screen_borrowed = false;
                    self.modes.reverse_active = false;
                    self.emit_modes(server);
                }
            }
            ContinuityCommand::RequestKeyframe => {
                self.keyframe_requests = self.keyframe_requests.saturating_add(1);
                if self.connected {
                    self.write_synthetic_vpu_keyframe();
                }
            }
            ContinuityCommand::SendHid { action } => {
                cprx_life!(
                    "SEND_HID",
                    "{}",
                    format_send_hid_detail(action, self.connected)
                );
                if self.connected {
                    match action {
                        CarPlayHidAction::CallAnswerPulse
                            if self.call.status == CallStatus::Incoming =>
                        {
                            self.set_call(server, CallStatus::Active, None);
                        }
                        CarPlayHidAction::CallHangupPulse
                            if self.call.status != CallStatus::Idle =>
                        {
                            self.set_call(server, CallStatus::Idle, None);
                        }
                        _ => {}
                    }
                }
            }
            ContinuityCommand::SetOemIcons { .. }
            | ContinuityCommand::SetNavGain { .. }
            | ContinuityCommand::SetNavSplit { .. } => {}
            ContinuityCommand::SetAudioOutputReady { ready } => {
                self.audio_output_ready = ready;
                cprx_life!("AUDIO_OUTPUT_READY", "sim=true ready={ready}");
            }
            ContinuityCommand::SendLocation { nmea_sentences, .. } => {
                self.handle_ipc_location(&nmea_sentences, Instant::now());
            }
            ContinuityCommand::DisconnectSession { .. } => {
                self.disconnect(server, "ipc_command");
            }
            ContinuityCommand::ConnectSession { bt_mac } => {
                if !self.connected {
                    let mac = bt_mac.unwrap_or_else(|| self.last_bt_mac.clone());
                    let name = self.last_device_name.clone();
                    self.attach(server, name, mac);
                }
            }
            ContinuityCommand::SetPairingMode { active } => {
                cprx_life!("SET_PAIRING_MODE", "sim=true active={active}");
                if active {
                    if self.connected {
                        self.disconnect(server, "pairing_mode");
                    } else if self.wifi_priority {
                        self.wifi_priority = false;
                        self.emit(
                            server,
                            ContinuityEvent::RadioPriority {
                                wifi_priority: false,
                            },
                        );
                    }
                }
            }
            ContinuityCommand::ForgetDevice { bt_mac, .. } => {
                if let Some(ref mac) = bt_mac {
                    self.paired_macs.retain(|m| !m.eq_ignore_ascii_case(mac));
                } else {
                    self.paired_macs.clear();
                }
                let matches_active = bt_mac.as_deref().is_none_or(|m| {
                    self.bt_mac
                        .as_deref()
                        .is_some_and(|cur| cur.eq_ignore_ascii_case(m))
                });
                if self.connected && matches_active {
                    self.disconnect(server, "forget_device");
                }
            }
            ContinuityCommand::ClearPairings => {
                self.paired_macs.clear();
                if self.connected {
                    self.disconnect(server, "clear_pairings");
                }
            }
            ContinuityCommand::DumpDiag => {
                log::dump_flight_recorder_to_stderr(0, 0);
                let s = log::snapshot_diag(0, 0);
                self.emit(
                    server,
                    ContinuityEvent::DiagDump {
                        uptime_ms: s.uptime_ms,
                        errors: s.errors,
                        audio_trims: s.audio_trims,
                        alsa_xruns: s.alsa_xruns,
                        coex_watchdogs: s.coex_watchdogs,
                        sessions_connected: s.sessions_connected,
                        ring_bytes: s.ring_bytes,
                        truncated: s.truncated,
                        lines: s.lines,
                    },
                );
            }
        }
    }

    fn execute_action(&mut self, server: &mut ControlServer, action: SimAction) -> bool {
        match action {
            SimAction::WaitClient { .. } | SimAction::Sleep { .. } => false,
            SimAction::Attach {
                device_name,
                bt_mac,
            } => {
                self.attach(server, device_name, bt_mac);
                false
            }
            SimAction::Disconnect => {
                self.disconnect(server, "sim_trigger");
                false
            }
            SimAction::Pairing { active } => {
                self.handle_ipc_command(server, ContinuityCommand::SetPairingMode { active });
                false
            }
            SimAction::Call { status, caller } => {
                self.set_call(server, status, caller);
                false
            }
            SimAction::AltAudio { active } => {
                self.alt_audio_active = active;
                self.emit(server, ContinuityEvent::AltAudioState { active });
                false
            }
            SimAction::RouteGuidance {
                state,
                maneuver,
                raw_code,
                distance_m,
                road_name,
                current_road_name,
                destination_name,
                speed_limit_kph,
                eta_seconds,
            } => {
                let mut g = Self::empty_guidance(state, maneuver);
                g.distance_to_maneuver_m = distance_m;
                g.distance_units = distance_m.map(|_| DistanceUnits::Meters);
                g.distance_display = distance_m.map(|d| format!("{d} m"));
                g.road_name = road_name;
                g.current_road_name = current_road_name;
                g.destination_name = destination_name;
                g.speed_limit_kph = speed_limit_kph;
                g.eta_seconds = eta_seconds;
                g.maneuver_raw_code = raw_code;
                let tbt_active = matches!(
                    state,
                    CarPlayRouteState::Active | CarPlayRouteState::Rerouting
                );
                let new_tbt = tbt_active.then_some(Entity::Controller);
                self.guidance = tbt_active.then(|| g.clone());
                self.emit(server, ContinuityEvent::RouteGuidance { guidance: g });
                if self.modes.turn_by_turn != new_tbt {
                    self.modes.turn_by_turn = new_tbt;
                    self.emit_modes(server);
                }
                false
            }
            SimAction::OemExit => {
                self.modes.screen_owner = Entity::Accessory;
                if self.oem_return_take_screen {
                    self.modes.screen_permanent_owner = Entity::Accessory;
                    self.modes.screen_borrowed = false;
                } else {
                    self.modes.screen_borrowed =
                        self.modes.screen_owner != self.modes.screen_permanent_owner;
                }
                self.modes.reverse_active = false;
                self.emit_modes(server);
                false
            }
            SimAction::RadioPriority { wifi_priority } => {
                self.wifi_priority = wifi_priority;
                self.emit(server, ContinuityEvent::RadioPriority { wifi_priority });
                false
            }
            SimAction::Location { active, mask } => {
                let eff_mask = if active {
                    mask
                } else {
                    LocationMask::default()
                };
                self.location_active = active;
                self.location_mask = eff_mask;
                if !active {
                    self.location_fwd.reset_session();
                }
                cprx_life!(
                    "LOCATION_CONTROL",
                    "sim=true active={active} gpgga={} gprmc={} gphdt={}",
                    eff_mask.gpgga,
                    eff_mask.gprmc,
                    eff_mask.gphdt
                );
                self.emit(server, Self::location_event(active, eff_mask));
                false
            }
            SimAction::Speech { mode } => {
                self.modes.speech = mode.map(|m| SpeechState {
                    entity: Entity::Controller,
                    mode: m,
                });
                self.emit_modes(server);
                false
            }
            SimAction::Time {
                utc_ms,
                utc_offset_min,
                dst_offset_min,
            } => {
                let valid = utc_ms.is_some();
                self.emit(
                    server,
                    ContinuityEvent::TimeObservation {
                        source: TimeObservationSource::Iap2DeviceTime,
                        valid,
                        observed_mono_ms: log::mono_ms(),
                        utc_ms,
                        utc_offset_min: valid.then_some(utc_offset_min).flatten(),
                        dst_offset_min: valid.then_some(dst_offset_min).flatten(),
                        uncertainty_ms: valid.then_some(1_000),
                    },
                );
                false
            }
            SimAction::Quit => true,
        }
    }

    fn handle_location_batch(&mut self, source: &str, batch: NmeaBatchResult, now: Instant) {
        if batch.rejected > 0 {
            self.location_rejected = self
                .location_rejected
                .saturating_add(batch.rejected.min(u32::MAX as usize) as u32);
            if let Some(suppressed) = self.location_fwd.take_parse_err_log(now) {
                cprx_err!(
                    "LOCATION_TX_ERR: sim=true source={source} reason=invalid_nmea rejected={} suppressed={suppressed}",
                    batch.rejected
                );
            }
        }
        if batch.forward.is_empty() {
            return;
        }
        let due = self.location_fwd.select_due(now, batch.forward);
        if due.is_empty() {
            return;
        }
        let first = self.location_fwd.mark_sent(now, &due);
        let kinds = format_nmea_kinds(&due);
        self.location_tx_batches = self.location_tx_batches.saturating_add(1);
        self.location_tx_sentences = self
            .location_tx_sentences
            .saturating_add(due.len().min(u32::MAX as usize) as u32);
        if first {
            cprx_life!(
                "LOCATION_TX_ACTIVE",
                "sim=true source={source} sentences={} kinds={kinds}",
                due.len()
            );
        }
        cprx_life!(
            "SIM_LOCATION_TX",
            "source={source} sentences={} kinds={kinds} total_batches={} total_sentences={}",
            due.len(),
            self.location_tx_batches,
            self.location_tx_sentences
        );
    }

    fn handle_ipc_location(&mut self, sentences: &[String], now: Instant) {
        if !self.location_active {
            return;
        }
        let batch =
            parse_and_filter_nmea_batch(sentences.iter().map(String::as_str), self.location_mask);
        self.handle_location_batch("ipc", batch, now);
    }

    fn handle_gps_datagram(&mut self, raw: &[u8], now: Instant) {
        if !self.location_active {
            return;
        }
        let batch = parse_nmea_datagram(raw, self.location_mask).unwrap_or(NmeaBatchResult {
            forward: Vec::new(),
            ignored_valid: 0,
            rejected: 1,
        });
        self.handle_location_batch("gps_sock", batch, now);
    }

    fn drain_hid_datagrams(&mut self, hid: &UnixDatagram) {
        let mut buf = [0u8; MAX_HID_DATAGRAM_BYTES + 1];
        for _ in 0..64 {
            match hid.recv(&mut buf) {
                Ok(0) => continue,
                Ok(n) => {
                    let raw = &buf[..n];
                    match std::str::from_utf8(raw).ok().and_then(|s| {
                        parse_hid_datagram_bounds(s, self.display_width, self.display_height)
                    }) {
                        Some(HidDatagram::Touch(_)) => {
                            self.hid_touch_count = self.hid_touch_count.saturating_add(1);
                            if self.hid_touch_count == 1 {
                                cprx_life!("HID_FIRST_TOUCH", "sim=true");
                            }
                        }
                        Some(HidDatagram::Knob { .. }) => {
                            self.hid_knob_count = self.hid_knob_count.saturating_add(1);
                            if self.hid_knob_count == 1 {
                                cprx_life!("HID_FIRST_KNOB", "sim=true");
                            }
                        }
                        None => {
                            self.hid_parse_err_count = self.hid_parse_err_count.saturating_add(1);
                            cprx_life!("HID_PARSE_ERR", "sim=true len={n}");
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
        }
    }
}

impl Drop for SimState {
    fn drop(&mut self) {
        self.vpu_stream = None;
        self.clear_carplay_incoming();
    }
}

pub(crate) enum SimDriver {
    Script(VecDeque<SimAction>),
    /// Pollable line-oriented fd (`STDIN_FILENO` in CLI mode, or pipe read fd in tests).
    InteractiveFd {
        fd: Option<RawFd>,
        buf: Vec<u8>,
        oversized: bool,
        pending_lines: VecDeque<String>,
    },
}

impl SimDriver {
    pub(crate) fn interactive_fd(fd: RawFd) -> Self {
        Self::InteractiveFd {
            fd: Some(fd),
            buf: Vec::with_capacity(256),
            oversized: false,
            pending_lines: VecDeque::new(),
        }
    }

    fn read_interactive_if_ready(&mut self, revents: libc::c_short) {
        let SimDriver::InteractiveFd {
            fd,
            buf,
            oversized,
            pending_lines,
        } = self
        else {
            return;
        };
        let Some(raw_fd) = *fd else {
            return;
        };
        if revents == 0 {
            return;
        }
        if (revents & (libc::POLLERR | libc::POLLNVAL)) != 0 {
            *fd = None;
            return;
        }
        let mut tmp = [0u8; 512];
        let rc = unsafe { libc::read(raw_fd, tmp.as_mut_ptr() as *mut libc::c_void, tmp.len()) };
        if rc == 0 {
            // EOF (e.g. `</dev/null`): stop polling fd, keep daemon alive until SIGINT/SIGTERM.
            if *oversized {
                cprx_err!("SIM_CMD_ERR: line exceeds {MAX_STDIN_LINE_BYTES} bytes");
                *oversized = false;
                buf.clear();
            } else if !buf.is_empty() {
                if let Ok(s) = std::str::from_utf8(buf) {
                    pending_lines.push_back(s.to_string());
                } else {
                    cprx_err!("SIM_CMD_ERR: non-utf8 input line");
                }
                buf.clear();
            }
            *fd = None;
            return;
        }
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::WouldBlock && err.kind() != io::ErrorKind::Interrupted {
                *fd = None;
            }
            return;
        }
        let n = rc as usize;
        for &b in &tmp[..n] {
            if b == b'\n' {
                if *oversized {
                    cprx_err!("SIM_CMD_ERR: line exceeds {MAX_STDIN_LINE_BYTES} bytes");
                    *oversized = false;
                } else if let Ok(s) = std::str::from_utf8(buf) {
                    pending_lines.push_back(s.to_string());
                } else {
                    cprx_err!("SIM_CMD_ERR: non-utf8 input line");
                }
                buf.clear();
            } else if *oversized {
                continue;
            } else if buf.len() >= MAX_STDIN_LINE_BYTES {
                *oversized = true;
                buf.clear();
            } else {
                buf.push(b);
            }
        }
    }
}

#[cfg_attr(not(test), allow(dead_code))]
#[derive(Default)]
pub(crate) struct SimRunStats {
    pub(crate) keyframe_requests: u32,
    pub(crate) hid_touch_count: u32,
    pub(crate) hid_knob_count: u32,
    pub(crate) hid_parse_err_count: u32,
    pub(crate) location_tx_batches: u32,
    pub(crate) location_tx_sentences: u32,
    pub(crate) location_rejected: u32,
}

enum PendingStep {
    WaitClient { deadline: Option<Instant> },
    Sleep { until: Instant },
}

fn format_sim_bind_error(label: &str, path: &Path, err: &io::Error) -> String {
    let hint = if path.as_os_str().len() >= 100 {
        " (Unix socket path may exceed OS UNIX_PATH_MAX; try a shorter path such as --run-dir /tmp/cprxd-sim)"
    } else {
        ""
    };
    format!("{label} bind failed on {}: {err}{hint}", path.display())
}

pub(crate) fn run_sim_loop(
    cfg: &EnvConfig,
    mut driver: SimDriver,
    stop: &AtomicBool,
    dump_diag: &AtomicBool,
) -> Result<SimRunStats, String> {
    ensure_run_dir(&cfg.run_dir)
        .map_err(|e| format!("failed to prepare run_dir {}: {e}", cfg.run_dir.display()))?;
    let mut control = ControlServer::bind(&cfg.control_sock)
        .map_err(|e| format_sim_bind_error("control.sock", &cfg.control_sock, &e))?;
    let hid = SimHidDgram::bind(&cfg.hid_sock)
        .map_err(|e| format_sim_bind_error("hid.sock", &cfg.hid_sock, &e))?;
    let mut gps = match GpsDgramServer::bind(&cfg.gps_sock) {
        Ok(g) => Some(g),
        Err(e) => {
            cprx_err!(
                "SIM_GPS_BIND_WARN: {}",
                format_sim_bind_error("gps.sock", &cfg.gps_sock, &e)
            );
            None
        }
    };

    cprx_life!(
        "SIM_START",
        "control={} hid={} auto_attach={}",
        cfg.control_sock.display(),
        cfg.hid_sock.display(),
        cfg.sim_auto_attach
    );

    let mut state = SimState::new(cfg);
    let mut pending: Option<PendingStep> = None;
    let mut auto_attach_armed = cfg.sim_auto_attach;
    let mut auto_attach_at: Option<Instant> = None;
    let mut pfds: Vec<libc::pollfd> = Vec::with_capacity(12);
    let mut quit_requested = false;

    while !stop.load(Ordering::Acquire) && !quit_requested {
        if dump_diag.swap(false, Ordering::SeqCst) {
            log::dump_flight_recorder_to_stderr(0, 0);
        }

        state.drain_hid_datagrams(&hid.sock);
        if let Some(ref mut gps_srv) = gps {
            for raw in gps_srv.drain_datagrams(32) {
                state.handle_gps_datagram(&raw, Instant::now());
            }
        }

        for cmd in control.poll_commands() {
            state.handle_ipc_command(&mut control, cmd);
        }
        if control.accept_pending(log::mono_ms(), || state.initial_control_events()) > 0
            && auto_attach_armed
            && !state.connected
        {
            auto_attach_armed = false;
            auto_attach_at =
                Instant::now().checked_add(Duration::from_millis(AUTO_ATTACH_DELAY_MS));
        }

        if let Some(at) = auto_attach_at
            && Instant::now() >= at
        {
            auto_attach_at = None;
            if !state.connected {
                state.attach(
                    &mut control,
                    DEFAULT_DEVICE_NAME.into(),
                    DEFAULT_BT_MAC.into(),
                );
            }
        }

        if let Some(ref step) = pending {
            match step {
                PendingStep::WaitClient { deadline } => {
                    if control.client_count() > 0 {
                        pending = None;
                    } else if deadline.is_some_and(|d| Instant::now() >= d) {
                        return Err("wait-client timed out".into());
                    }
                }
                PendingStep::Sleep { until } => {
                    if Instant::now() >= *until {
                        pending = None;
                    }
                }
            }
        }

        while pending.is_none() && !quit_requested && !stop.load(Ordering::Acquire) {
            let next_act = match driver {
                SimDriver::Script(ref mut q) => q.pop_front(),
                SimDriver::InteractiveFd {
                    ref mut pending_lines,
                    ..
                } => loop {
                    let Some(line) = pending_lines.pop_front() else {
                        break None;
                    };
                    match parse_sim_line(&line) {
                        Ok(Some(act)) => break Some(act),
                        Ok(None) => continue,
                        Err(e) => cprx_err!("SIM_CMD_ERR: {e}"),
                    }
                },
            };
            let Some(act) = next_act else {
                break;
            };
            match act {
                SimAction::WaitClient { timeout_ms } => {
                    if control.client_count() == 0 {
                        pending = Some(PendingStep::WaitClient {
                            deadline: (timeout_ms > 0)
                                .then(|| {
                                    Instant::now().checked_add(Duration::from_millis(timeout_ms))
                                })
                                .flatten(),
                        });
                    }
                }
                SimAction::Sleep { ms } => {
                    if ms > 0
                        && let Some(until) = Instant::now().checked_add(Duration::from_millis(ms))
                    {
                        pending = Some(PendingStep::Sleep { until });
                    }
                }
                other => {
                    quit_requested = state.execute_action(&mut control, other);
                }
            }
        }

        if quit_requested || stop.load(Ordering::Acquire) {
            break;
        }

        let mut timeout_ms: u64 = 100;
        let now = Instant::now();
        if let Some(at) = auto_attach_at {
            timeout_ms =
                timeout_ms.min(at.saturating_duration_since(now).as_millis().max(1) as u64);
        }
        match pending {
            Some(PendingStep::Sleep { until })
            | Some(PendingStep::WaitClient {
                deadline: Some(until),
            }) => {
                timeout_ms =
                    timeout_ms.min(until.saturating_duration_since(now).as_millis().max(1) as u64);
            }
            _ => {}
        }

        pfds.clear();
        let interactive_idx = if let SimDriver::InteractiveFd {
            fd: Some(raw_fd), ..
        } = driver
        {
            pfds.push(libc::pollfd {
                fd: raw_fd,
                events: libc::POLLIN,
                revents: 0,
            });
            Some(0usize)
        } else {
            None
        };
        control.collect_poll_fds(&mut pfds);
        pfds.push(libc::pollfd {
            fd: hid.sock.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
        if let Some(ref gps_srv) = gps {
            pfds.push(libc::pollfd {
                fd: gps_srv.raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }
        let rc = unsafe {
            libc::poll(
                pfds.as_mut_ptr(),
                pfds.len() as libc::nfds_t,
                timeout_ms.min(libc::c_int::MAX as u64) as libc::c_int,
            )
        };
        if rc > 0
            && let Some(idx) = interactive_idx
        {
            driver.read_interactive_if_ready(pfds[idx].revents);
        }
    }

    state.vpu_stream = None;
    state.clear_carplay_incoming();
    cprx_life!(
        "SIM_SHUTDOWN",
        "keyframes={} hid_touch={} hid_knob={} hid_err={} loc_batches={} loc_sentences={} loc_rejected={}",
        state.keyframe_requests,
        state.hid_touch_count,
        state.hid_knob_count,
        state.hid_parse_err_count,
        state.location_tx_batches,
        state.location_tx_sentences,
        state.location_rejected
    );

    Ok(SimRunStats {
        keyframe_requests: state.keyframe_requests,
        hid_touch_count: state.hid_touch_count,
        hid_knob_count: state.hid_knob_count,
        hid_parse_err_count: state.hid_parse_err_count,
        location_tx_batches: state.location_tx_batches,
        location_tx_sentences: state.location_tx_sentences,
        location_rejected: state.location_rejected,
    })
}

pub fn run_sim(cfg: &EnvConfig, stop: &AtomicBool, dump_diag: &AtomicBool) -> ExitCode {
    let driver = if let Some(ref script_path) = cfg.sim_script {
        let src = match fs::read_to_string(script_path) {
            Ok(s) => s,
            Err(e) => {
                cprx_err!("Failed to read --sim-script {}: {e}", script_path.display());
                return ExitCode::FAILURE;
            }
        };
        match parse_sim_script(&src) {
            Ok(actions) => SimDriver::Script(VecDeque::from(actions)),
            Err((line, msg)) => {
                cprx_err!(
                    "Invalid --sim-script {} line {line}: {msg}",
                    script_path.display()
                );
                return ExitCode::FAILURE;
            }
        }
    } else {
        SimDriver::interactive_fd(libc::STDIN_FILENO)
    };

    match run_sim_loop(cfg, driver, stop, dump_diag) {
        Ok(_) => ExitCode::SUCCESS,
        Err(e) => {
            cprx_err!("Simulator error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read};
    use std::os::unix::net::UnixListener;
    use std::sync::Arc;
    use std::thread;

    fn temp_sim_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "cprxd-sim-{label}-{}-{}",
            std::process::id(),
            log::mono_us()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sim_cfg(dir: &Path) -> EnvConfig {
        let mut cfg = EnvConfig::from_env();
        cfg.sim_mode = true;
        cfg.run_dir = dir.to_path_buf();
        cfg.control_sock = dir.join("control.sock");
        cfg.hid_sock = dir.join("hid.sock");
        cfg.gps_sock = dir.join("gps.sock");
        cfg.vpu_stream_sock = dir.join("vpu-stream.sock");
        cfg
    }

    fn wait_for_path(path: &Path) {
        for _ in 0..200 {
            if path.exists() {
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("timed out waiting for socket {}", path.display());
    }

    fn connect_control_with_retry(path: &Path) -> UnixStream {
        let mut last_err = None;
        for _ in 0..200 {
            match UnixStream::connect(path) {
                Ok(s) => return s,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::NotFound
                            | io::ErrorKind::ConnectionRefused
                            | io::ErrorKind::Interrupted
                    ) =>
                {
                    last_err = Some(e);
                    thread::sleep(Duration::from_millis(10));
                }
                Err(e) => panic!("connect {} failed: {e}", path.display()),
            }
        }
        panic!(
            "timed out connecting to {} (last_err={last_err:?})",
            path.display()
        );
    }

    fn read_event(reader: &mut BufReader<UnixStream>) -> serde_json::Value {
        let mut line = String::new();
        let n = reader.read_line(&mut line).expect("read NDJSON event line");
        assert!(n > 0, "unexpected EOF waiting for simulator event");
        serde_json::from_str(&line).expect("valid JSON event")
    }

    fn send_cmd(stream: &mut UnixStream, cmd_json: &str) {
        let line = format!("{{\"v\":1,\"ts_ms\":1000,\"cmd\":{cmd_json}}}\n");
        stream.write_all(line.as_bytes()).unwrap();
        stream.flush().unwrap();
    }

    #[test]
    fn dsl_parser_supports_quotes_comments_maneuvers_and_rejects_bad_lines() {
        let script = r#"
            # Comment line
            wait-client 2500
            attach "Road Test Phone" 02:AA:BB:CC:DD:01 # inline comment
            call ringing "Alex Driver"
            call held 'Jane Doe'
            alt-audio on
            route-guidance active roundabout_exit:2 250 "Main St" --current-road "Oak Ave" --dest "City Airport" --speed-limit 80 --eta 420
            route-guidance active 1 120 "Oak Ave"
            route-guidance active --dest 'Harbor Pier' --eta 95
            route-guidance inactive
            oem-exit
            radio-priority wifi
            radio-priority balanced
            location on
            location on gga rmc
            location on GPGGA GpHdT
            location off
            speech recognizing
            time 1765315200000 -360 0
            time off
            pairing on
            sleep 10
            disconnect
            quit
        "#;
        let acts = parse_sim_script(script).expect("valid script must parse");
        assert_eq!(acts.len(), 23);
        assert_eq!(acts[0], SimAction::WaitClient { timeout_ms: 2500 });
        assert_eq!(
            acts[1],
            SimAction::Attach {
                device_name: "Road Test Phone".into(),
                bt_mac: "02:AA:BB:CC:DD:01".into(),
            }
        );
        assert_eq!(
            acts[2],
            SimAction::Call {
                status: CallStatus::Incoming,
                caller: Some("Alex Driver".into()),
            }
        );
        assert_eq!(
            acts[5],
            SimAction::RouteGuidance {
                state: CarPlayRouteState::Active,
                maneuver: CarPlayManeuverType::RoundaboutExit { exit_number: 2 },
                raw_code: None,
                distance_m: Some(250),
                road_name: Some("Main St".into()),
                current_road_name: Some("Oak Ave".into()),
                destination_name: Some("City Airport".into()),
                speed_limit_kph: Some(80),
                eta_seconds: Some(420),
            }
        );
        assert_eq!(
            acts[6],
            SimAction::RouteGuidance {
                state: CarPlayRouteState::Active,
                maneuver: CarPlayManeuverType::Left,
                raw_code: Some(1),
                distance_m: Some(120),
                road_name: Some("Oak Ave".into()),
                current_road_name: None,
                destination_name: None,
                speed_limit_kph: None,
                eta_seconds: None,
            }
        );
        assert_eq!(
            acts[7],
            SimAction::RouteGuidance {
                state: CarPlayRouteState::Active,
                maneuver: CarPlayManeuverType::Straight,
                raw_code: None,
                distance_m: None,
                road_name: None,
                current_road_name: None,
                destination_name: Some("Harbor Pier".into()),
                speed_limit_kph: None,
                eta_seconds: Some(95),
            }
        );
        assert_eq!(
            acts[12],
            SimAction::Location {
                active: true,
                mask: LocationMask {
                    gpgga: true,
                    gprmc: true,
                    gphdt: true,
                },
            }
        );
        assert_eq!(
            acts[13],
            SimAction::Location {
                active: true,
                mask: LocationMask {
                    gpgga: true,
                    gprmc: true,
                    gphdt: false,
                },
            }
        );
        assert_eq!(
            acts[14],
            SimAction::Location {
                active: true,
                mask: LocationMask {
                    gpgga: true,
                    gprmc: false,
                    gphdt: true,
                },
            }
        );
        assert_eq!(
            acts[15],
            SimAction::Location {
                active: false,
                mask: LocationMask::default(),
            }
        );
        assert_eq!(acts[22], SimAction::Quit);

        // Fail-closed error cases
        assert!(parse_sim_line("bogus-cmd").is_err());
        assert!(parse_sim_line("attach \"unterminated").is_err());
        assert!(parse_sim_line("sleep nope").is_err());
        assert!(parse_sim_line("pairing maybe").is_err());
        assert!(parse_sim_line("call exploding").is_err());
        assert!(parse_sim_line("location").is_err());
        assert!(parse_sim_line("location maybe").is_err());
        assert!(parse_sim_line("location off gga").is_err());
        assert!(parse_sim_line("location on vtg").is_err());
        assert!(parse_sim_line("location on bogus").is_err());
        assert!(parse_sim_line("location on \"\"").is_err());
        assert!(parse_sim_line("route-guidance").is_err());
        assert!(parse_sim_line("route-guidance active 99").is_err());
        assert!(parse_sim_line("route-guidance active roundabout_exit:0").is_err());
        assert!(parse_sim_line("route-guidance active --bogus foo").is_err());
        assert!(parse_sim_line("route-guidance active --dest").is_err());
        assert!(parse_sim_line("route-guidance active --dest --eta 10").is_err());
        assert!(parse_sim_line("route-guidance active --current-road \"\"").is_err());
        assert!(parse_sim_line("route-guidance active --dest A --dest B").is_err());
        assert!(parse_sim_line("route-guidance active --speed-limit -5").is_err());
        assert!(parse_sim_line("route-guidance active --speed-limit 70000").is_err());
        assert!(parse_sim_line("route-guidance active --eta nope").is_err());
        assert!(parse_sim_line("route-guidance active --eta 10 --eta 20").is_err());
        assert!(parse_sim_line("route-guidance active --dest \"Airport\" left").is_err());
        assert!(parse_sim_line("route-guidance active left 10 \"Main\" extra").is_err());
        assert!(parse_sim_line("radio-priority ultra").is_err());
        assert!(parse_sim_line("disconnect extra").is_err());
        assert!(parse_sim_line("time off 123").is_err());
    }

    #[test]
    fn sim_script_full_lifecycle_control_hid_vpu_and_cleanup() {
        let dir = temp_sim_dir("full");
        let cfg = sim_cfg(&dir);

        // Bind a mock VPU stream listener to verify Annex-B keyframe delivery + EOF on disconnect.
        let vpu_listener = UnixListener::bind(&cfg.vpu_stream_sock).unwrap();
        vpu_listener.set_nonblocking(false).unwrap();
        let vpu_rx_handle = thread::spawn(move || {
            let (mut conn, _) = vpu_listener.accept().unwrap();
            conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut frames = Vec::new();
            let mut hdr = [0u8; 4];
            loop {
                match conn.read_exact(&mut hdr) {
                    Ok(()) => {
                        let len = u32::from_le_bytes(hdr) as usize;
                        let mut payload = vec![0u8; len];
                        conn.read_exact(&mut payload).unwrap();
                        frames.push(payload);
                    }
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => break,
                    Err(e) => panic!("unexpected VPU read error: {e}"),
                }
            }
            frames
        });

        let script = r#"
            wait-client 5000
            attach "Road Test Phone" 02:AA:BB:CC:DD:01
            call ringing "Alex Driver"
            call active "Alex Driver"
            call idle
            alt-audio on
            route-guidance active roundabout_exit:2 250 "Main St" --current-road "Oak Ave" --dest "City Airport" --speed-limit 80 --eta 420
            alt-audio off
            route-guidance inactive
            oem-exit
            radio-priority balanced
            sleep 250
            disconnect
            quit
        "#;
        let actions = parse_sim_script(script).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let dump = Arc::new(AtomicBool::new(false));
        let cfg_bg = cfg.clone();
        let stop_bg = Arc::clone(&stop);
        let dump_bg = Arc::clone(&dump);

        let sim_handle = thread::spawn(move || {
            run_sim_loop(
                &cfg_bg,
                SimDriver::Script(VecDeque::from(actions)),
                &stop_bg,
                &dump_bg,
            )
            .unwrap()
        });

        wait_for_path(&cfg.hid_sock);
        let client = connect_control_with_retry(&cfg.control_sock);
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut writer = client.try_clone().unwrap();
        let mut reader = BufReader::new(client);

        // 1. Verify canonical initial snapshot on connect
        let e0 = read_event(&mut reader);
        assert_eq!(e0["v"], 1);
        assert_eq!(e0["event"]["type"], "hello");
        let e1 = read_event(&mut reader);
        assert_eq!(e1["event"]["type"], "radio_priority");
        assert_eq!(e1["event"]["wifi_priority"], false);
        let e2 = read_event(&mut reader);
        assert_eq!(e2["event"]["type"], "session_state");
        assert_eq!(e2["event"]["connected"], false);
        let e3 = read_event(&mut reader);
        assert_eq!(e3["event"]["type"], "modes_changed");
        assert_eq!(e3["event"]["snapshot"]["carplay_connected"], false);

        // 2. Verify scripted attach -> call -> alt-audio -> route-guidance -> oem-exit -> radio-priority
        let mut seen = Vec::new();
        for _ in 0..17 {
            seen.push(read_event(&mut reader));
        }
        assert!(seen.iter().any(|e| {
            e["event"]["type"] == "session_state"
                && e["event"]["connected"] == true
                && e["event"]["device_name"] == "Road Test Phone"
                && e["event"]["bt_mac"] == "02:AA:BB:CC:DD:01"
                && e["event"]["peer_ip"] == "192.0.2.10"
        }));
        assert!(seen.iter().any(|e| {
            e["event"]["type"] == "call_state"
                && e["event"]["call"]["status"] == "incoming"
                && e["event"]["call"]["display_name"] == "Alex Driver"
        }));
        assert!(seen.iter().any(|e| {
            e["event"]["type"] == "call_state"
                && e["event"]["call"]["status"] == "active"
                && e["event"]["call"]["started_mono_ms"].as_u64().is_some()
        }));
        assert!(
            seen.iter().any(|e| {
                e["event"]["type"] == "alt_audio_state" && e["event"]["active"] == true
            })
        );
        let rg_evt = seen
            .iter()
            .find(|e| {
                e["event"]["type"] == "route_guidance"
                    && e["event"]["guidance"]["route_state"] == "active"
            })
            .expect("expected active route_guidance event");
        let parsed_rg: CarPlayRouteGuidance =
            serde_json::from_value(rg_evt["event"]["guidance"].clone())
                .expect("sim route_guidance must deserialize as production CarPlayRouteGuidance");
        assert_eq!(parsed_rg.route_state, CarPlayRouteState::Active);
        assert_eq!(
            parsed_rg.maneuver,
            CarPlayManeuverType::RoundaboutExit { exit_number: 2 }
        );
        assert_eq!(parsed_rg.distance_to_maneuver_m, Some(250));
        assert_eq!(parsed_rg.road_name.as_deref(), Some("Main St"));
        assert_eq!(parsed_rg.current_road_name.as_deref(), Some("Oak Ave"));
        assert_eq!(parsed_rg.destination_name.as_deref(), Some("City Airport"));
        assert_eq!(parsed_rg.speed_limit_kph, Some(80));
        assert_eq!(parsed_rg.eta_seconds, Some(420));
        assert!(seen.iter().any(|e| {
            e["event"]["type"] == "modes_changed"
                && e["event"]["snapshot"]["carplay_connected"] == true
                && e["event"]["snapshot"]["screen_owner"] == "accessory"
                && e["event"]["snapshot"]["screen_borrowed"] == true
        }));
        assert_eq!(seen.last().unwrap()["event"]["type"], "radio_priority");
        assert_eq!(seen.last().unwrap()["event"]["wifi_priority"], false);
        assert!(dir.join("carplay-incoming").exists());

        // 3. Exercise live client commands during the sleep window
        send_cmd(&mut writer, r#"{"type":"set_night_mode","enabled":true}"#);
        send_cmd(
            &mut writer,
            r#"{"type":"change_modes","request":{"screen":{"transfer":"borrow","entity":"accessory","reason":"reverseCamera"},"main_audio":{"transfer":"take","entity":"accessory"}}}"#,
        );
        send_cmd(&mut writer, r#"{"type":"request_keyframe"}"#);
        send_cmd(&mut writer, r#"{"type":"request_ui","url":"maps:"}"#);
        send_cmd(
            &mut writer,
            r#"{"type":"send_hid","action":{"kind":"playPausePulse"}}"#,
        );
        send_cmd(&mut writer, r#"{"type":"set_nav_gain","gain_db":-3.0}"#);
        send_cmd(
            &mut writer,
            r#"{"type":"set_nav_split","enabled":true,"hold":false}"#,
        );
        send_cmd(&mut writer, r#"{"type":"dump_diag"}"#);

        // 4. Exercise real hid.sock parser: valid T / MT / K + fail-closed invalid datagrams
        let hid_tx = UnixDatagram::unbound().unwrap();
        hid_tx.send_to(b"T 1 400 240", &cfg.hid_sock).unwrap();
        hid_tx
            .send_to(b"MT 2 0 1 100 100 1 1 300 200", &cfg.hid_sock)
            .unwrap();
        hid_tx.send_to(b"K 0 0 0 0 0 1", &cfg.hid_sock).unwrap();
        hid_tx.send_to(b"M take", &cfg.hid_sock).unwrap();
        hid_tx.send_to(b"T 1 9999 9999", &cfg.hid_sock).unwrap();
        hid_tx.send_to(&[0xFF, 0xFE, 0x00], &cfg.hid_sock).unwrap();

        // Drain all remaining events until scripted disconnect + quit closes the socket cleanly.
        let mut tail = Vec::new();
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).unwrap();
            if n == 0 {
                break;
            }
            tail.push(serde_json::from_str::<serde_json::Value>(&line).unwrap());
        }

        assert!(
            tail.iter().any(|e| {
                e["event"]["type"] == "night_mode_ack" && e["event"]["enabled"] == true
            })
        );
        assert!(tail.iter().any(|e| {
            e["event"]["type"] == "modes_changed"
                && e["event"]["snapshot"]["reverse_active"] == true
                && e["event"]["snapshot"]["main_audio_owner"] == "accessory"
        }));
        assert!(tail.iter().any(|e| {
            e["event"]["type"] == "modes_changed"
                && e["event"]["snapshot"]["screen_owner"] == "controller"
                && e["event"]["snapshot"]["reverse_active"] == false
        }));
        assert!(tail.iter().any(|e| e["event"]["type"] == "diag_dump"));
        assert!(tail.iter().any(|e| {
            e["event"]["type"] == "session_state" && e["event"]["connected"] == false
        }));

        let stats = sim_handle.join().unwrap();
        assert_eq!(stats.keyframe_requests, 1);
        assert_eq!(stats.hid_touch_count, 2);
        assert_eq!(stats.hid_knob_count, 1);
        assert_eq!(stats.hid_parse_err_count, 3);

        // Verify VPU received 2 framed Annex-B IDR keyframes (attach + request_keyframe) and clean EOF
        let vpu_frames = vpu_rx_handle.join().unwrap();
        assert_eq!(vpu_frames.len(), 2);
        assert_eq!(vpu_frames[0], SYNTHETIC_H264_IDR);
        assert_eq!(vpu_frames[1], SYNTHETIC_H264_IDR);

        // Verify clean socket & wake-file cleanup on exit
        assert!(!cfg.control_sock.exists());
        assert!(!cfg.hid_sock.exists());
        assert!(!cfg.gps_sock.exists());
        assert!(!dir.join("carplay-incoming").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sim_auto_attach_interactive_eof_stays_alive_and_handles_pairing_and_disconnect_cmds() {
        let dir = temp_sim_dir("auto");
        let mut cfg = sim_cfg(&dir);
        cfg.sim_auto_attach = true;

        // Create a pipe whose write end is closed immediately (simulates `</dev/null` EOF).
        let mut pipe_fds = [-1 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);
        unsafe { libc::close(pipe_fds[1]) };
        let read_fd = pipe_fds[0];

        let stop = Arc::new(AtomicBool::new(false));
        let dump = Arc::new(AtomicBool::new(false));
        let cfg_bg = cfg.clone();
        let stop_bg = Arc::clone(&stop);
        let dump_bg = Arc::clone(&dump);

        let sim_handle = thread::spawn(move || {
            let res = run_sim_loop(
                &cfg_bg,
                SimDriver::interactive_fd(read_fd),
                &stop_bg,
                &dump_bg,
            );
            unsafe { libc::close(read_fd) };
            res.unwrap()
        });

        let client = connect_control_with_retry(&cfg.control_sock);
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut writer = client.try_clone().unwrap();
        let mut reader = BufReader::new(client);

        // Drain initial 4 events (hello, radio_priority, session_state, modes_changed)
        for _ in 0..4 {
            let _ = read_event(&mut reader);
        }

        // Auto-attach fires ~100 ms later even though interactive stdin hit EOF!
        let mut attached = false;
        for _ in 0..3 {
            let ev = read_event(&mut reader);
            if ev["event"]["type"] == "session_state" && ev["event"]["connected"] == true {
                attached = true;
            }
        }
        assert!(
            attached,
            "--sim-auto-attach must attach ~100 ms after client connect"
        );

        // SetPairingMode(true) disconnects live session
        send_cmd(&mut writer, r#"{"type":"set_pairing_mode","active":true}"#);
        let mut saw_disc = false;
        for _ in 0..3 {
            let ev = read_event(&mut reader);
            if ev["event"]["type"] == "session_state" && ev["event"]["connected"] == false {
                saw_disc = true;
            }
        }
        assert!(saw_disc);

        // ConnectSession re-attaches, then ForgetDevice disconnects
        send_cmd(&mut writer, r#"{"type":"connect_session"}"#);
        let mut saw_reattach = false;
        for _ in 0..3 {
            let ev = read_event(&mut reader);
            if ev["event"]["type"] == "session_state" && ev["event"]["connected"] == true {
                saw_reattach = true;
            }
        }
        assert!(saw_reattach);

        send_cmd(&mut writer, r#"{"type":"forget_device"}"#);
        let mut saw_forget_disc = false;
        for _ in 0..3 {
            let ev = read_event(&mut reader);
            if ev["event"]["type"] == "session_state" && ev["event"]["connected"] == false {
                saw_forget_disc = true;
            }
        }
        assert!(saw_forget_disc);

        // ConnectSession + ClearPairings
        send_cmd(
            &mut writer,
            r#"{"type":"connect_session","bt_mac":"02:00:00:00:00:99"}"#,
        );
        for _ in 0..3 {
            let _ = read_event(&mut reader);
        }
        send_cmd(&mut writer, r#"{"type":"clear_pairings"}"#);
        let mut saw_clear_disc = false;
        for _ in 0..3 {
            let ev = read_event(&mut reader);
            if ev["event"]["type"] == "session_state" && ev["event"]["connected"] == false {
                saw_clear_disc = true;
            }
        }
        assert!(saw_clear_disc);

        // Clean shutdown via stop flag
        stop.store(true, Ordering::SeqCst);
        let _ = sim_handle.join().unwrap();
        assert!(!cfg.control_sock.exists());
        assert!(!cfg.hid_sock.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sim_wait_client_times_out_fail_closed() {
        let dir = temp_sim_dir("timeout");
        let cfg = sim_cfg(&dir);
        let stop = AtomicBool::new(false);
        let dump = AtomicBool::new(false);
        let actions = parse_sim_script("wait-client 50\nquit\n").unwrap();

        let res = run_sim_loop(
            &cfg,
            SimDriver::Script(VecDeque::from(actions)),
            &stop,
            &dump,
        );
        assert!(res.is_err());
        assert!(!cfg.control_sock.exists());
        assert!(!cfg.hid_sock.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sim_interactive_pipe_handles_live_triggers_and_ignores_bad_lines() {
        let dir = temp_sim_dir("interactive");
        let cfg = sim_cfg(&dir);

        let mut pipe_fds = [-1 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);
        let (read_fd, write_fd) = (pipe_fds[0], pipe_fds[1]);

        let stop = Arc::new(AtomicBool::new(false));
        let dump = Arc::new(AtomicBool::new(false));
        let cfg_bg = cfg.clone();
        let stop_bg = Arc::clone(&stop);
        let dump_bg = Arc::clone(&dump);

        let sim_handle = thread::spawn(move || {
            let res = run_sim_loop(
                &cfg_bg,
                SimDriver::interactive_fd(read_fd),
                &stop_bg,
                &dump_bg,
            );
            unsafe { libc::close(read_fd) };
            res.unwrap()
        });

        let client = connect_control_with_retry(&cfg.control_sock);
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut reader = BufReader::new(client);
        for _ in 0..4 {
            let _ = read_event(&mut reader);
        }

        // Write a malformed line (must be rejected fail-closed without exiting), then valid commands.
        let payload =
            b"not-a-real-cmd\nattach \"Pipe Phone\" 02:11:22:33:44:55\nalt-audio on\nquit\n";
        let written = unsafe {
            libc::write(
                write_fd,
                payload.as_ptr() as *const libc::c_void,
                payload.len(),
            )
        };
        assert_eq!(written as usize, payload.len());
        unsafe { libc::close(write_fd) };

        let mut events = Vec::new();
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).unwrap();
            if n == 0 {
                break;
            }
            events.push(serde_json::from_str::<serde_json::Value>(&line).unwrap());
        }
        assert!(events.iter().any(|e| {
            e["event"]["type"] == "session_state"
                && e["event"]["connected"] == true
                && e["event"]["device_name"] == "Pipe Phone"
        }));
        assert!(
            events.iter().any(|e| {
                e["event"]["type"] == "alt_audio_state" && e["event"]["active"] == true
            })
        );

        let _ = sim_handle.join().unwrap();
        assert!(!cfg.control_sock.exists());
        assert!(!cfg.hid_sock.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sim_audit_regressions_disconnected_change_modes_reattach_outgoing_call_and_oversized_line() {
        let dir = temp_sim_dir("regressions");
        let cfg = sim_cfg(&dir);

        let mut pipe_fds = [-1 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);
        let (read_fd, write_fd) = (pipe_fds[0], pipe_fds[1]);

        let stop = Arc::new(AtomicBool::new(false));
        let dump = Arc::new(AtomicBool::new(false));
        let cfg_bg = cfg.clone();
        let stop_bg = Arc::clone(&stop);
        let dump_bg = Arc::clone(&dump);

        let sim_handle = thread::spawn(move || {
            let res = run_sim_loop(
                &cfg_bg,
                SimDriver::interactive_fd(read_fd),
                &stop_bg,
                &dump_bg,
            );
            unsafe { libc::close(read_fd) };
            res.unwrap()
        });

        let client = connect_control_with_retry(&cfg.control_sock);
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut writer = client.try_clone().unwrap();
        let mut reader = BufReader::new(client);
        for _ in 0..4 {
            let _ = read_event(&mut reader);
        }

        // P2-1: ChangeModes while disconnected MUST be a silent no-op (matching continuity.rs:100).
        send_cmd(
            &mut writer,
            r#"{"type":"change_modes","request":{"screen":{"transfer":"take","entity":"controller"}}}"#,
        );
        send_cmd(&mut writer, r#"{"type":"set_night_mode","enabled":true}"#);
        let ev_after_disc_cm = read_event(&mut reader);
        assert_eq!(
            ev_after_disc_cm["event"]["type"], "night_mode_ack",
            "disconnected change_modes must not emit modes_changed"
        );

        // P2-3: Oversized interactive line (> 4096 B) must be rejected fail-closed (never truncated & executed!).
        let write_pipe = |bytes: &[u8]| {
            let mut off = 0usize;
            while off < bytes.len() {
                let rc = unsafe {
                    libc::write(
                        write_fd,
                        bytes[off..].as_ptr() as *const libc::c_void,
                        bytes.len() - off,
                    )
                };
                assert!(rc > 0, "pipe write failed");
                off += rc as usize;
            }
        };
        let mut huge_line = String::from("attach ");
        huge_line.push_str(&"A".repeat(MAX_STDIN_LINE_BYTES + 64));
        huge_line.push('\n');
        write_pipe(huge_line.as_bytes());
        write_pipe(b"radio-priority wifi\n");
        let ev_after_huge = read_event(&mut reader);
        assert_eq!(
            ev_after_huge["event"]["type"], "radio_priority",
            "oversized attach line must be dropped fail-closed without attaching"
        );

        // Nit 1 + P2-2: Outgoing call preserves direction="outgoing" on dialing -> active, and
        // re-attaching PhoneB while PhoneA has active call + guidance + alt-audio cleanly clears
        // all stale state before attaching PhoneB.
        write_pipe(
            b"attach \"Phone A\" 02:00:00:00:00:0A\n\
              call dialing \"Mom\"\n\
              call active\n\
              alt-audio on\n\
              route-guidance active left 100 \"Main St\"\n\
              attach \"Phone B\" 02:00:00:00:00:0B\n",
        );

        let mut saw_outgoing_active = false;
        let mut saw_phone_b_modes = false;
        let mut saw_reattach_clears = (false, false, false); // (alt_false, call_idle, rg_not_set)
        for _ in 0..32 {
            let ev = read_event(&mut reader);
            let et = ev["event"]["type"].as_str().unwrap_or("");
            if et == "call_state" && ev["event"]["call"]["status"] == "active" {
                assert_eq!(
                    ev["event"]["call"]["direction"], "outgoing",
                    "outgoing call must preserve direction=outgoing across dialing -> active"
                );
                saw_outgoing_active = true;
            }
            if saw_outgoing_active {
                if et == "alt_audio_state" && ev["event"]["active"] == false {
                    saw_reattach_clears.0 = true;
                }
                if et == "call_state" && ev["event"]["call"]["status"] == "idle" {
                    saw_reattach_clears.1 = true;
                }
                if et == "route_guidance" && ev["event"]["guidance"]["route_state"] == "not_set" {
                    saw_reattach_clears.2 = true;
                }
                if et == "session_state"
                    && ev["event"]["connected"] == true
                    && ev["event"]["device_name"] == "Phone B"
                {
                    let modes_ev = read_event(&mut reader);
                    assert_eq!(modes_ev["event"]["type"], "modes_changed");
                    assert_eq!(modes_ev["event"]["snapshot"]["carplay_connected"], true);
                    assert!(modes_ev["event"]["snapshot"]["phone_call"].is_null());
                    assert!(modes_ev["event"]["snapshot"]["turn_by_turn"].is_null());
                    saw_phone_b_modes = true;
                    break;
                }
            }
        }
        assert!(saw_outgoing_active);
        assert_eq!(saw_reattach_clears, (true, true, true));
        assert!(saw_phone_b_modes);

        // A freshly connecting 2nd client must receive ONLY the clean Phone B snapshot (no stale
        // call_state / route_guidance / alt_audio_state leaked from Phone A!).
        let client2 = UnixStream::connect(&cfg.control_sock).unwrap();
        client2
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut writer2 = client2.try_clone().unwrap();
        let mut reader2 = BufReader::new(client2);
        assert_eq!(read_event(&mut reader2)["event"]["type"], "hello");
        assert_eq!(read_event(&mut reader2)["event"]["type"], "radio_priority");
        let c2_sess = read_event(&mut reader2);
        assert_eq!(c2_sess["event"]["type"], "session_state");
        assert_eq!(c2_sess["event"]["device_name"], "Phone B");
        assert_eq!(read_event(&mut reader2)["event"]["type"], "modes_changed");
        send_cmd(&mut writer2, r#"{"type":"set_night_mode","enabled":false}"#);
        assert_eq!(
            read_event(&mut reader2)["event"]["type"],
            "night_mode_ack",
            "newly connected client must not receive stale Phone A substates"
        );

        write_pipe(b"quit\n");
        unsafe { libc::close(write_fd) };
        let _ = sim_handle.join().unwrap();
        assert!(!cfg.control_sock.exists());
        assert!(!cfg.hid_sock.exists());
        assert!(!dir.join("carplay-incoming").exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sim_drop_cleans_carplay_incoming_on_early_wait_client_timeout() {
        let dir = temp_sim_dir("early-drop");
        let cfg = sim_cfg(&dir);
        let stop = AtomicBool::new(false);
        let dump = AtomicBool::new(false);
        // Attach before waiting for a client that never arrives -> early Err return must still
        // clean up `carplay-incoming` via SimState::drop!
        let actions = parse_sim_script("attach\nwait-client 30\nquit\n").unwrap();
        let res = run_sim_loop(
            &cfg,
            SimDriver::Script(VecDeque::from(actions)),
            &stop,
            &dump,
        );
        assert!(res.is_err());
        assert!(!dir.join("carplay-incoming").exists());
        assert!(!cfg.control_sock.exists());
        assert!(!cfg.hid_sock.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sim_bind_error_includes_path_io_error_and_unix_path_max_hint() {
        let short = PathBuf::from("/tmp/cprxd-sim/control.sock");
        let io_err = io::Error::new(io::ErrorKind::PermissionDenied, "permission denied");
        let short_msg = format_sim_bind_error("control.sock", &short, &io_err);
        assert!(short_msg.contains("/tmp/cprxd-sim/control.sock"));
        assert!(short_msg.contains("permission denied"));
        assert!(!short_msg.contains("UNIX_PATH_MAX"));

        let long_path = PathBuf::from(format!("/tmp/{}/control.sock", "a".repeat(95)));
        let long_err = io::Error::new(io::ErrorKind::InvalidInput, "path must be shorter");
        let long_msg = format_sim_bind_error("control.sock", &long_path, &long_err);
        assert!(long_msg.contains("control.sock"));
        assert!(long_msg.contains("path must be shorter"));
        assert!(long_msg.contains("UNIX_PATH_MAX"));
        assert!(long_msg.contains("--run-dir /tmp/cprxd-sim"));
    }

    fn mk_nmea(body: &str) -> String {
        format!("${body}*{:02X}", cprx_iap2::nmea::nmea_xor_checksum(body))
    }

    #[test]
    fn sim_location_forwarder_rate_limit_mask_rejection_and_reset_unit() {
        let dir = temp_sim_dir("loc-unit");
        let cfg = sim_cfg(&dir);
        let mut state = SimState::new(&cfg);
        let mut srv = ControlServer::bind(&cfg.control_sock).unwrap();

        let gngga = mk_nmea("GNGGA,083527.00,3723.2475,N,12158.3416,W,1,09,0.9,25.4,M,-30.1,M,,");
        let gnrmc = mk_nmea("GNRMC,083527.00,A,3723.2475,N,12158.3416,W,0.0,0.0,161226,,,A");
        let gphdt = mk_nmea("GPHDT,180.5,T");
        let t0 = Instant::now();

        // 1. Inactive: both valid and invalid NMEA fail closed silently (0 batches, 0 rejected)
        state.handle_ipc_location(&[gngga.clone(), "$GPGGA,BAD*00".into()], t0);
        state.handle_gps_datagram(b"NOT_NMEA\r\n", t0);
        assert_eq!(state.location_tx_batches, 0);
        assert_eq!(state.location_tx_sentences, 0);
        assert_eq!(state.location_rejected, 0);

        // 2. Selective `location on gga rmc`: GGA+RMC forward, HDT filtered out silently
        state.execute_action(
            &mut srv,
            SimAction::Location {
                active: true,
                mask: LocationMask {
                    gpgga: true,
                    gprmc: true,
                    gphdt: false,
                },
            },
        );
        state.handle_ipc_location(&[gngga.clone(), gnrmc.clone(), gphdt.clone()], t0);
        assert_eq!(state.location_tx_batches, 1);
        assert_eq!(state.location_tx_sentences, 2);
        assert_eq!(state.location_rejected, 0);

        // 3. <= 2 Hz per-kind rate limit: repeat GGA at +200 ms dropped; GGA at +500 ms forwards
        state.handle_ipc_location(
            std::slice::from_ref(&gngga),
            t0 + Duration::from_millis(200),
        );
        assert_eq!(state.location_tx_batches, 1);
        assert_eq!(state.location_tx_sentences, 2);

        state.handle_ipc_location(
            std::slice::from_ref(&gngga),
            t0 + Duration::from_millis(500),
        );
        assert_eq!(state.location_tx_batches, 2);
        assert_eq!(state.location_tx_sentences, 3);

        // 4. Enable GPHDT without resetting GGA/RMC timers -> GPHDT delivers immediately at +550 ms
        //    while GGA stays throttled (< 500 ms since +500 ms)!
        state.execute_action(
            &mut srv,
            SimAction::Location {
                active: true,
                mask: LocationMask {
                    gpgga: true,
                    gprmc: true,
                    gphdt: true,
                },
            },
        );
        state.handle_ipc_location(
            &[gngga.clone(), gphdt.clone()],
            t0 + Duration::from_millis(550),
        );
        assert_eq!(state.location_tx_batches, 3);
        assert_eq!(state.location_tx_sentences, 4);

        // 5. Bad checksum + malformed gps.sock datagram increment location_rejected
        state.handle_ipc_location(&["$GPGGA,BAD*00".into()], t0 + Duration::from_millis(600));
        assert_eq!(state.location_rejected, 1);
        state.handle_gps_datagram(&[0xFF, 0xFE], t0 + Duration::from_millis(610));
        assert_eq!(state.location_rejected, 2);

        // 6. `location off` resets forwarder -> re-arming `location on` lets GGA forward immediately
        //    even inside the old 500 ms window (at +650 ms, only 150 ms after last GGA at +500 ms).
        state.execute_action(
            &mut srv,
            SimAction::Location {
                active: false,
                mask: LocationMask::default(),
            },
        );
        state.handle_ipc_location(
            std::slice::from_ref(&gngga),
            t0 + Duration::from_millis(640),
        );
        assert_eq!(state.location_tx_batches, 3);

        state.execute_action(
            &mut srv,
            SimAction::Location {
                active: true,
                mask: LocationMask {
                    gpgga: true,
                    gprmc: true,
                    gphdt: true,
                },
            },
        );
        state.handle_ipc_location(
            std::slice::from_ref(&gngga),
            t0 + Duration::from_millis(650),
        );
        assert_eq!(state.location_tx_batches, 4);
        assert_eq!(state.location_tx_sentences, 5);

        // 7. Attach resets any pre-existing location state cleanly (matching production on_session_live)
        state.attach(&mut srv, "Phone".into(), DEFAULT_BT_MAC.into());
        assert!(!state.location_active);
        assert_eq!(state.location_mask, LocationMask::default());
        state.handle_ipc_location(&[gngga], t0 + Duration::from_millis(700));
        assert_eq!(state.location_tx_batches, 4);

        drop(srv);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sim_location_real_sockets_ipc_gps_sock_replay_and_disconnect_reset() {
        let dir = temp_sim_dir("loc-sockets");
        let cfg = sim_cfg(&dir);

        let mut pipe_fds = [-1 as libc::c_int; 2];
        assert_eq!(unsafe { libc::pipe(pipe_fds.as_mut_ptr()) }, 0);
        let (read_fd, write_fd) = (pipe_fds[0], pipe_fds[1]);

        let stop = Arc::new(AtomicBool::new(false));
        let dump = Arc::new(AtomicBool::new(false));
        let cfg_bg = cfg.clone();
        let stop_bg = Arc::clone(&stop);
        let dump_bg = Arc::clone(&dump);

        let sim_handle = thread::spawn(move || {
            let res = run_sim_loop(
                &cfg_bg,
                SimDriver::interactive_fd(read_fd),
                &stop_bg,
                &dump_bg,
            );
            unsafe { libc::close(read_fd) };
            res.unwrap()
        });

        wait_for_path(&cfg.gps_sock);
        let client = connect_control_with_retry(&cfg.control_sock);
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut writer = client.try_clone().unwrap();
        let mut reader = BufReader::new(client);
        for _ in 0..4 {
            let _ = read_event(&mut reader);
        }

        let write_pipe = |s: &str| {
            let bytes = s.as_bytes();
            let rc = unsafe {
                libc::write(write_fd, bytes.as_ptr() as *const libc::c_void, bytes.len())
            };
            assert_eq!(rc as usize, bytes.len());
        };
        let barrier = |w: &mut UnixStream, r: &mut BufReader<UnixStream>, enabled: bool| {
            send_cmd(
                w,
                &format!(r#"{{"type":"set_night_mode","enabled":{enabled}}}"#),
            );
            loop {
                let ev = read_event(r);
                if ev["event"]["type"] == "night_mode_ack" && ev["event"]["enabled"] == enabled {
                    break;
                }
            }
        };

        let gngga = mk_nmea("GNGGA,083527.00,3723.2475,N,12158.3416,W,1,09,0.9,25.4,M,-30.1,M,,");
        let gnrmc = mk_nmea("GNRMC,083527.00,A,3723.2475,N,12158.3416,W,0.0,0.0,161226,,,A");
        let gphdt = mk_nmea("GPHDT,180.5,T");
        let gps_tx = UnixDatagram::unbound().unwrap();

        // 1. Attach session; while location is inactive, SendLocation & gps.sock drop silently
        write_pipe("attach \"Nav Phone\" 02:AA:BB:CC:DD:22\n");
        for _ in 0..3 {
            let _ = read_event(&mut reader);
        }
        gps_tx
            .send_to(format!("{gngga}\r\nBAD_LINE\r\n").as_bytes(), &cfg.gps_sock)
            .unwrap();
        send_cmd(
            &mut writer,
            &format!(r#"{{"type":"send_location","nmea_sentences":["{gngga}","$GPGGA,BAD*00"]}}"#),
        );
        barrier(&mut writer, &mut reader, true);

        // 2. Selective `location on gga rmc`: emits exact mask, replays exact mask to client #2,
        //    forwards $GNGGA+$GNRMC as GPGGA,GPRMC, filters out $GPHDT, and rate-limits repeat GGA.
        write_pipe("location on gga rmc\n");
        let loc_ev = read_event(&mut reader);
        assert_eq!(loc_ev["event"]["type"], "location_control");
        assert_eq!(loc_ev["event"]["active"], true);
        assert_eq!(loc_ev["event"]["mask"]["gpgga"], true);
        assert_eq!(loc_ev["event"]["mask"]["gprmc"], true);
        assert_eq!(loc_ev["event"]["mask"]["gpvtg"], false);
        assert_eq!(loc_ev["event"]["mask"]["gphdt"], false);

        // Verify reconnect replay of exact active mask (gphdt == false!)
        let client2 = UnixStream::connect(&cfg.control_sock).unwrap();
        client2
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut reader2 = BufReader::new(client2);
        let mut replayed_loc = None;
        for _ in 0..5 {
            let ev = read_event(&mut reader2);
            if ev["event"]["type"] == "location_control" {
                replayed_loc = Some(ev);
            }
        }
        let replayed =
            replayed_loc.expect("reconnecting client must receive active location_control");
        assert_eq!(replayed["event"]["active"], true);
        assert_eq!(replayed["event"]["mask"]["gpgga"], true);
        assert_eq!(replayed["event"]["mask"]["gprmc"], true);
        assert_eq!(replayed["event"]["mask"]["gphdt"], false);
        drop(reader2);

        // Send $GNGGA + $GNRMC + $GPHDT over SendLocation -> only GPGGA,GPRMC forwarded (1 batch, 2 sentences)
        send_cmd(
            &mut writer,
            &format!(
                r#"{{"type":"send_location","nmea_sentences":["{gngga}","{gnrmc}","{gphdt}"]}}"#
            ),
        );
        // Immediate repeat of $GNGGA inside 500 ms window must be rate-limited (0 extra batches)
        send_cmd(
            &mut writer,
            &format!(r#"{{"type":"send_location","nmea_sentences":["{gngga}"]}}"#),
        );
        // Bad checksum over SendLocation -> increments location_rejected (+1) & logs LOCATION_TX_ERR
        send_cmd(
            &mut writer,
            r#"{"type":"send_location","nmea_sentences":["$GPGGA,BAD*00"]}"#,
        );
        barrier(&mut writer, &mut reader, false);

        // 3. `location off` -> emits active=false mask=all-false, resets forwarder, drops NMEA silently
        write_pipe("location off\n");
        let loc_off = read_event(&mut reader);
        assert_eq!(loc_off["event"]["type"], "location_control");
        assert_eq!(loc_off["event"]["active"], false);
        assert_eq!(loc_off["event"]["mask"]["gpgga"], false);
        assert_eq!(loc_off["event"]["mask"]["gprmc"], false);
        assert_eq!(loc_off["event"]["mask"]["gphdt"], false);
        gps_tx
            .send_to(format!("{gphdt}\r\n").as_bytes(), &cfg.gps_sock)
            .unwrap();
        barrier(&mut writer, &mut reader, true);

        // 4. Re-arm `location on` (default all-3 incl. gphdt) -> real gps.sock forwards $GNGGA+$GPHDT
        //    immediately (proving location off reset the 500 ms GGA window!) + bad checksum rejected (+1)
        write_pipe("location on\n");
        let loc_on = read_event(&mut reader);
        assert_eq!(loc_on["event"]["type"], "location_control");
        assert_eq!(loc_on["event"]["active"], true);
        assert_eq!(loc_on["event"]["mask"]["gpgga"], true);
        assert_eq!(loc_on["event"]["mask"]["gprmc"], true);
        assert_eq!(loc_on["event"]["mask"]["gphdt"], true);

        gps_tx
            .send_to(
                format!("{gngga}\r\n{gphdt}\r\n$GPRMC,CORRUPT*FF\r\n").as_bytes(),
                &cfg.gps_sock,
            )
            .unwrap();
        barrier(&mut writer, &mut reader, false);

        // 5. Inspect flight recorder via DumpDiag to verify exact LIFE/ERR observability lines
        send_cmd(&mut writer, r#"{"type":"dump_diag"}"#);
        let diag_ev = loop {
            let ev = read_event(&mut reader);
            if ev["event"]["type"] == "diag_dump" {
                break ev;
            }
        };
        let diag_lines: Vec<&str> = diag_ev["event"]["lines"]
            .as_array()
            .expect("diag lines array")
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert!(
            diag_lines.iter().any(|l| l
                .contains("LOCATION_TX_ACTIVE: sim=true source=ipc sentences=2 kinds=GPGGA,GPRMC")),
            "expected IPC LOCATION_TX_ACTIVE in diag lines: {diag_lines:?}"
        );
        assert!(
            diag_lines.iter().any(|l| l.contains(
                "SIM_LOCATION_TX: source=ipc sentences=2 kinds=GPGGA,GPRMC total_batches=1 total_sentences=2"
            )),
            "expected IPC SIM_LOCATION_TX in diag lines: {diag_lines:?}"
        );
        assert!(
            diag_lines.iter().any(|l| l.contains(
                "LOCATION_TX_ERR: sim=true source=ipc reason=invalid_nmea rejected=1 suppressed=0"
            )),
            "expected IPC LOCATION_TX_ERR in diag lines: {diag_lines:?}"
        );
        assert!(
            diag_lines.iter().any(|l| l.contains(
                "LOCATION_TX_ACTIVE: sim=true source=gps_sock sentences=2 kinds=GPGGA,GPHDT"
            )),
            "expected re-armed gps_sock LOCATION_TX_ACTIVE in diag lines: {diag_lines:?}"
        );
        assert!(
            diag_lines.iter().any(|l| l.contains(
                "SIM_LOCATION_TX: source=gps_sock sentences=2 kinds=GPGGA,GPHDT total_batches=2 total_sentences=4"
            )),
            "expected gps_sock SIM_LOCATION_TX in diag lines: {diag_lines:?}"
        );
        assert!(
            diag_lines.iter().any(|l| l.contains(
                "LOCATION_TX_ERR: sim=true source=gps_sock reason=invalid_nmea rejected=1 suppressed=0"
            )),
            "expected gps_sock LOCATION_TX_ERR in diag lines: {diag_lines:?}"
        );

        // 6. Disconnect resets location_active + mask + forwarder and emits LocationControl(false);
        //    subsequent NMEA over gps.sock & IPC drops silently.
        write_pipe("disconnect\n");
        let mut saw_loc_disc = false;
        let mut saw_sess_disc = false;
        for _ in 0..4 {
            let ev = read_event(&mut reader);
            if ev["event"]["type"] == "location_control" && ev["event"]["active"] == false {
                assert_eq!(ev["event"]["mask"]["gpgga"], false);
                assert_eq!(ev["event"]["mask"]["gprmc"], false);
                assert_eq!(ev["event"]["mask"]["gphdt"], false);
                saw_loc_disc = true;
            }
            if ev["event"]["type"] == "session_state" && ev["event"]["connected"] == false {
                saw_sess_disc = true;
            }
        }
        assert!(saw_loc_disc, "disconnect must emit location_control(false)");
        assert!(saw_sess_disc, "disconnect must emit session_state(false)");

        gps_tx
            .send_to(format!("{gngga}\r\n$BAD*00\r\n").as_bytes(), &cfg.gps_sock)
            .unwrap();
        send_cmd(
            &mut writer,
            &format!(r#"{{"type":"send_location","nmea_sentences":["{gngga}","$BAD*00"]}}"#),
        );
        barrier(&mut writer, &mut reader, true);

        write_pipe("quit\n");
        unsafe { libc::close(write_fd) };
        let stats = sim_handle.join().unwrap();
        assert_eq!(stats.location_tx_batches, 2);
        assert_eq!(stats.location_tx_sentences, 4);
        assert_eq!(stats.location_rejected, 2);
        assert!(!cfg.control_sock.exists());
        assert!(!cfg.hid_sock.exists());
        assert!(!cfg.gps_sock.exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
