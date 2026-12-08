// SPDX-License-Identifier: GPL-3.0-or-later
//! Unix `SOCK_DGRAM` (`/run/cprxd/hid.sock`, mode `0660`) and optional opt-in `--debug-udp`
//! (`127.0.0.1:49876`) HID bridge parser and 60 Hz PLL-locked worker (`docs/IPC_V1.md` §§4–6).

use crate::descriptors::{DISPLAY_HEIGHT, DISPLAY_WIDTH};
use crate::knob::{KnobButtons, KnobCoalescer};
use crate::pll::VideoFramePll;
use crate::resampler::{TouchContact, TouchResampler, TouchResamplerConfig};
use std::fs;
use std::io;
use std::net::UdpSocket;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;

pub const DEFAULT_HID_UDP_ADDR: &str = "127.0.0.1:49876";
pub const MAX_HID_UDP_BYTES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HidUdpDatagram {
    Touch(Vec<TouchContact>),
    Knob { buttons: KnobButtons, wheel: i8 },
    ModeTake,
    ModeUntake,
    Keyframe,
    GestureIgnored,
}

fn parse_01(tok: &str) -> Option<bool> {
    match tok {
        "0" => Some(false),
        "1" => Some(true),
        _ => None,
    }
}

/// Strictly parses one ASCII HID datagram bounded to `(max_x, max_y)` (fail-closed on oversized/control chars).
pub fn parse_hid_datagram_bounds(raw: &str, max_x: u16, max_y: u16) -> Option<HidUdpDatagram> {
    if raw.len() > MAX_HID_UDP_BYTES {
        return None;
    }
    let trimmed = raw.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return None;
    }
    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    match *parts.first()? {
        "T" => {
            if parts.len() != 4 {
                return None;
            }
            let down = parse_01(parts[1])?;
            let x = parts[2].parse::<u16>().ok()?;
            let y = parts[3].parse::<u16>().ok()?;
            if x > max_x || y > max_y {
                return None;
            }
            Some(HidUdpDatagram::Touch(vec![TouchContact {
                slot: 0,
                down,
                x,
                y,
            }]))
        }
        "MT" => {
            if parts.len() < 6 {
                return None;
            }
            let count = parts[1].parse::<usize>().ok()?;
            if !(1..=4).contains(&count) || parts.len() != 2 + count * 4 {
                return None;
            }
            let mut contacts = Vec::with_capacity(count);
            for i in 0..count {
                let base = 2 + i * 4;
                let slot = parts[base].parse::<u8>().ok()?;
                let down = parse_01(parts[base + 1])?;
                let x = parts[base + 2].parse::<u16>().ok()?;
                let y = parts[base + 3].parse::<u16>().ok()?;
                if slot >= 4 || x > max_x || y > max_y {
                    return None;
                }
                contacts.push(TouchContact { slot, down, x, y });
            }
            Some(HidUdpDatagram::Touch(contacts))
        }
        "K" => {
            if parts.len() != 7 {
                return None;
            }
            let select = parse_01(parts[1])?;
            let back = parse_01(parts[2])?;
            let home = parse_01(parts[3])?;
            let dpad_x = parts[4].parse::<i8>().ok()?;
            let dpad_y = parts[5].parse::<i8>().ok()?;
            let wheel = parts[6].parse::<i8>().ok()?;
            Some(HidUdpDatagram::Knob {
                buttons: KnobButtons {
                    select,
                    home,
                    back,
                    dpad_x,
                    dpad_y,
                },
                wheel,
            })
        }
        "M" => match parts.get(1).copied() {
            Some("keyframe") if parts.len() == 2 => Some(HidUdpDatagram::Keyframe),
            Some("take") if parts.len() == 2 => Some(HidUdpDatagram::ModeTake),
            Some("untake") if parts.len() == 2 => Some(HidUdpDatagram::ModeUntake),
            _ => None,
        },
        "G" => Some(HidUdpDatagram::GestureIgnored),
        _ => None,
    }
}

/// Strictly parses one ASCII HID datagram bounded to the default `800x480` geometry.
pub fn parse_hid_datagram(raw: &str) -> Option<HidUdpDatagram> {
    parse_hid_datagram_bounds(raw, DISPLAY_WIDTH, DISPLAY_HEIGHT)
}

/// Sink trait delivering resampled touch/knob reports and legacy mode triggers to the AirPlay session.
pub trait HidOutputSink: Send + 'static {
    fn send_touch_report(&self, report: &[u8]);
    fn send_knob_report(&self, report: &[u8; 4]);
    fn on_keyframe_request(&self);
    fn on_mode_take(&self);
    fn on_mode_untake(&self);
    /// Returns monotonic count of acknowledged outbound HID commands (for knob stop-and-wait drain).
    fn hid_ack_counter(&self) -> u32;
    /// Returns true if the session was reset since last check (resets resampler & knob state).
    fn take_session_reset(&self) -> bool;
}

fn mono_us() -> u64 {
    unsafe {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        if libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) == 0 && ts.tv_sec >= 0 {
            return (ts.tv_sec as u64)
                .saturating_mul(1_000_000)
                .saturating_add((ts.tv_nsec.max(0) as u64) / 1_000);
        }
    }
    0
}

fn ensure_parent_dir_safe(dir: &Path) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if !meta.file_type().is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("HID socket parent is not a real directory: {}", dir.display()),
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
        }
        Err(e) => return Err(e),
    }
    if !matches!(dir.to_str(), Some("/" | "/tmp" | "/var/tmp" | "/run")) {
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o750));
    }
    Ok(())
}

/// Binds a Unix `SOCK_DGRAM` socket at `path` with mode `0660`, refusing to follow symlinked
/// parent directories or unlink symlinks/non-socket files (symlink-safe).
pub fn bind_unix_dgram_safe(path: &Path) -> io::Result<UnixDatagram> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_parent_dir_safe(parent)?;
    }
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_socket() {
                return Err(io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    format!("refusing to unlink non-socket HID path: {}", path.display()),
                ));
            }
            fs::remove_file(path)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let sock = UnixDatagram::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o660))?;
    sock.set_nonblocking(true)?;
    Ok(sock)
}

#[allow(clippy::too_many_arguments)]
fn dispatch_datagram<S: HidOutputSink>(
    s: &str,
    rx_us: u64,
    rs_cfg: TouchResamplerConfig,
    phase_us: u64,
    pll: &VideoFramePll,
    resampler: &mut TouchResampler,
    knob: &mut KnobCoalescer,
    next_tick: &mut Option<u64>,
    sink: &S,
) {
    if let Some(msg) = parse_hid_datagram_bounds(s, rs_cfg.display_width, rs_cfg.display_height) {
        match msg {
            HidUdpDatagram::Touch(contacts) => {
                if let Some(rep) = resampler.feed(&contacts, rx_us) {
                    sink.send_touch_report(&rep);
                }
                if resampler.any_streaming(rx_us) {
                    if next_tick.is_none() {
                        *next_tick = Some(pll.next_tick_us(rx_us, 2_000, phase_us));
                    }
                } else {
                    *next_tick = None;
                }
            }
            HidUdpDatagram::Knob { buttons, wheel } => {
                if let Some(rep) = knob.feed(buttons, wheel) {
                    sink.send_knob_report(&rep);
                }
            }
            HidUdpDatagram::Keyframe => sink.on_keyframe_request(),
            HidUdpDatagram::ModeTake => sink.on_mode_take(),
            HidUdpDatagram::ModeUntake => sink.on_mode_untake(),
            HidUdpDatagram::GestureIgnored => {}
        }
    }
}

/// Spawns the HID bridge worker binding Unix `SOCK_DGRAM` (`unix_path`, mode `0660`, symlink-safe)
/// and optionally a localhost debug UDP socket (`debug_udp_addr`, only when `--debug-udp` is enabled).
pub fn spawn_hid_bridge<S: HidOutputSink>(
    unix_path: Option<&Path>,
    debug_udp_addr: Option<&str>,
    rs_cfg: TouchResamplerConfig,
    phase_us: u64,
    pll: Arc<VideoFramePll>,
    sink: S,
    stop: Arc<AtomicBool>,
) -> io::Result<()> {
    let unix_sock = match unix_path {
        Some(p) => Some((bind_unix_dgram_safe(p)?, p.to_path_buf())),
        None => None,
    };
    let udp_sock = match debug_udp_addr {
        Some(addr) => {
            let s = UdpSocket::bind(addr)?;
            s.set_nonblocking(true)?;
            Some(s)
        }
        None => None,
    };
    if unix_sock.is_none() && udp_sock.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "HID bridge requires at least one socket (unix_path or debug_udp_addr)",
        ));
    }

    thread::Builder::new()
        .name("cprx-hid-dgram".into())
        .spawn(move || {
            #[cfg(target_os = "linux")]
            unsafe {
                // Tighten Linux timer slack to 50 us for crisp 60 Hz touch resampler pacing
                libc::prctl(libc::PR_SET_TIMERSLACK, 50_000, 0, 0, 0);
            }
            let mut resampler = TouchResampler::new(rs_cfg);
            let mut knob = KnobCoalescer::new();
            let mut last_ack = sink.hid_ack_counter();
            let mut next_tick: Option<u64> = None;
            let mut buf = [0u8; 256];

            while !stop.load(Ordering::Relaxed) {
                if sink.take_session_reset() {
                    resampler.reset();
                    knob.reset();
                    next_tick = None;
                    last_ack = sink.hid_ack_counter();
                }

                // Drain knob coalescer if an ACK arrived
                let cur_ack = sink.hid_ack_counter();
                if cur_ack != last_ack {
                    last_ack = cur_ack;
                    let g = knob.session_gen();
                    if let Some(rep) = knob.on_ack(g) {
                        sink.send_knob_report(&rep);
                    }
                }

                let now = mono_us();
                let timeout_us: u64 = if let Some(t) = next_tick {
                    t.saturating_sub(now).min(20_000)
                } else {
                    20_000
                };

                let mut pfds = [
                    libc::pollfd {
                        fd: -1,
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: -1,
                        events: libc::POLLIN,
                        revents: 0,
                    },
                ];
                let mut nfds: usize = 0;
                if let Some((ref us, _)) = unix_sock {
                    pfds[nfds].fd = us.as_raw_fd();
                    nfds += 1;
                }
                if let Some(ref ud) = udp_sock {
                    pfds[nfds].fd = ud.as_raw_fd();
                    nfds += 1;
                }

                #[cfg(target_os = "linux")]
                {
                    let ts = libc::timespec {
                        tv_sec: 0,
                        tv_nsec: (timeout_us * 1_000) as libc::c_long,
                    };
                    let _ = unsafe {
                        libc::ppoll(pfds.as_mut_ptr(), nfds as libc::nfds_t, &ts, std::ptr::null())
                    };
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let timeout_ms = timeout_us.div_ceil(1_000) as libc::c_int;
                    let _ = unsafe { libc::poll(pfds.as_mut_ptr(), nfds as libc::nfds_t, timeout_ms) };
                }

                // Drain all queued Unix SOCK_DGRAM HID datagrams immediately (< 50 us edge latency)
                if let Some((ref us, _)) = unix_sock {
                    while let Ok(n) = us.recv(&mut buf) {
                        let rx_us = mono_us();
                        if let Ok(s) = std::str::from_utf8(&buf[..n]) {
                            dispatch_datagram(
                                s,
                                rx_us,
                                rs_cfg,
                                phase_us,
                                &pll,
                                &mut resampler,
                                &mut knob,
                                &mut next_tick,
                                &sink,
                            );
                        }
                    }
                }

                // Drain optional opt-in --debug-udp datagrams
                if let Some(ref ud) = udp_sock {
                    while let Ok((n, _)) = ud.recv_from(&mut buf) {
                        let rx_us = mono_us();
                        if let Ok(s) = std::str::from_utf8(&buf[..n]) {
                            dispatch_datagram(
                                s,
                                rx_us,
                                rs_cfg,
                                phase_us,
                                &pll,
                                &mut resampler,
                                &mut knob,
                                &mut next_tick,
                                &sink,
                            );
                        }
                    }
                }

                // Evaluate 60 Hz PWL-EMA tick when due
                let tick_now = mono_us();
                if let Some(t) = next_tick
                    && tick_now >= t
                {
                    if let Some(rep) = resampler.tick(tick_now) {
                        sink.send_touch_report(&rep);
                    }
                    if resampler.any_streaming(tick_now) {
                        next_tick = Some(pll.next_tick_us(tick_now, 2_000, phase_us));
                    } else {
                        next_tick = None;
                    }
                }
            }

            if let Some((_, path)) = unix_sock
                && fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_socket())
            {
                let _ = fs::remove_file(&path);
            }
        })?;

    Ok(())
}

/// Legacy UDP-only wrapper calling [`spawn_hid_bridge`] with `unix_path = None`.
#[allow(dead_code)]
pub fn spawn_hid_udp_bridge<S: HidOutputSink>(
    bind_addr: &str,
    rs_cfg: TouchResamplerConfig,
    phase_us: u64,
    pll: Arc<VideoFramePll>,
    sink: S,
    stop: Arc<AtomicBool>,
) -> io::Result<()> {
    spawn_hid_bridge(None, Some(bind_addr), rs_cfg, phase_us, pll, sink, stop)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_t_mt_k_m_and_rejects_malformed() {
        assert_eq!(
            parse_hid_datagram("T 1 400 240"),
            Some(HidUdpDatagram::Touch(vec![TouchContact {
                slot: 0,
                down: true,
                x: 400,
                y: 240
            }]))
        );
        assert_eq!(
            parse_hid_datagram("MT 2 0 1 300 240 1 1 500 240"),
            Some(HidUdpDatagram::Touch(vec![
                TouchContact { slot: 0, down: true, x: 300, y: 240 },
                TouchContact { slot: 1, down: true, x: 500, y: 240 },
            ]))
        );
        assert_eq!(
            parse_hid_datagram("K 1 0 0 127 0 -2"),
            Some(HidUdpDatagram::Knob {
                buttons: KnobButtons {
                    select: true,
                    home: false,
                    back: false,
                    dpad_x: 127,
                    dpad_y: 0,
                },
                wheel: -2,
            })
        );
        assert_eq!(parse_hid_datagram("M keyframe"), Some(HidUdpDatagram::Keyframe));
        assert_eq!(parse_hid_datagram("M take"), Some(HidUdpDatagram::ModeTake));
        assert_eq!(parse_hid_datagram("M untake"), Some(HidUdpDatagram::ModeUntake));
        assert_eq!(parse_hid_datagram("G pinch"), Some(HidUdpDatagram::GestureIgnored));

        // Fail-closed bounds
        assert!(parse_hid_datagram("T 1 801 240").is_none());
        assert!(parse_hid_datagram("T 2 100 100").is_none());
        assert!(parse_hid_datagram("MT 5 0 1 1 1").is_none());
        assert!(parse_hid_datagram("T 1 100 100\x00").is_none());

        // Custom display bounds (e.g. 1280x720)
        assert_eq!(
            parse_hid_datagram_bounds("T 1 1280 720", 1280, 720),
            Some(HidUdpDatagram::Touch(vec![TouchContact {
                slot: 0,
                down: true,
                x: 1280,
                y: 720,
            }]))
        );
        assert!(parse_hid_datagram_bounds("T 1 1281 720", 1280, 720).is_none());
    }

    #[test]
    fn unix_dgram_bind_refuses_symlinks_and_regular_files() {
        let dir = std::env::temp_dir().join(format!("cprx-hid-safe-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let reg = dir.join("regular.txt");
        fs::write(&reg, b"keep-me").unwrap();
        assert!(bind_unix_dgram_safe(&reg).is_err());
        assert_eq!(fs::read(&reg).unwrap(), b"keep-me");

        let link = dir.join("symlink.sock");
        std::os::unix::fs::symlink(&reg, &link).unwrap();
        assert!(bind_unix_dgram_safe(&link).is_err());
        assert_eq!(fs::read(&reg).unwrap(), b"keep-me");

        // Refuse to follow symlinked parent directory
        let real_target = dir.join("real_target");
        fs::create_dir_all(&real_target).unwrap();
        let sym_dir = dir.join("symlink_dir");
        std::os::unix::fs::symlink(&real_target, &sym_dir).unwrap();
        let through_symlink = sym_dir.join("hid.sock");
        assert!(bind_unix_dgram_safe(&through_symlink).is_err());
        assert!(!real_target.join("hid.sock").exists());

        // Fresh socket path succeeds with mode 0660 and allows safe re-bind over stale socket
        let sock_path = dir.join("hid.sock");
        let s1 = bind_unix_dgram_safe(&sock_path).unwrap();
        let mode = fs::symlink_metadata(&sock_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o660);
        drop(s1);
        let _s2 = bind_unix_dgram_safe(&sock_path).unwrap();

        let _ = fs::remove_dir_all(&dir);
    }
}
