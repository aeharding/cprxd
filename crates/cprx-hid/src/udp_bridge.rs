// SPDX-License-Identifier: GPL-3.0-or-later
//! Localhost UDP `127.0.0.1:49876` HID bridge parser and 60 Hz PLL-locked worker
//! (`docs/GREENLIGHT_IPC_ABI.md` §§4–6).

use crate::descriptors::{DISPLAY_HEIGHT, DISPLAY_WIDTH};
use crate::knob::{KnobButtons, KnobCoalescer};
use crate::pll::VideoFramePll;
use crate::resampler::{TouchContact, TouchResampler, TouchResamplerConfig};
use std::io;
use std::net::UdpSocket;
use std::os::unix::io::AsRawFd;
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

/// Strictly parses one ASCII datagram from `127.0.0.1:49876` (fail-closed on oversized/control chars).
pub fn parse_hid_datagram(raw: &str) -> Option<HidUdpDatagram> {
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
            if x > DISPLAY_WIDTH || y > DISPLAY_HEIGHT {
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
                if slot >= 4 || x > DISPLAY_WIDTH || y > DISPLAY_HEIGHT {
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

/// Spawns the `127.0.0.1:49876` UDP HID listener + 50->60 Hz PLL-locked PWL-EMA touch thread.
pub fn spawn_hid_udp_bridge<S: HidOutputSink>(
    bind_addr: &str,
    rs_cfg: TouchResamplerConfig,
    phase_us: u64,
    pll: Arc<VideoFramePll>,
    sink: S,
    stop: Arc<AtomicBool>,
) -> io::Result<()> {
    let sock = UdpSocket::bind(bind_addr)?;
    sock.set_nonblocking(true)?;

    thread::Builder::new()
        .name("cprx-hid-udp".into())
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

                let mut pfd = libc::pollfd {
                    fd: sock.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                #[cfg(target_os = "linux")]
                {
                    let ts = libc::timespec {
                        tv_sec: 0,
                        tv_nsec: (timeout_us * 1_000) as libc::c_long,
                    };
                    let _ = unsafe { libc::ppoll(&mut pfd, 1, &ts, std::ptr::null()) };
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let timeout_ms = timeout_us.div_ceil(1_000) as libc::c_int;
                    let _ = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
                }

                // Drain all queued UDP HID datagrams immediately (< 50 us edge latency)
                while let Ok((n, _)) = sock.recv_from(&mut buf) {
                    let rx_us = mono_us();
                    if let Ok(s) = std::str::from_utf8(&buf[..n])
                        && let Some(msg) = parse_hid_datagram(s)
                    {
                        match msg {
                            HidUdpDatagram::Touch(contacts) => {
                                if let Some(rep) = resampler.feed(&contacts, rx_us) {
                                    sink.send_touch_report(&rep);
                                }
                                if resampler.any_streaming(rx_us) {
                                    if next_tick.is_none() {
                                        next_tick = Some(pll.next_tick_us(rx_us, 2_000, phase_us));
                                    }
                                } else {
                                    next_tick = None;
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
        })?;

    Ok(())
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
    }
}
