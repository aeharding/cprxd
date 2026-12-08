// SPDX-License-Identifier: GPL-3.0-or-later
//! Clean-room mDNS responder, binary plist codec, AirPlay CarPlay RTSP server, Reverse Event
//! channel, and RTCP TimeSync (`docs/WIRE_SPEC.md` §§6–8, §12).

pub mod bplist;
pub mod carplay_ctrl;
pub mod events;
pub mod info;
pub mod mdns;
pub mod netinfo;
pub mod rtsp_wire;
pub mod server;
pub mod timesync;
