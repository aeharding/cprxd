// SPDX-License-Identifier: GPL-3.0-or-later
//! Clean-room CarPlay HID descriptors, direct multi-touch tracker, rotary knob coalescer,
//! ordered synthetic HID pulse scheduler, and Unix `SOCK_DGRAM` HID bridge.

pub mod descriptors;
pub mod hid_bridge;
pub mod knob;
pub mod pulse;
pub mod touch;
