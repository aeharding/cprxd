// SPDX-License-Identifier: GPL-3.0-or-later
//! Clean-room Apple iAP2 Link Layer, Control Session, Wireless CarPlay Wi-Fi credential handoff,
//! and BlueZ D-Bus integration (`docs/WIRE_SPEC.md` §§4–5).

pub mod bluez;
pub mod bt_cache;
pub mod bt_mgmt;
pub mod control;
pub mod link;
pub mod nmea;
pub mod rfcomm_runner;
pub mod vendor_ie;
