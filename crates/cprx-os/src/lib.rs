// SPDX-License-Identifier: GPL-3.0-or-later
//! Shared POSIX OS primitives (`CLOCK_MONOTONIC`, dual-stack TCP/UDP/QoS & symlink-safe Unix
//! sockets, and pollable cross-thread wakeups) shared across `cprx-*` crates.

pub mod socket;
pub mod time;
pub mod wake;
