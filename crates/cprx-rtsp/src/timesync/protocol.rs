// SPDX-License-Identifier: GPL-3.0-or-later
//! Apple RTCP TimeSync (`0xD2`/`0xD3`) 32-byte NTP packet codec and monotonic clock conversion.

pub const PT_TIMESYNC_REQ: u8 = 0xD2;
pub const PT_TIMESYNC_RESP: u8 = 0xD3;
pub const TIMESYNC_PKT_LEN: usize = 32;

/// Converts monotonic nanoseconds into 32.32 fixed-point NTP format.
#[inline]
pub fn mono_ns_to_ntp(ns: u64) -> u64 {
    let secs = ns / 1_000_000_000;
    let rem_ns = ns % 1_000_000_000;
    let frac = ((rem_ns as u128) << 32) / 1_000_000_000u128;
    (secs << 32) | (frac as u64)
}

#[inline]
pub fn ntp_to_ns(ntp: u64) -> u64 {
    let secs = ntp >> 32;
    let frac = ntp & 0xFFFF_FFFF;
    let rem_ns = ((frac as u128) * 1_000_000_000u128) >> 32;
    secs.saturating_mul(1_000_000_000)
        .saturating_add(rem_ns as u64)
}

pub use cprx_os::time::mono_ns as now_mono_ns;

pub fn encode_timesync_request(t1_ntp: u64) -> [u8; TIMESYNC_PKT_LEN] {
    let mut pkt = [0u8; TIMESYNC_PKT_LEN];
    pkt[0] = 0x80;
    pkt[1] = PT_TIMESYNC_REQ;
    pkt[2] = 0x00;
    pkt[3] = 0x07;
    // RFC 5905 / Apple RTCP TimeSync `0xD2`: client transmit timestamp `t1` lives in bytes
    // `24..32` (`ntp_xmit`); `8..16` (`ntp_orig`) and `16..24` (`ntp_recv`) are zero in requests.
    pkt[24..32].copy_from_slice(&t1_ntp.to_be_bytes());
    pkt
}

pub fn encode_timesync_response(t1_ntp: u64, t2_ntp: u64, t3_ntp: u64) -> [u8; TIMESYNC_PKT_LEN] {
    let mut pkt = [0u8; TIMESYNC_PKT_LEN];
    pkt[0] = 0x80;
    pkt[1] = PT_TIMESYNC_RESP;
    pkt[2] = 0x00;
    pkt[3] = 0x07;
    pkt[8..16].copy_from_slice(&t1_ntp.to_be_bytes());
    pkt[16..24].copy_from_slice(&t2_ntp.to_be_bytes());
    pkt[24..32].copy_from_slice(&t3_ntp.to_be_bytes());
    pkt
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeSyncSample {
    pub rtt_ns: i64,
    pub offset_ns: i64,
}

pub fn parse_timesync_response(pkt: &[u8], t4_ntp: u64) -> Option<TimeSyncSample> {
    if pkt.len() < TIMESYNC_PKT_LEN || pkt[1] != PT_TIMESYNC_RESP {
        return None;
    }
    let t1_raw = u64::from_be_bytes(pkt[8..16].try_into().ok()?);
    if t1_raw == 0 {
        return None;
    }
    let t1 = i128::from(ntp_to_ns(t1_raw));
    let t2 = i128::from(ntp_to_ns(u64::from_be_bytes(pkt[16..24].try_into().ok()?)));
    let t3 = i128::from(ntp_to_ns(u64::from_be_bytes(pkt[24..32].try_into().ok()?)));
    let t4 = i128::from(ntp_to_ns(t4_ntp));
    let rtt_ns = i64::try_from((t4 - t1) - (t3 - t2)).ok()?;
    let offset_ns = i64::try_from(((t2 - t1) + (t3 - t4)) / 2).ok()?;
    Some(TimeSyncSample { rtt_ns, offset_ns })
}
