// SPDX-License-Identifier: GPL-3.0-or-later
//! Clean-room Apple iAP2 Link Layer (`0xFF 0x5A`, `docs/WIRE_SPEC.md` §5.2).

use std::collections::VecDeque;
use std::time::{Duration, Instant};

pub const IAP2_DETECT: [u8; 6] = [0xFF, 0x55, 0x02, 0x00, 0xEE, 0x10];
pub const IAP2_SOP: [u8; 2] = [0xFF, 0x5A];

pub const CTRL_SYN: u8 = 0x80;
pub const CTRL_ACK: u8 = 0x40;
pub const CTRL_EAK: u8 = 0x20;
pub const CTRL_RST: u8 = 0x10;
pub const CTRL_SLP: u8 = 0x08;

pub const DEFAULT_CONTROL_SESSION_ID: u8 = 0x0A;
pub const SESSION_TYPE_CONTROL: u8 = 0x00;

/// Two's-complement checksum (`-(sum mod 256) mod 256`).
#[inline]
pub fn twos_complement_checksum(bytes: &[u8]) -> u8 {
    let sum = bytes.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    0u8.wrapping_sub(sum)
}

#[inline]
pub fn verify_checksum(bytes_with_ck: &[u8]) -> bool {
    bytes_with_ck
        .iter()
        .fold(0u8, |acc, &b| acc.wrapping_add(b))
        == 0
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkSessionDesc {
    pub id: u8,
    pub session_type: u8,
    pub version: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkSyncPayload {
    pub link_version: u8,
    pub max_outstanding: u8,
    pub max_packet_len: u16,
    pub retransmit_timeout_ms: u16,
    pub cumulative_ack_timeout_ms: u16,
    pub max_retransmissions: u8,
    pub max_cumulative_acks: u8,
    pub sessions: Vec<LinkSessionDesc>,
}

impl Default for LinkSyncPayload {
    fn default() -> Self {
        Self {
            link_version: 1,
            max_outstanding: 5,
            max_packet_len: 0x4000,
            retransmit_timeout_ms: 2000,
            cumulative_ack_timeout_ms: 100,
            max_retransmissions: 5,
            max_cumulative_acks: 3,
            sessions: vec![LinkSessionDesc {
                id: DEFAULT_CONTROL_SESSION_ID,
                session_type: SESSION_TYPE_CONTROL,
                version: 1,
            }],
        }
    }
}

impl LinkSyncPayload {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(10 + self.sessions.len() * 3);
        out.push(self.link_version);
        out.push(self.max_outstanding);
        out.extend_from_slice(&self.max_packet_len.to_be_bytes());
        out.extend_from_slice(&self.retransmit_timeout_ms.to_be_bytes());
        out.extend_from_slice(&self.cumulative_ack_timeout_ms.to_be_bytes());
        out.push(self.max_retransmissions);
        out.push(self.max_cumulative_acks);
        for s in &self.sessions {
            out.push(s.id);
            out.push(s.session_type);
            out.push(s.version);
        }
        out
    }

    pub fn decode(data: &[u8]) -> Option<Self> {
        if data.len() < 10 {
            return None;
        }
        let mut sessions = Vec::new();
        let mut off = 10usize;
        while off + 3 <= data.len() {
            sessions.push(LinkSessionDesc {
                id: data[off],
                session_type: data[off + 1],
                version: data[off + 2],
            });
            off += 3;
        }
        Some(Self {
            link_version: data[0],
            max_outstanding: data[1],
            max_packet_len: u16::from_be_bytes([data[2], data[3]]),
            retransmit_timeout_ms: u16::from_be_bytes([data[4], data[5]]),
            cumulative_ack_timeout_ms: u16::from_be_bytes([data[6], data[7]]),
            max_retransmissions: data[8],
            max_cumulative_acks: data[9],
            sessions,
        })
    }

    pub fn control_session_id(&self) -> Option<u8> {
        self.sessions
            .iter()
            .find(|s| s.session_type == SESSION_TYPE_CONTROL)
            .map(|s| s.id)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkPacket {
    pub control: u8,
    pub seq: u8,
    pub ack: u8,
    pub session_id: u8,
    pub payload: Vec<u8>,
}

impl LinkPacket {
    pub fn encode(&self) -> Vec<u8> {
        let total_len: u16 = if self.payload.is_empty() {
            9
        } else {
            (9 + self.payload.len() + 1) as u16
        };
        let mut out = Vec::with_capacity(usize::from(total_len));
        out.extend_from_slice(&IAP2_SOP);
        out.extend_from_slice(&total_len.to_be_bytes());
        out.push(self.control);
        out.push(self.seq);
        out.push(self.ack);
        out.push(self.session_id);
        let hck = twos_complement_checksum(&out[0..8]);
        out.push(hck);
        if !self.payload.is_empty() {
            out.extend_from_slice(&self.payload);
            let pck = twos_complement_checksum(&self.payload);
            out.push(pck);
        }
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < 9 || raw[0..2] != IAP2_SOP {
            return None;
        }
        let total_len = usize::from(u16::from_be_bytes([raw[2], raw[3]]));
        if total_len < 9 || total_len != raw.len() {
            return None;
        }
        if !verify_checksum(&raw[0..9]) {
            return None;
        }
        let payload = if total_len == 9 {
            Vec::new()
        } else {
            if total_len < 11 {
                return None;
            }
            if !verify_checksum(&raw[9..total_len]) {
                return None;
            }
            raw[9..total_len - 1].to_vec()
        };
        Some(Self {
            control: raw[4],
            seq: raw[5],
            ack: raw[6],
            session_id: raw[7],
            payload,
        })
    }
}

/// Streaming parser extracting `IAP2_DETECT` or `0xFF 0x5A` packets from a byte stream (RFCOMM).
#[derive(Default)]
pub struct LinkStreamParser {
    buf: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedLinkItem {
    Detect,
    Packet(LinkPacket),
}

impl LinkStreamParser {
    pub fn push(&mut self, bytes: &[u8]) {
        if self.buf.len() + bytes.len() > 128 * 1024 {
            self.buf.clear();
        }
        self.buf.extend_from_slice(bytes);
    }

    pub fn next_item(&mut self) -> Option<ParsedLinkItem> {
        loop {
            if self.buf.len() < 2 {
                return None;
            }
            // Check 6-byte detect header `FF 55 02 00 EE 10`
            if self.buf[0] == 0xFF && self.buf[1] == 0x55 {
                if self.buf.len() < 6 {
                    return None;
                }
                if self.buf[..6] == IAP2_DETECT {
                    self.buf.drain(..6);
                    return Some(ParsedLinkItem::Detect);
                }
                self.buf.drain(..1);
                continue;
            }
            // Check 0xFF 0x5A iAP2 link packet
            if self.buf[0] == 0xFF && self.buf[1] == 0x5A {
                if self.buf.len() < 9 {
                    return None;
                }
                if !verify_checksum(&self.buf[0..9]) {
                    self.buf.drain(..1);
                    continue;
                }
                let total_len = usize::from(u16::from_be_bytes([self.buf[2], self.buf[3]]));
                if !(9..=65525).contains(&total_len) {
                    self.buf.drain(..2);
                    continue;
                }
                if self.buf.len() < total_len {
                    return None;
                }
                let raw: Vec<u8> = self.buf.drain(..total_len).collect();
                if let Some(pkt) = LinkPacket::decode(&raw) {
                    return Some(ParsedLinkItem::Packet(pkt));
                }
                continue;
            }
            // Resync to next 0xFF byte
            if let Some(pos) = self.buf[1..].iter().position(|&b| b == 0xFF) {
                self.buf.drain(..pos + 1);
            } else {
                self.buf.clear();
                return None;
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkPhase {
    Detecting,
    SynSent,
    Open,
    Closed,
}

struct UnackedTx {
    seq: u8,
    raw: Vec<u8>,
    sent_at: Instant,
    retries: u8,
}

/// Stateful iAP2 Link Layer protocol engine (usable over RFCOMM or AirPlay `iAPSendMessage`).
pub struct Iap2Link {
    phase: LinkPhase,
    tx_seq: u8,
    last_rx_seq: u8,
    has_rx_seq: bool,
    control_session_id: u8,
    max_outstanding: u8,
    retransmit_timeout: Duration,
    max_retransmissions: u8,
    unacked: VecDeque<UnackedTx>,
}

impl Iap2Link {
    pub fn new(initial_seq: u8) -> Self {
        Self {
            phase: LinkPhase::Detecting,
            tx_seq: initial_seq,
            last_rx_seq: 0,
            has_rx_seq: false,
            control_session_id: DEFAULT_CONTROL_SESSION_ID,
            max_outstanding: 5,
            retransmit_timeout: Duration::from_millis(2000),
            max_retransmissions: 5,
            unacked: VecDeque::new(),
        }
    }

    pub fn phase(&self) -> LinkPhase {
        self.phase
    }

    pub fn control_session_id(&self) -> u8 {
        self.control_session_id
    }

    /// Number of transmitted link packets still awaiting a cumulative ACK from the peer.
    pub fn unacked_count(&self) -> usize {
        self.unacked.len()
    }

    /// Negotiated maximum number of unacknowledged outbound link packets.
    pub fn max_outstanding(&self) -> u8 {
        self.max_outstanding
    }

    /// Returns `true` when the link is `Open` and has window headroom for another outbound packet
    /// without risking unacked-buffer eviction or `tx_seq` gaps.
    pub fn can_send_more(&self) -> bool {
        self.phase == LinkPhase::Open && self.unacked.len() < usize::from(self.max_outstanding)
    }

    /// Returns the initial 6-byte detection sequence to send immediately upon connection.
    pub fn start_detect(&mut self) -> Vec<u8> {
        self.phase = LinkPhase::Detecting;
        IAP2_DETECT.to_vec()
    }

    /// Builds and queues the initial `SYN` packet.
    pub fn build_syn(&mut self) -> Vec<u8> {
        let lsp = LinkSyncPayload::default();
        let pkt = LinkPacket {
            control: CTRL_SYN,
            seq: self.tx_seq,
            ack: 0,
            session_id: 0,
            payload: lsp.encode(),
        };
        let raw = pkt.encode();
        self.phase = LinkPhase::SynSent;
        self.unacked.clear();
        self.unacked.push_back(UnackedTx {
            seq: self.tx_seq,
            raw: raw.clone(),
            sent_at: Instant::now(),
            retries: 0,
        });
        raw
    }

    /// Handles an incoming parsed item; returns `(outbound_raw_packets, optional_control_payload)`.
    pub fn on_item(&mut self, item: ParsedLinkItem) -> (Vec<Vec<u8>>, Option<Vec<u8>>) {
        let mut out = Vec::new();
        match item {
            ParsedLinkItem::Detect => {
                if self.phase == LinkPhase::Detecting {
                    out.push(self.build_syn());
                }
                (out, None)
            }
            ParsedLinkItem::Packet(pkt) => {
                if (pkt.control & CTRL_RST) != 0 {
                    self.phase = LinkPhase::Closed;
                    self.unacked.clear();
                    return (out, None);
                }

                // Process cumulative ACK
                if (pkt.control & CTRL_ACK) != 0 {
                    self.acknowledge_up_to(pkt.ack);
                }

                // Process EAK selective retransmit requests
                if (pkt.control & CTRL_EAK) != 0 && !pkt.payload.is_empty() {
                    let received: &[u8] = &pkt.payload;
                    for item in &mut self.unacked {
                        if !received.contains(&item.seq) {
                            item.sent_at = Instant::now();
                            out.push(item.raw.clone());
                        }
                    }
                }

                // Handle SYN / SYN|ACK
                if (pkt.control & CTRL_SYN) != 0 {
                    if let Some(peer_lsp) = LinkSyncPayload::decode(&pkt.payload) {
                        if let Some(cid) = peer_lsp.control_session_id() {
                            self.control_session_id = cid;
                        }
                        self.max_outstanding = peer_lsp.max_outstanding.clamp(1, 32);
                        self.retransmit_timeout = Duration::from_millis(u64::from(
                            peer_lsp.retransmit_timeout_ms.max(250),
                        ));
                        self.max_retransmissions = peer_lsp.max_retransmissions.clamp(2, 15);
                    }
                    self.last_rx_seq = pkt.seq;
                    self.has_rx_seq = true;

                    if (pkt.control & CTRL_ACK) != 0 {
                        // Peer responded SYN|ACK to our SYN -> send pure ACK and enter Open
                        self.phase = LinkPhase::Open;
                        out.push(self.build_pure_ack());
                    } else {
                        // Peer initiated SYN -> reply SYN|ACK and enter Open
                        let mut lsp = LinkSyncPayload::default();
                        lsp.sessions[0].id = self.control_session_id;
                        let syn_ack = LinkPacket {
                            control: CTRL_SYN | CTRL_ACK,
                            seq: self.tx_seq,
                            ack: self.last_rx_seq,
                            session_id: 0,
                            payload: lsp.encode(),
                        };
                        let raw = syn_ack.encode();
                        self.phase = LinkPhase::Open;
                        out.push(raw);
                    }
                    return (out, None);
                }

                // Normal session data packet
                if !pkt.payload.is_empty() && (pkt.control & CTRL_EAK) == 0 {
                    let is_next = !self.has_rx_seq || pkt.seq == self.last_rx_seq.wrapping_add(1);
                    if is_next {
                        self.last_rx_seq = pkt.seq;
                        self.has_rx_seq = true;
                        out.push(self.build_pure_ack());
                        if pkt.session_id == self.control_session_id {
                            return (out, Some(pkt.payload));
                        }
                    } else {
                        // Duplicate or out-of-order: re-send cumulative ACK
                        out.push(self.build_pure_ack());
                    }
                }
                (out, None)
            }
        }
    }

    /// Wraps a Control Session payload (`0x40 0x40 ...`) into an iAP2 Link data packet.
    pub fn send_control_payload(&mut self, csm_bytes: &[u8]) -> Vec<u8> {
        self.tx_seq = self.tx_seq.wrapping_add(1);
        let pkt = LinkPacket {
            control: CTRL_ACK,
            seq: self.tx_seq,
            ack: self.last_rx_seq,
            session_id: self.control_session_id,
            payload: csm_bytes.to_vec(),
        };
        let raw = pkt.encode();
        while self.unacked.len() >= usize::from(self.max_outstanding) {
            self.unacked.pop_front();
        }
        self.unacked.push_back(UnackedTx {
            seq: self.tx_seq,
            raw: raw.clone(),
            sent_at: Instant::now(),
            retries: 0,
        });
        raw
    }

    pub fn build_pure_ack(&self) -> Vec<u8> {
        LinkPacket {
            control: CTRL_ACK,
            seq: self.tx_seq,
            ack: self.last_rx_seq,
            session_id: 0,
            payload: Vec::new(),
        }
        .encode()
    }

    /// Returns any overdue packets requiring retransmission; sets phase to `Closed` on max retries.
    pub fn poll_retransmits(&mut self) -> Vec<Vec<u8>> {
        let now = Instant::now();
        let mut resends = Vec::new();
        for item in &mut self.unacked {
            if now.duration_since(item.sent_at) >= self.retransmit_timeout {
                if item.retries >= self.max_retransmissions {
                    self.phase = LinkPhase::Closed;
                    return Vec::new();
                }
                item.retries += 1;
                item.sent_at = now;
                resends.push(item.raw.clone());
            }
        }
        resends
    }

    fn acknowledge_up_to(&mut self, ack_seq: u8) {
        while let Some(front) = self.unacked.front() {
            let diff = ack_seq.wrapping_sub(front.seq);
            if diff < 128 {
                self.unacked.pop_front();
            } else {
                break;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vector_2_link_header_and_twos_complement_checksum() {
        let hdr = [0xFF, 0x5A, 0x00, 0x1A, 0x80, 0x2B, 0x00, 0x00];
        let ck = twos_complement_checksum(&hdr);
        assert_eq!(ck, 0xE2);
        let mut full = hdr.to_vec();
        full.push(ck);
        assert!(verify_checksum(&full));
    }

    #[test]
    fn link_handshake_and_data_framing_roundtrip() {
        let mut acc = Iap2Link::new(0x10);
        let det = acc.start_detect();
        assert_eq!(det, IAP2_DETECT);

        // Peer echoes detect -> accessory sends SYN
        let (syn_out, _) = acc.on_item(ParsedLinkItem::Detect);
        assert_eq!(acc.phase(), LinkPhase::SynSent);
        assert_eq!(syn_out.len(), 1);
        let syn_pkt = LinkPacket::decode(&syn_out[0]).unwrap();
        assert_eq!(syn_pkt.control, CTRL_SYN);
        assert_eq!(syn_pkt.seq, 0x10);

        // Peer sends SYN|ACK -> accessory sends ACK and enters Open
        let mut peer_lsp = LinkSyncPayload::default();
        peer_lsp.sessions[0].id = 0x0B;
        let peer_syn_ack = LinkPacket {
            control: CTRL_SYN | CTRL_ACK,
            seq: 0x50,
            ack: 0x10,
            session_id: 0,
            payload: peer_lsp.encode(),
        };
        let (ack_out, _) = acc.on_item(ParsedLinkItem::Packet(peer_syn_ack));
        assert_eq!(acc.phase(), LinkPhase::Open);
        assert_eq!(acc.control_session_id(), 0x0B);
        assert_eq!(ack_out.len(), 1);
        let ack_pkt = LinkPacket::decode(&ack_out[0]).unwrap();
        assert_eq!(ack_pkt.control, CTRL_ACK);
        assert_eq!(ack_pkt.ack, 0x50);

        // Stream parser recovers detect + packet from fragmented chunks
        let mut parser = LinkStreamParser::default();
        let data_wire = acc.send_control_payload(&[0x40, 0x40, 0x00, 0x06, 0xAA, 0x00]);
        parser.push(&[0x00, 0x11]); // junk before resync
        parser.push(&IAP2_DETECT[..3]);
        assert!(parser.next_item().is_none());
        parser.push(&IAP2_DETECT[3..]);
        parser.push(&data_wire);
        assert_eq!(parser.next_item(), Some(ParsedLinkItem::Detect));
        let pkt = match parser.next_item().unwrap() {
            ParsedLinkItem::Packet(p) => p,
            _ => panic!("expected packet"),
        };
        assert_eq!(pkt.session_id, 0x0B);
        assert_eq!(pkt.payload, vec![0x40, 0x40, 0x00, 0x06, 0xAA, 0x00]);
    }

    #[test]
    fn unacked_count_clears_on_pure_9b_ctrl_ack_and_wraps_u8_seq() {
        let mut acc = Iap2Link::new(0xFE);
        let _ = acc.start_detect();
        let _ = acc.on_item(ParsedLinkItem::Detect);
        assert_eq!(acc.unacked_count(), 1); // SYN seq=0xFE

        let peer_syn_ack = LinkPacket {
            control: CTRL_SYN | CTRL_ACK,
            seq: 0x20,
            ack: 0xFE,
            session_id: 0,
            payload: LinkSyncPayload::default().encode(),
        };
        let _ = acc.on_item(ParsedLinkItem::Packet(peer_syn_ack));
        assert_eq!(acc.phase(), LinkPhase::Open);
        assert_eq!(acc.unacked_count(), 0);

        // Send 0x5703-like control payload at seq=0xFF, then a second at wrapped seq=0x00
        let _ = acc.send_control_payload(&[0x40, 0x40, 0x00, 0x06, 0x57, 0x03]);
        assert_eq!(acc.unacked_count(), 1);
        // Stale duplicate ACK for previous seq=0xFE must NOT clear seq=0xFF
        let stale_ack = LinkPacket {
            control: CTRL_ACK,
            seq: 0x20,
            ack: 0xFE,
            session_id: 0,
            payload: Vec::new(),
        };
        let stale_raw = stale_ack.encode();
        assert_eq!(stale_raw.len(), 9);
        let _ = acc.on_item(ParsedLinkItem::Packet(
            LinkPacket::decode(&stale_raw).unwrap(),
        ));
        assert_eq!(acc.unacked_count(), 1);

        // Pure 9-byte CTRL_ACK for seq=0xFF clears unacked_count to 0
        let ack_ff = LinkPacket {
            control: CTRL_ACK,
            seq: 0x20,
            ack: 0xFF,
            session_id: 0,
            payload: Vec::new(),
        };
        let _ = acc.on_item(ParsedLinkItem::Packet(
            LinkPacket::decode(&ack_ff.encode()).unwrap(),
        ));
        assert_eq!(acc.unacked_count(), 0);

        // Wraparound seq=0x00 -> pure ACK(0x00) clears cleanly
        let _ = acc.send_control_payload(&[0x40, 0x40, 0x00, 0x06, 0x57, 0x03]);
        assert_eq!(acc.unacked_count(), 1);
        let ack_00 = LinkPacket {
            control: CTRL_ACK,
            seq: 0x20,
            ack: 0x00,
            session_id: 0,
            payload: Vec::new(),
        };
        let _ = acc.on_item(ParsedLinkItem::Packet(
            LinkPacket::decode(&ack_00.encode()).unwrap(),
        ));
        assert_eq!(acc.unacked_count(), 0);
    }
}
