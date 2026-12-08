// SPDX-License-Identifier: GPL-3.0-or-later
//! 802.11 Apple Wireless CarPlay Vendor Information Element (`00:A0:40`, `docs/WIRE_SPEC.md` §4).

pub const APPLE_CARPLAY_OUI: [u8; 3] = [0x00, 0xA0, 0x40];
pub const CARPLAY_IE_SUBTYPE: u8 = 0x00;
pub const CARPLAY_WIRELESS_FLAGS: [u8; 2] = [0x00, 0x22];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarPlayVendorIe {
    pub name: String,
    pub manufacturer: String,
    pub model: String,
    pub oui: [u8; 3],
    pub bt_mac: [u8; 6],
    pub wifi_mac: [u8; 6],
}

impl CarPlayVendorIe {
    pub fn encode(&self) -> Vec<u8> {
        let mut payload = Vec::with_capacity(68);
        payload.extend_from_slice(&APPLE_CARPLAY_OUI);
        payload.push(CARPLAY_IE_SUBTYPE);
        push_tlv(&mut payload, 0x00, &CARPLAY_WIRELESS_FLAGS);
        push_cstr(&mut payload, 0x01, &self.name);
        push_cstr(&mut payload, 0x02, &self.manufacturer);
        push_cstr(&mut payload, 0x03, &self.model);
        push_tlv(&mut payload, 0x04, &self.oui);
        push_tlv(&mut payload, 0x06, &self.bt_mac);
        push_tlv(&mut payload, 0x07, &self.wifi_mac);

        let mut ie = Vec::with_capacity(2 + payload.len());
        ie.push(0xDD);
        ie.push(payload.len() as u8);
        ie.extend_from_slice(&payload);
        ie
    }
}

fn push_tlv(out: &mut Vec<u8>, tag: u8, val: &[u8]) {
    out.push(tag);
    out.push(val.len() as u8);
    out.extend_from_slice(val);
}

fn push_cstr(out: &mut Vec<u8>, tag: u8, s: &str) {
    let mut b = s.as_bytes().to_vec();
    b.push(0);
    push_tlv(out, tag, &b);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vector_1_wireless_carplay_vendor_ie() {
        let ie = CarPlayVendorIe {
            name: "CarPlay".into(),
            manufacturer: "cprxd".into(),
            model: "cprxd".into(),
            oui: [0x02, 0x11, 0x22],
            bt_mac: [0x02, 0x11, 0x22, 0x33, 0x44, 0x55],
            wifi_mac: [0x02, 0x11, 0x22, 0x33, 0x44, 0x56],
        };
        let raw = ie.encode();
        assert_eq!(raw.len(), 57);
        assert_eq!(
            &raw[..10],
            &[0xDD, 0x37, 0x00, 0xA0, 0x40, 0x00, 0x00, 0x02, 0x00, 0x22]
        );
        assert_eq!(
            &raw[raw.len() - 16..],
            &[
                0x06, 0x06, 0x02, 0x11, 0x22, 0x33, 0x44, 0x55, 0x07, 0x06, 0x02, 0x11, 0x22, 0x33,
                0x44, 0x56
            ]
        );
    }
}
