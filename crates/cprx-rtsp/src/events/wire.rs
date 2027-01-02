// SPDX-License-Identifier: GPL-3.0-or-later
//! Reusable-buffer `POST /command` RTSP + `bplist00` wire encoder.

use super::{OutboundCommand, OutboundPayload};
use crate::bplist::{self, Plist};
use std::io::Write;

/// Encodes one outbound `POST /command` RTSP request into reusable `bplist_buf` and `wire_buf`.
/// Returns `false` only if `bplist::encode_into` rejects a malformed command plist.
pub(super) fn encode_outbound_command_into(
    cmd: OutboundCommand,
    cseq: u32,
    bplist_buf: &mut Vec<u8>,
    wire_buf: &mut Vec<u8>,
) -> bool {
    let body_plist = match cmd.payload {
        OutboundPayload::HidReport { uuid, report, len } => Plist::dict(vec![
            ("type", Plist::String("hidSendReport".into())),
            ("uuid", Plist::String(uuid.into_owned())),
            (
                "hidReport",
                Plist::Data(report[..usize::from(len)].to_vec()),
            ),
        ]),
        OutboundPayload::Command { cmd_type, params } => {
            // `hidSendReport` is the sole AirPlay `/command` flattened at the top level
            // (no `"params"` wrapper: `{ "type": "hidSendReport", "uuid": ..., "hidReport": ... }`).
            if cmd_type == "hidSendReport" {
                let mut entries = vec![("type".to_string(), Plist::String(cmd_type.into_owned()))];
                if let Plist::Dict(kv) = params {
                    entries.extend(kv);
                }
                Plist::Dict(entries)
            } else {
                Plist::dict(vec![
                    ("type", Plist::String(cmd_type.into_owned())),
                    ("params", params),
                ])
            }
        }
    };
    if bplist::encode_into(&body_plist, bplist_buf).is_err() {
        return false;
    }

    wire_buf.clear();
    let _ = write!(
        wire_buf,
        "POST /command RTSP/1.0\r\nCSeq: {cseq}\r\nContent-Type: application/x-apple-binary-plist\r\n"
    );
    if !bplist_buf.is_empty() {
        let _ = write!(wire_buf, "Content-Length: {}\r\n", bplist_buf.len());
    }
    wire_buf.extend_from_slice(b"\r\n");
    wire_buf.extend_from_slice(bplist_buf);
    true
}
