// SPDX-License-Identifier: GPL-3.0-or-later
//! Reverse Event `POST /command` HTTP/RTSP and binary-plist response inspection and formatting.

use super::telemetry::InflightEntry;
use super::{EventTelemetryKind, OutboundPayload};
use crate::bplist::{self, Plist};
use crate::rtsp_wire::RtspResponse;
use std::borrow::Cow;
use std::fmt::Write as _;
use std::time::{Duration, Instant};

/// Minimum interval between error logs emitted for high-rate hot-path commands (`hidSendReport`).
const HOT_PATH_ERR_MIN_INTERVAL: Duration = Duration::from_millis(500);
/// Maximum formatted byte budget for decoded plist payloads in a single log line.
const MAX_FORMATTED_PLIST_BYTES: usize = 512;
/// Maximum raw body preview bytes logged when a non-empty response fails `bplist00` decoding.
const MAX_RAW_PREVIEW_BYTES: usize = 32;

/// Zero-allocation command tag extraction for outbound Reverse Event `POST /command` payloads.
pub(super) fn cmd_tag_from_payload(payload: &OutboundPayload) -> Cow<'static, str> {
    match payload {
        OutboundPayload::HidReport { .. } => Cow::Borrowed("hidSendReport"),
        OutboundPayload::Command { cmd_type, .. } => cmd_type.clone(),
    }
}

/// Stateful inspector for Reverse Event `POST /command` replies with hot-path error rate limiting.
#[derive(Default)]
pub(super) struct ReverseReplyInspector {
    last_hot_path_err: Option<Instant>,
    hot_path_err_suppressed: u32,
}

enum DecodedBody {
    Empty,
    Plist(Plist),
    DecodeErr(String),
}

impl ReverseReplyInspector {
    pub(super) fn inspect(
        &mut self,
        entry: &InflightEntry,
        resp: &RtspResponse,
        now: Instant,
    ) -> Option<(EventTelemetryKind, String)> {
        let http_ok = resp.status_code == 200;
        let resp_cseq_mismatch = resp
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("CSeq"))
            .map(|(_, v)| v.as_str())
            .filter(|raw| raw.trim().parse::<u32>().ok() != Some(entry.cseq));

        let decoded = decode_reply_body(&resp.body);
        let (plist_status, status_type_err) = extract_plist_status(&decoded);

        let is_error = !http_ok
            || matches!(decoded, DecodedBody::DecodeErr(_))
            || status_type_err
            || plist_status.is_some_and(|s| s != 0)
            || resp_cseq_mismatch.is_some();
        let is_change_modes = entry.cmd.as_ref() == "changeModes";
        if !is_error && !is_change_modes {
            return None;
        }

        let suppressed = if is_error && entry.cmd.as_ref() == "hidSendReport" {
            if self
                .last_hot_path_err
                .is_some_and(|last| now.saturating_duration_since(last) < HOT_PATH_ERR_MIN_INTERVAL)
            {
                self.hot_path_err_suppressed = self.hot_path_err_suppressed.saturating_add(1);
                return None;
            }
            self.last_hot_path_err = Some(now);
            Some(std::mem::take(&mut self.hot_path_err_suppressed))
        } else {
            None
        };

        let mut line = String::with_capacity(192);
        append_reply_header(&mut line, entry, resp, http_ok, resp_cseq_mismatch);
        append_reply_body(
            &mut line,
            &decoded,
            &resp.body,
            plist_status,
            status_type_err,
            is_change_modes,
        );
        if let Some(sup) = suppressed {
            let _ = write!(line, " suppressed={sup}");
        }

        let kind = if is_error {
            EventTelemetryKind::ReverseCmdError
        } else {
            EventTelemetryKind::ReverseCmdReply
        };
        Some((kind, line))
    }
}

fn decode_reply_body(body: &[u8]) -> DecodedBody {
    if body.is_empty() {
        DecodedBody::Empty
    } else {
        match bplist::decode(body) {
            Ok(pl) => DecodedBody::Plist(pl),
            Err(e) => DecodedBody::DecodeErr(e.to_string()),
        }
    }
}

fn extract_plist_status(decoded: &DecodedBody) -> (Option<i64>, bool) {
    match decoded {
        DecodedBody::Plist(pl) => {
            if pl.as_dict().is_none() {
                return (None, true);
            }
            match pl.get("status") {
                None => (None, false),
                Some(v) => match v.as_i64() {
                    Some(code) => (Some(code), false),
                    None => (None, true),
                },
            }
        }
        DecodedBody::Empty | DecodedBody::DecodeErr(_) => (None, false),
    }
}

fn append_reply_header(
    line: &mut String,
    entry: &InflightEntry,
    resp: &RtspResponse,
    http_ok: bool,
    resp_cseq_mismatch: Option<&str>,
) {
    let cmd_safe = sanitize_token(entry.cmd.as_ref(), 48);
    let _ = write!(line, "cmd={cmd_safe} cseq={}", entry.cseq);
    if let Some(rc) = resp_cseq_mismatch {
        let _ = write!(line, " resp_cseq={}", sanitize_token(rc, 24));
    }
    if http_ok {
        line.push_str(" http=200");
    } else {
        let reason = sanitize_reason(&resp.reason, 48);
        if reason.is_empty() {
            let _ = write!(line, " http={}", resp.status_code);
        } else {
            let _ = write!(line, " http={}({reason})", resp.status_code);
        }
    }
    let _ = write!(line, " body_len={}", resp.body.len());
}

fn append_reply_body(
    line: &mut String,
    decoded: &DecodedBody,
    raw_body: &[u8],
    plist_status: Option<i64>,
    status_type_err: bool,
    is_change_modes: bool,
) {
    match decoded {
        DecodedBody::Empty => {
            if is_change_modes {
                line.push_str(" status=none params=none");
            }
        }
        DecodedBody::DecodeErr(err) => {
            let _ = write!(
                line,
                " decode_err={} raw_preview={}",
                sanitize_reason(err, 96),
                format_raw_preview(raw_body)
            );
        }
        DecodedBody::Plist(pl) => {
            if pl.as_dict().is_none() {
                line.push_str(" status=non_dict body=");
                format_plist_bounded(pl, line, 256);
                return;
            }
            match plist_status {
                Some(code) => {
                    let _ = write!(line, " status={code}");
                }
                None if status_type_err => line.push_str(" status=non_int"),
                None => line.push_str(" status=none"),
            }
            if let Some(params) = pl.get("params") {
                line.push_str(" params=");
                format_plist_bounded(params, line, MAX_FORMATTED_PLIST_BYTES);
            } else if is_change_modes {
                line.push_str(" params=none");
            }
            let extras: Vec<(&str, &Plist)> = pl
                .as_dict()
                .map(|entries| {
                    entries
                        .iter()
                        .filter(|(k, _)| k != "status" && k != "params")
                        .map(|(k, v)| (k.as_str(), v))
                        .collect()
                })
                .unwrap_or_default();
            if !extras.is_empty() {
                line.push_str(" extra=");
                let limit_end = line.len().saturating_add(256);
                let _ = format_dict_entries(extras, line, limit_end, 0);
            }
        }
    }
}

fn sanitize_token(s: &str, max_chars: usize) -> String {
    s.chars()
        .take(max_chars)
        .map(|c| if c.is_ascii_graphic() { c } else { '_' })
        .collect()
}

fn sanitize_reason(s: &str, max_chars: usize) -> String {
    s.trim()
        .chars()
        .take(max_chars)
        .map(|c| {
            if c.is_ascii_graphic() {
                c
            } else if c == ' ' {
                '_'
            } else {
                '.'
            }
        })
        .collect()
}

fn format_raw_preview(bytes: &[u8]) -> String {
    let take = bytes.len().min(MAX_RAW_PREVIEW_BYTES);
    let mut out = String::with_capacity(take * 2 + 4);
    for b in &bytes[..take] {
        let _ = write!(out, "{b:02x}");
    }
    if bytes.len() > take {
        out.push_str("...");
    }
    out
}

fn push_bounded(out: &mut String, limit_end: usize, s: &str) -> bool {
    let rem = limit_end.saturating_sub(out.len());
    if rem == 0 {
        return false;
    }
    if s.len() <= rem {
        out.push_str(s);
        true
    } else {
        let keep = rem.saturating_sub(3);
        let mut cut = keep.min(s.len());
        while cut > 0 && !s.is_char_boundary(cut) {
            cut -= 1;
        }
        out.push_str(&s[..cut]);
        out.push_str("...");
        false
    }
}

fn format_plist_bounded(pl: &Plist, out: &mut String, max_bytes: usize) {
    let limit_end = out.len().saturating_add(max_bytes);
    let _ = format_plist_rec(pl, out, limit_end, 0);
}

fn format_dict_entries(
    mut entries: Vec<(&str, &Plist)>,
    out: &mut String,
    limit_end: usize,
    depth: usize,
) -> bool {
    entries.sort_by_key(|(k, _)| *k);
    if !push_bounded(out, limit_end, "{") {
        return false;
    }
    for (idx, (k, v)) in entries.into_iter().enumerate() {
        if idx > 0 && !push_bounded(out, limit_end, ",") {
            return false;
        }
        let k_safe = sanitize_token(k, 48);
        if !push_bounded(out, limit_end, &k_safe) || !push_bounded(out, limit_end, ":") {
            return false;
        }
        if !format_plist_rec(v, out, limit_end, depth + 1) {
            return false;
        }
    }
    push_bounded(out, limit_end, "}")
}

fn format_plist_rec(pl: &Plist, out: &mut String, limit_end: usize, depth: usize) -> bool {
    if depth >= 8 {
        return push_bounded(out, limit_end, "...");
    }
    match pl {
        Plist::Null => push_bounded(out, limit_end, "null"),
        Plist::Bool(b) => push_bounded(out, limit_end, if *b { "true" } else { "false" }),
        Plist::Int(v) => push_bounded(out, limit_end, &v.to_string()),
        Plist::UInt(v) => push_bounded(out, limit_end, &v.to_string()),
        Plist::Real(v) | Plist::Date(v) => push_bounded(out, limit_end, &format!("{v:.3}")),
        Plist::Data(b) => push_bounded(out, limit_end, &format!("<{}B>", b.len())),
        Plist::String(s) => {
            let safe: String = s
                .chars()
                .take(64)
                .map(|c| {
                    if c.is_ascii_graphic() || c == ' ' {
                        c
                    } else {
                        '?'
                    }
                })
                .collect();
            push_bounded(out, limit_end, &format!("{safe:?}"))
        }
        Plist::Array(items) => {
            if !push_bounded(out, limit_end, "[") {
                return false;
            }
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 && !push_bounded(out, limit_end, ",") {
                    return false;
                }
                if !format_plist_rec(item, out, limit_end, depth + 1) {
                    return false;
                }
            }
            push_bounded(out, limit_end, "]")
        }
        Plist::Dict(entries) => {
            let refs = entries.iter().map(|(k, v)| (k.as_str(), v)).collect();
            format_dict_entries(refs, out, limit_end, depth)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::{EventCommandKind, PacingClass};

    fn make_entry(cseq: u32, cmd: &'static str) -> InflightEntry {
        let now = Instant::now();
        InflightEntry {
            cseq,
            cmd: Cow::Borrowed(cmd),
            kind: EventCommandKind::ControlOrIap2,
            pacing: PacingClass::Immediate,
            enqueued_at: now,
            written_at: now,
            inflight_depth: 1,
        }
    }

    #[test]
    fn change_modes_200_ok_logs_status_and_decoded_params() {
        let mut insp = ReverseReplyInspector::default();
        let entry = make_entry(7, "changeModes");
        let body = bplist::encode(&Plist::dict(vec![
            ("status", Plist::Int(0)),
            (
                "params",
                Plist::dict(vec![(
                    "resources",
                    Plist::Array(vec![Plist::dict(vec![
                        ("resourceID", Plist::UInt(2)),
                        ("entity", Plist::UInt(2)),
                        ("permanentEntity", Plist::UInt(2)),
                    ])]),
                )]),
            ),
        ]))
        .unwrap();
        let resp = RtspResponse::ok("7", Some("application/x-apple-binary-plist"), body);
        let (kind, line) = insp.inspect(&entry, &resp, Instant::now()).unwrap();
        assert_eq!(kind, EventTelemetryKind::ReverseCmdReply);
        assert!(line.contains("cmd=changeModes cseq=7 http=200"));
        assert!(line.contains("status=0"));
        assert!(
            line.contains("params={resources:[{entity:2,permanentEntity:2,resourceID:2}]}"),
            "got: {line}"
        );
    }

    #[test]
    fn non_zero_plist_status_and_non_200_http_emit_reverse_cmd_error() {
        let mut insp = ReverseReplyInspector::default();
        let entry = make_entry(9, "changeModes");
        let body = bplist::encode(&Plist::dict(vec![("status", Plist::Int(-6705))])).unwrap();
        let resp = RtspResponse::ok("9", Some("application/x-apple-binary-plist"), body);
        let (kind, line) = insp.inspect(&entry, &resp, Instant::now()).unwrap();
        assert_eq!(kind, EventTelemetryKind::ReverseCmdError);
        assert!(
            line.contains("cmd=changeModes cseq=9 http=200")
                && line.contains("status=-6705")
                && line.contains("params=none"),
            "got: {line}"
        );

        let http_err = RtspResponse::status(400, "Bad Request", "9");
        let (kind2, line2) = insp.inspect(&entry, &http_err, Instant::now()).unwrap();
        assert_eq!(kind2, EventTelemetryKind::ReverseCmdError);
        assert!(
            line2.contains("cmd=changeModes cseq=9 http=400(Bad_Request)"),
            "got: {line2}"
        );
    }

    #[test]
    fn hot_path_hid_ok_is_silent_and_errors_are_rate_limited() {
        let mut insp = ReverseReplyInspector::default();
        let t0 = Instant::now();
        let ok_body = bplist::encode(&Plist::dict(vec![("status", Plist::Int(0))])).unwrap();
        let ok_resp = RtspResponse::ok("1", Some("application/x-apple-binary-plist"), ok_body);
        assert!(
            insp.inspect(&make_entry(1, "hidSendReport"), &ok_resp, t0)
                .is_none()
        );

        let err_body = bplist::encode(&Plist::dict(vec![("status", Plist::Int(-6700))])).unwrap();
        let err_resp1 = RtspResponse::ok(
            "2",
            Some("application/x-apple-binary-plist"),
            err_body.clone(),
        );
        let (kind1, line1) = insp
            .inspect(&make_entry(2, "hidSendReport"), &err_resp1, t0)
            .unwrap();
        assert_eq!(kind1, EventTelemetryKind::ReverseCmdError);
        assert!(line1.contains("suppressed=0"), "got: {line1}");

        // Second error within 500 ms is suppressed.
        let err_resp2 = RtspResponse::ok(
            "3",
            Some("application/x-apple-binary-plist"),
            err_body.clone(),
        );
        assert!(
            insp.inspect(
                &make_entry(3, "hidSendReport"),
                &err_resp2,
                t0 + Duration::from_millis(100),
            )
            .is_none()
        );

        // After 500 ms, emits with suppressed=1.
        let err_resp3 = RtspResponse::ok("4", Some("application/x-apple-binary-plist"), err_body);
        let (_, line3) = insp
            .inspect(
                &make_entry(4, "hidSendReport"),
                &err_resp3,
                t0 + HOT_PATH_ERR_MIN_INTERVAL,
            )
            .unwrap();
        assert!(line3.contains("suppressed=1"), "got: {line3}");
    }

    #[test]
    fn malformed_non_empty_body_logs_decode_err_and_raw_preview() {
        let mut insp = ReverseReplyInspector::default();
        let entry = make_entry(3, "requestUI");
        let resp = RtspResponse::ok("3", Some("text/plain"), b"not-a-bplist".to_vec());
        let (kind, line) = insp.inspect(&entry, &resp, Instant::now()).unwrap();
        assert_eq!(kind, EventTelemetryKind::ReverseCmdError);
        assert!(
            line.contains("cmd=requestUI cseq=3 http=200 body_len=12 decode_err=")
                && line.contains("raw_preview="),
            "got: {line}"
        );
    }

    #[test]
    fn non_dict_root_bplist_on_200_ok_emits_reverse_cmd_error() {
        let mut insp = ReverseReplyInspector::default();
        let entry = make_entry(11, "requestUI");
        let body = bplist::encode(&Plist::Array(vec![Plist::Int(1), Plist::Int(2)])).unwrap();
        let resp = RtspResponse::ok("11", Some("application/x-apple-binary-plist"), body);
        let (kind, line) = insp.inspect(&entry, &resp, Instant::now()).unwrap();
        assert_eq!(kind, EventTelemetryKind::ReverseCmdError);
        assert!(
            line.contains("cmd=requestUI cseq=11 http=200")
                && line.contains("status=non_dict body=[1,2]"),
            "got: {line}"
        );
    }
}
