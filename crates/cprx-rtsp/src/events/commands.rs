// SPDX-License-Identifier: GPL-3.0-or-later
//! Typed AirPlay Reverse Event `POST /command` senders on [`ReverseEventSender`].

use super::queue::ReverseEventSender;
use super::{EventCommandKind, EventPriority, OutboundPayload};
use crate::bplist::Plist;
use std::borrow::Cow;

impl ReverseEventSender {
    /// Queues a reverse-event `POST /command` onto the open channel. Returns `false` if closed.
    #[must_use]
    pub fn send_command(&self, cmd_type: &str, params: Plist, priority: EventPriority) -> bool {
        let kind = if priority == EventPriority::Hid {
            EventCommandKind::OtherHid
        } else {
            EventCommandKind::ControlOrIap2
        };
        self.enqueue_non_touch(
            OutboundPayload::Command {
                cmd_type: Cow::Owned(cmd_type.to_string()),
                params,
            },
            priority,
            kind,
        )
    }

    /// Queues a generic `hidSendReport` onto the open reverse event channel. Returns `false` if closed.
    #[must_use]
    pub fn send_hid_report(&self, uuid: &str, report: &[u8]) -> bool {
        self.enqueue_non_touch(
            OutboundPayload::from_hid_report(Cow::Owned(uuid.to_string()), report),
            EventPriority::Hid,
            EventCommandKind::OtherHid,
        )
    }

    /// Zero-allocation variant of [`Self::send_hid_report`] for static HID device UUID constants.
    #[must_use]
    pub fn send_hid_report_static(&self, uuid: &'static str, report: &[u8]) -> bool {
        self.enqueue_non_touch(
            OutboundPayload::from_hid_report(Cow::Borrowed(uuid), report),
            EventPriority::Hid,
            EventCommandKind::OtherHid,
        )
    }

    /// Queues a rotary knob `hidSendReport` onto the open reverse event channel with
    /// 1-in-flight pacing and signed relative delta coalescing for pure rotary turns.
    #[must_use]
    pub fn send_knob_hid_report(&self, uuid: &str, report: &[u8]) -> bool {
        self.enqueue_knob(Cow::Owned(uuid.to_string()), report)
    }

    /// Zero-allocation variant of [`Self::send_knob_hid_report`] for static HID UUID constants.
    #[must_use]
    pub fn send_knob_hid_report_static(&self, uuid: &'static str, report: &[u8]) -> bool {
        self.enqueue_knob(Cow::Borrowed(uuid), report)
    }

    /// Sends a touch HID report (5B single-touch or 24B 4-slot multi-touch), optionally coalescing
    /// back-to-back moves that preserve the exact same tip-switch contact bitmask.
    /// Returns `false` if the reverse event channel is closed.
    #[must_use]
    pub fn send_touch_hid_report(&self, uuid: &str, report: &[u8], coalesce: bool) -> bool {
        self.enqueue_touch(Cow::Owned(uuid.to_string()), report, coalesce, false)
    }

    /// Zero-allocation touch HID report enqueue with explicit edge override (e.g. `force_edge = true`
    /// for `Touch Down`, `Touch Up`, multi-finger count changes, and mandatory `pre_up_move` flushes).
    #[must_use]
    pub fn send_touch_hid_report_classified(
        &self,
        uuid: &'static str,
        report: &[u8],
        coalesce: bool,
        force_edge: bool,
    ) -> bool {
        self.enqueue_touch(Cow::Borrowed(uuid), report, coalesce, force_edge)
    }

    #[must_use]
    pub fn send_force_keyframe(&self, display_uuid: &str) -> bool {
        self.send_command(
            "forceKeyFrame",
            Plist::dict(vec![("uuid", Plist::String(display_uuid.to_string()))]),
            EventPriority::Control,
        )
    }

    #[must_use]
    pub fn send_night_mode(&self, enabled: bool) -> bool {
        self.send_command(
            "setNightMode",
            Plist::dict(vec![("nightMode", Plist::Bool(enabled))]),
            EventPriority::Control,
        )
    }

    #[must_use]
    pub fn send_request_ui(&self, url: &str) -> bool {
        let params = if url.is_empty() {
            Plist::dict(vec![])
        } else {
            Plist::dict(vec![("url", Plist::String(url.to_string()))])
        };
        self.send_command("requestUI", params, EventPriority::Control)
    }

    #[must_use]
    pub fn send_request_siri(&self, action: u8) -> bool {
        self.send_command(
            "requestSiri",
            Plist::dict(vec![("siriAction", Plist::UInt(u64::from(action)))]),
            EventPriority::Control,
        )
    }

    /// Returns `true` when the reverse event channel is open and the iAP2 queue has ample
    /// headroom (`< 16` pending items, well below the 32-item cap) so sequenced iAP2 link packets
    /// can be enqueued without risking queue-overflow drops and `tx_seq` gaps.
    pub fn can_queue_iap2(&self) -> bool {
        self.can_queue_iap2_inner()
    }

    #[must_use]
    pub fn send_iap2_message(&self, data: &[u8]) -> bool {
        self.enqueue_non_touch(
            OutboundPayload::Command {
                cmd_type: Cow::Borrowed("iAPSendMessage"),
                params: Plist::dict(vec![("data", Plist::Data(data.to_vec()))]),
            },
            EventPriority::Iap2,
            EventCommandKind::ControlOrIap2,
        )
    }
}
