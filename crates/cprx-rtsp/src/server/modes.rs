// SPDX-License-Identifier: GPL-3.0-or-later
//! AirPlay CarPlay resource/app-state mode tracking (`WireModesState`) and `changeModes` plist builder.

use crate::bplist::Plist;
use std::time::{Duration, Instant};

/// AirPlay `MainAudio` transfer tuple: Accessory `Take` (`1`) with `Never` (`1000`) take/borrow constraints.
pub const MAIN_AUDIO_TAKE_NEVER: (u8, u16, u16) = (1, 1000, 1000);
/// AirPlay `MainAudio` transfer tuple: Accessory `Borrow` (`3`) with `Never` (`1000`) `unborrowConstraint`.
pub const MAIN_AUDIO_BORROW_NEVER: (u8, u16, u16) = (3, 1000, 1000);
/// AirPlay `MainAudio` transfer tuple: Accessory `Unborrow` (`4`) releasing a temporary borrow back to `permanentEntity`.
pub const MAIN_AUDIO_UNBORROW: (u8, u16, u16) = (4, 100, 100);
/// Maximum reactive `Borrow(Never)` re-asserts sent per unready episode in response to inbound `modesChanged`.
pub const MAIN_AUDIO_RETAKE_MAX_ATTEMPTS: u8 = 3;
/// Minimum spacing between reactive `Borrow(Never)` re-asserts to avoid peer ping-pong floods.
pub const MAIN_AUDIO_RETAKE_COOLDOWN: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WireModesState {
    pub screen_entity: u8,
    pub screen_permanent: u8,
    pub main_audio_entity: u8,
    pub main_audio_permanent: u8,
    pub speech_entity: u8,
    pub speech_mode: i8,
    pub phone_call_entity: u8,
    pub turn_by_turn_entity: u8,
}

impl WireModesState {
    pub fn initial() -> Self {
        Self {
            screen_entity: 1,
            screen_permanent: 1,
            main_audio_entity: 2,
            main_audio_permanent: 2,
            speech_entity: 0,
            speech_mode: -1,
            phone_call_entity: 0,
            turn_by_turn_entity: 0,
        }
    }

    pub fn update_from_plist(&mut self, params: &Plist) {
        if let Some(resources) = params.get("resources").and_then(Plist::as_array) {
            for r in resources {
                let rid = r.get("resourceID").and_then(Plist::as_u64).unwrap_or(0);
                let tt = r
                    .get("transferType")
                    .and_then(Plist::as_u64)
                    .map(|v| v as u8);
                let ent = r.get("entity").and_then(Plist::as_u64).map(|v| v as u8);
                let perm = r
                    .get("permanentEntity")
                    .and_then(Plist::as_u64)
                    .map(|v| v as u8);
                let apply_res = |e: &mut u8, p: &mut u8| {
                    if let Some(t) = tt {
                        // Inbound changeModes is from Controller (entity = 1).
                        match t {
                            1 => {
                                *e = 1;
                                *p = 1;
                            }
                            2 => {
                                *e = 2;
                                *p = 2;
                            }
                            3 => {
                                *e = 1;
                            }
                            4 => {
                                *e = *p;
                            }
                            _ => {}
                        }
                    }
                    if let Some(v) = ent {
                        *e = v;
                    }
                    if let Some(v) = perm {
                        *p = v;
                    }
                };
                match rid {
                    1 => apply_res(&mut self.screen_entity, &mut self.screen_permanent),
                    2 => apply_res(&mut self.main_audio_entity, &mut self.main_audio_permanent),
                    _ => {}
                }
            }
        }
        if let Some(states) = params.get("appStates").and_then(Plist::as_array) {
            for s in states {
                let sid = s.get("appStateID").and_then(Plist::as_u64).unwrap_or(0);
                let ent = s.get("entity").and_then(Plist::as_u64).map(|v| v as u8);
                match sid {
                    1 => {
                        if let Some(e) = ent {
                            self.speech_entity = e;
                        }
                        if let Some(sm) = s.get("speechMode").and_then(Plist::as_i64) {
                            self.speech_mode = sm as i8;
                        }
                    }
                    2 => {
                        if let Some(e) = ent {
                            self.phone_call_entity = e;
                        }
                    }
                    3 => {
                        if let Some(e) = ent {
                            self.turn_by_turn_entity = e;
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    pub fn to_plist(&self) -> Plist {
        Plist::dict(vec![
            (
                "resources",
                Plist::Array(vec![
                    Plist::dict(vec![
                        ("resourceID", Plist::UInt(1)),
                        ("entity", Plist::UInt(u64::from(self.screen_entity))),
                        (
                            "permanentEntity",
                            Plist::UInt(u64::from(self.screen_permanent)),
                        ),
                    ]),
                    Plist::dict(vec![
                        ("resourceID", Plist::UInt(2)),
                        ("entity", Plist::UInt(u64::from(self.main_audio_entity))),
                        (
                            "permanentEntity",
                            Plist::UInt(u64::from(self.main_audio_permanent)),
                        ),
                    ]),
                ]),
            ),
            (
                "appStates",
                Plist::Array(vec![
                    Plist::dict(vec![
                        ("appStateID", Plist::UInt(1)),
                        ("entity", Plist::UInt(u64::from(self.speech_entity))),
                        ("speechMode", Plist::Int(i64::from(self.speech_mode))),
                    ]),
                    Plist::dict(vec![
                        ("appStateID", Plist::UInt(2)),
                        ("entity", Plist::UInt(u64::from(self.phone_call_entity))),
                    ]),
                    Plist::dict(vec![
                        ("appStateID", Plist::UInt(3)),
                        ("entity", Plist::UInt(u64::from(self.turn_by_turn_entity))),
                    ]),
                ]),
            ),
        ])
    }
}

fn build_resource_transfer_plist(resource_id: u64, tt: u8, tc: u16, bc: u16) -> Plist {
    match tt {
        1 => Plist::dict(vec![
            ("resourceID", Plist::UInt(resource_id)),
            ("transferType", Plist::UInt(1)),
            ("transferPriority", Plist::UInt(500)),
            ("takeConstraint", Plist::UInt(u64::from(tc))),
            ("borrowConstraint", Plist::UInt(u64::from(bc))),
        ]),
        3 => Plist::dict(vec![
            ("resourceID", Plist::UInt(resource_id)),
            ("transferType", Plist::UInt(3)),
            ("transferPriority", Plist::UInt(500)),
            ("unborrowConstraint", Plist::UInt(u64::from(tc.max(bc)))),
        ]),
        _ => Plist::dict(vec![
            ("resourceID", Plist::UInt(resource_id)),
            ("transferType", Plist::UInt(u64::from(tt))),
        ]),
    }
}

/// Converts a high-level mode transfer request into an AirPlay `/command changeModes` plist.
/// Constraint values are exact AirPlay wire constants (`100` Anytime, `500` UserInitiated, `1000` Never).
pub fn build_change_modes_plist(
    screen_transfer: Option<(u8, u16, u16)>,
    audio_transfer: Option<(u8, u16, u16)>,
    turn_by_turn: Option<u8>,
    phone_call: Option<u8>,
    speech: Option<(u8, i8)>,
) -> Plist {
    let mut resources = Vec::new();
    if let Some((tt, tc, bc)) = screen_transfer {
        resources.push(build_resource_transfer_plist(1, tt, tc, bc));
    }
    if let Some((tt, tc, bc)) = audio_transfer {
        resources.push(build_resource_transfer_plist(2, tt, tc, bc));
    }
    let mut app_states = Vec::new();
    if let Some((ent, sm)) = speech {
        app_states.push(Plist::dict(vec![
            ("appStateID", Plist::UInt(1)),
            ("entity", Plist::UInt(u64::from(ent))),
            ("speechMode", Plist::Int(i64::from(sm))),
        ]));
    }
    if let Some(ent) = phone_call {
        app_states.push(Plist::dict(vec![
            ("appStateID", Plist::UInt(2)),
            ("entity", Plist::UInt(u64::from(ent))),
        ]));
    }
    if let Some(ent) = turn_by_turn {
        app_states.push(Plist::dict(vec![
            ("appStateID", Plist::UInt(3)),
            ("entity", Plist::UInt(u64::from(ent))),
        ]));
    }
    let mut entries = Vec::new();
    if !resources.is_empty() {
        entries.push(("resources", Plist::Array(resources)));
    }
    if !app_states.is_empty() {
        entries.push(("appStates", Plist::Array(app_states)));
    }
    Plist::dict(entries)
}

/// Builds a reverse `POST /command changeModes` plist temporarily borrowing `MainAudio`
/// (`resourceID = 2`) for the Accessory with `unborrowConstraint = Never` (`1000`).
pub fn build_main_audio_borrow_never_plist() -> Plist {
    build_change_modes_plist(None, Some(MAIN_AUDIO_BORROW_NEVER), None, None, None)
}

/// Builds a reverse `POST /command changeModes` plist releasing a temporary `MainAudio`
/// (`resourceID = 2`) borrow via bare `Unborrow` (`4`) so iOS restores `permanentEntity`.
pub fn build_main_audio_unborrow_plist() -> Plist {
    build_change_modes_plist(None, Some(MAIN_AUDIO_UNBORROW), None, None, None)
}

/// Returns `true` when a mode command `params` dictionary includes a `resourceID = 2` (`MainAudio`) entry.
pub(super) fn params_updates_main_audio_resource(params: &Plist) -> bool {
    params
        .get("resources")
        .and_then(Plist::as_array)
        .is_some_and(|resources| {
            resources
                .iter()
                .any(|r| r.get("resourceID").and_then(Plist::as_u64) == Some(2))
        })
}

/// Returns `true` when an inbound `changeModes` `params` dictionary requests `MainAudio`
/// (`resourceID = 2`) for the Controller (`Take` / `Borrow` / `Unborrow` / explicit `entity = 1`).
pub(super) fn params_requests_main_audio_for_controller(params: &Plist) -> bool {
    params
        .get("resources")
        .and_then(Plist::as_array)
        .is_some_and(|resources| {
            resources.iter().any(|r| {
                if r.get("resourceID").and_then(Plist::as_u64) != Some(2) {
                    return false;
                }
                let tt = r.get("transferType").and_then(Plist::as_u64);
                let ent = r.get("entity").and_then(Plist::as_u64);
                matches!(tt, Some(1 | 3 | 4)) || ent == Some(1)
            })
        })
}

/// Outcome of evaluating an inbound `modesChanged(main_audio = Controller)` while `!audio_output_ready`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum MainAudioRetakeDecision {
    SendRetake { attempt: u8 },
    CooldownSuppressed,
    BudgetExhausted,
}

/// Deferred host `MainAudio` release action recorded when `!audio_output_ready` forces a
/// host-requested `Take(Accessory, tc, bc)` to be clamped to `Take(Never, Never)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PendingMainAudioTakeRestore {
    /// Restore the host's requested `Take(Accessory, take_c, borrow_c)` constraints once
    /// `audio_output_ready` becomes `true`, preserving `entity = 2, permanentEntity = 2`.
    TakeConstraints { take_c: u16, borrow_c: u16 },
    /// Host subsequently sent `Untake` while still unready after a clamped `Take(Never, Never)`;
    /// emit bare `Untake` once `audio_output_ready` becomes `true` so `Never/Never` is not stranded.
    Untake,
}

/// Per-session bounded re-borrow loop guard and AirPlay `Borrow` reference-count tracker for
/// `MainAudio` withholding (`!audio_output_ready`).
///
/// iOS reference-counts AirPlay `MainAudio` `Borrow` holds (`GET /info` initial `Borrow` starts
/// at depth `1` and each subsequent wire `Borrow` increments the count by `1`), so each bare
/// `Unborrow` decrements by `1`. Tracking `borrow_depth` prevents double-borrowing at `RECORD`
/// or on clamped host `ChangeModes`, and guarantees `audio_output_ready: false -> true` drains
/// every active hold back to depth `0` (and restores any clamped host `Take(Accessory, tc, bc)`
/// constraints so native audio sources never stay stranded at `Never/Never`).
///
/// Caps reactive `Borrow(Never)` re-asserts to [`MAIN_AUDIO_RETAKE_MAX_ATTEMPTS`] per unready
/// episode with [`MAIN_AUDIO_RETAKE_COOLDOWN`] spacing, and resets cleanly on `audio_output_ready`
/// transitions or new sessions.
#[derive(Debug, Default)]
pub(super) struct MainAudioHoldGuard {
    retake_count: u8,
    last_retake_at: Option<Instant>,
    borrow_depth: u8,
    pending_take_restore: Option<PendingMainAudioTakeRestore>,
}

impl MainAudioHoldGuard {
    pub(super) fn reset(&mut self) {
        self.retake_count = 0;
        self.last_retake_at = None;
        self.borrow_depth = 0;
        self.pending_take_restore = None;
    }

    pub(super) fn clear_retake_budget(&mut self) {
        self.retake_count = 0;
        self.last_retake_at = None;
    }

    pub(super) fn arm_borrow(&mut self) {
        self.retake_count = 0;
        self.last_retake_at = None;
        self.borrow_depth = self.borrow_depth.saturating_add(1);
    }

    pub(super) fn record_reborrow_sent(&mut self) {
        self.borrow_depth = self.borrow_depth.saturating_add(1);
    }

    pub(super) fn consume_unborrows(&mut self, sent_count: u8) {
        self.borrow_depth = self.borrow_depth.saturating_sub(sent_count);
    }

    pub(super) fn set_pending_take_restore(
        &mut self,
        restore: Option<PendingMainAudioTakeRestore>,
    ) {
        self.pending_take_restore = restore;
    }

    pub(super) fn note_untake_while_unready(&mut self) {
        if self.pending_take_restore.is_some() {
            self.pending_take_restore = Some(PendingMainAudioTakeRestore::Untake);
        }
    }

    pub(super) fn pending_take_restore(&self) -> Option<PendingMainAudioTakeRestore> {
        self.pending_take_restore
    }

    pub(super) fn is_borrowed_hold_active(&self) -> bool {
        self.borrow_depth > 0
    }

    pub(super) fn has_pending_release(&self) -> bool {
        self.borrow_depth > 0 || self.pending_take_restore.is_some()
    }

    pub(super) fn borrow_depth(&self) -> u8 {
        self.borrow_depth
    }

    pub(super) fn on_controller_assert(&mut self, now: Instant) -> MainAudioRetakeDecision {
        if self.retake_count >= MAIN_AUDIO_RETAKE_MAX_ATTEMPTS {
            return MainAudioRetakeDecision::BudgetExhausted;
        }
        if let Some(last) = self.last_retake_at
            && now.saturating_duration_since(last) < MAIN_AUDIO_RETAKE_COOLDOWN
        {
            return MainAudioRetakeDecision::CooldownSuppressed;
        }
        self.retake_count = self.retake_count.saturating_add(1);
        self.last_retake_at = Some(now);
        MainAudioRetakeDecision::SendRetake {
            attempt: self.retake_count,
        }
    }
}
