// SPDX-License-Identifier: GPL-3.0-or-later
//! Lock-serialized Wi-Fi/BT TDM coexistence state machine (`--bt-coex-path=auto|none|<path>`).

use crate::config::BtCoexMode;
use crate::{cprx_err, cprx_life};
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

struct BtCoexInner {
    mode: BtCoexMode,
    discovered_path: Option<PathBuf>,
    wifi_priority: bool,
    gen_id: u32,
    adapter_pairing: bool,
    explicit_pairing_until: Option<Instant>,
    session_live: bool,
}

impl BtCoexInner {
    fn is_pairing_active(&self) -> bool {
        self.adapter_pairing
            || self
                .explicit_pairing_until
                .is_some_and(|until| Instant::now() < until)
    }

    /// Applies hardware sysfs write when configured (`Auto` or `Explicit`), or performs a pure
    /// logical transition when `BtCoexMode::None` (delegating hardware coex to the host supervisor
    /// via `ContinuityEvent::RadioPriority`).
    fn apply_sysfs(&mut self, wifi_priority: bool) -> &'static str {
        let val = if wifi_priority { "0\n" } else { "1\n" };
        match &self.mode {
            BtCoexMode::None => "delegated",
            BtCoexMode::Explicit(p) => {
                if let Err(e) = std::fs::write(p, val) {
                    cprx_err!(
                        "BT_COEX: sysfs write {}={} failed: {e}",
                        p.display(),
                        val.trim()
                    );
                }
                "explicit"
            }
            BtCoexMode::Auto => {
                if self.discovered_path.is_none() {
                    self.discovered_path = discover_wl12xx_bt_coex_path();
                }
                if let Some(ref p) = self.discovered_path {
                    if let Err(e) = std::fs::write(p, val) {
                        cprx_err!(
                            "BT_COEX: sysfs write {}={} failed: {e}",
                            p.display(),
                            val.trim()
                        );
                    }
                    "auto_sysfs"
                } else {
                    "auto_virtual"
                }
            }
        }
    }
}

/// Lock-serialized controller for Wi-Fi/BT TDM coex (`--bt-coex-path=auto|none|<path>`).
/// Keeping `(mode, discovered_path, wifi_priority, gen_id, bt_pairing, session_live)` behind one
/// `Mutex` eliminates every watchdog/session_live/bt_pairing/shutdown TOCTOU race and guarantees
/// `bt_coex_state=1` / `RadioPriority { wifi_priority: false }` is always restored during
/// *Pair Phone*, disconnect, timeout, or daemon exit.
pub(super) struct BtCoexController {
    inner: Mutex<BtCoexInner>,
}

impl BtCoexController {
    pub(super) fn new(mode: BtCoexMode) -> Self {
        let discovered_path = match mode {
            BtCoexMode::Auto => discover_wl12xx_bt_coex_path(),
            BtCoexMode::None | BtCoexMode::Explicit(_) => None,
        };
        Self {
            inner: Mutex::new(BtCoexInner {
                mode,
                discovered_path,
                wifi_priority: false,
                gen_id: 0,
                adapter_pairing: false,
                explicit_pairing_until: None,
                session_live: false,
            }),
        }
    }

    #[cfg(test)]
    pub(super) fn with_path(path: PathBuf) -> Self {
        Self::new(BtCoexMode::Explicit(path))
    }

    pub(super) fn current_gen(&self) -> u32 {
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).gen_id
    }

    pub(super) fn is_bt_pairing(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_pairing_active()
    }

    pub(super) fn is_wifi_priority(&self) -> bool {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .wifi_priority
    }

    /// Updates BlueZ `Adapter1` pairing-window state (`Discoverable` / post-SSP `Pairable` grace):
    /// - Entering pairing immediately restores balanced coex (`wifi_priority=false`) and cancels
    ///   any pending handoff.
    /// - Leaving pairing re-applies `wifi_priority=true` ONLY if no explicit `SetPairingMode` is
    ///   active and a CarPlay session is still live.
    ///
    /// Returns `Some(new_wifi_priority)` whenever logical radio priority changed.
    pub(super) fn set_bt_pairing(&self, active: bool, stop: &AtomicBool) -> Option<bool> {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        st.adapter_pairing = active;
        if active {
            st.gen_id = st.gen_id.wrapping_add(1);
            if st.wifi_priority {
                st.wifi_priority = false;
                let mode_tag = st.apply_sysfs(false);
                cprx_life!(
                    "BT_COEX",
                    "state=1 wifi_priority=false reason=bt_pairing mode={mode_tag}"
                );
                return Some(false);
            }
        } else if !st.is_pairing_active()
            && st.session_live
            && !st.wifi_priority
            && !stop.load(Ordering::SeqCst)
        {
            st.wifi_priority = true;
            let mode_tag = st.apply_sysfs(true);
            cprx_life!(
                "BT_COEX",
                "state=0 wifi_priority=true reason=bt_pairing_end mode={mode_tag}"
            );
            return Some(true);
        }
        None
    }

    /// Updates explicit IPC `SetPairingMode` with a bounded safety `timeout` so a crashed client
    /// can never strand `cprxd` permanently in pairing mode.
    pub(super) fn set_explicit_pairing(
        &self,
        active: bool,
        timeout: Duration,
        stop: &AtomicBool,
    ) -> Option<bool> {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if active {
            st.explicit_pairing_until = Some(Instant::now() + timeout);
            st.gen_id = st.gen_id.wrapping_add(1);
            if st.wifi_priority {
                st.wifi_priority = false;
                let mode_tag = st.apply_sysfs(false);
                cprx_life!(
                    "BT_COEX",
                    "state=1 wifi_priority=false reason=bt_pairing mode={mode_tag}"
                );
                return Some(false);
            }
        } else {
            st.explicit_pairing_until = None;
            if !st.is_pairing_active()
                && st.session_live
                && !st.wifi_priority
                && !stop.load(Ordering::SeqCst)
            {
                st.wifi_priority = true;
                let mode_tag = st.apply_sysfs(true);
                cprx_life!(
                    "BT_COEX",
                    "state=0 wifi_priority=true reason=bt_pairing_end mode={mode_tag}"
                );
                return Some(true);
            }
        }
        None
    }

    pub(super) fn clear_bt_pairing_for_handoff(&self) {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        st.adapter_pairing = false;
        st.explicit_pairing_until = None;
    }

    pub(super) fn allocate_handoff_gen(&self) -> u32 {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        st.gen_id = st.gen_id.wrapping_add(1);
        st.gen_id
    }

    /// Sets `wifi_priority=true` under `expected_gen`. Returns `(run_watchdog, transitioned)`:
    /// - `run_watchdog == true` whenever `wifi_priority` is now `true` under `expected_gen` AND
    ///   no RTSP session is installed yet (`!is_active()`), so an overlapping handoff never orphans
    ///   the 8 s connect watchdog while an already-authenticated session relies on `on_session_ended`
    ///   to restore coex.
    /// - `transitioned == true` ONLY on an actual `false -> true` edge (triggers `RadioPriority`),
    ///   including when an RTSP session already passed `pair_verify_ok` (`is_active() == true`)
    ///   while `PostCredsDetachGuard` deferred `enter_wifi_coex_off`.
    pub(super) fn set_off_for_handoff(
        &self,
        expected_gen: u32,
        reason: &str,
        stop: &AtomicBool,
        is_active: impl FnOnce() -> bool,
    ) -> (bool, bool) {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if stop.load(Ordering::SeqCst) || st.is_pairing_active() || st.gen_id != expected_gen {
            return (false, false);
        }
        let active = is_active();
        if st.wifi_priority {
            return (!active, false);
        }
        st.wifi_priority = true;
        let mode_tag = st.apply_sysfs(true);
        cprx_life!(
            "BT_COEX",
            "state=0 wifi_priority=true reason={reason} mode={mode_tag}"
        );
        (!active, true)
    }

    /// Immediately sets `wifi_priority=true` ONLY on an actual `false -> true` transition (never
    /// disturbing an active connect watchdog if already `true`, and never while a BT pairing window
    /// is open). Returns `(watchdog_gen_opt, transitioned_to_true)`.
    pub(super) fn enter_off_if_needed(
        &self,
        reason: &str,
        stop: &AtomicBool,
        is_active: impl FnOnce() -> bool,
    ) -> (Option<u32>, bool) {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if stop.load(Ordering::SeqCst) || st.is_pairing_active() || st.wifi_priority {
            return (None, false);
        }
        st.wifi_priority = true;
        st.gen_id = st.gen_id.wrapping_add(1);
        let mode_tag = st.apply_sysfs(true);
        cprx_life!(
            "BT_COEX",
            "state=0 wifi_priority=true reason={reason} mode={mode_tag}"
        );
        let wd_gen = if is_active() { None } else { Some(st.gen_id) };
        (wd_gen, true)
    }

    /// Atomically supersedes every pending connect watchdog and ensures `wifi_priority=true` for a
    /// live CarPlay session. Returns `true` if logical state transitioned `false -> true`.
    pub(super) fn enter_session_live(&self, stop: &AtomicBool) -> bool {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        st.session_live = true;
        st.gen_id = st.gen_id.wrapping_add(1);
        if stop.load(Ordering::SeqCst) || st.is_pairing_active() || st.wifi_priority {
            return false;
        }
        st.wifi_priority = true;
        let mode_tag = st.apply_sysfs(true);
        cprx_life!(
            "BT_COEX",
            "state=0 wifi_priority=true reason=session_live mode={mode_tag}"
        );
        true
    }

    /// Restores `wifi_priority=false` ONLY if `expected_gen` is still current AND no CarPlay session
    /// is active — checked atomically inside the mutex with zero TOCTOU window.
    pub(super) fn restore_if_gen(
        &self,
        expected_gen: u32,
        reason: &str,
        is_active: impl FnOnce() -> bool,
    ) -> bool {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if st.gen_id != expected_gen || is_active() {
            return false;
        }
        if st.wifi_priority {
            st.wifi_priority = false;
            st.gen_id = st.gen_id.wrapping_add(1);
            let mode_tag = st.apply_sysfs(false);
            cprx_life!(
                "BT_COEX",
                "state=1 wifi_priority=false reason={reason} mode={mode_tag}"
            );
            true
        } else {
            false
        }
    }

    /// Unconditionally cancels all pending watchdogs and restores `wifi_priority=false` if set.
    pub(super) fn restore_unconditional(&self, reason: &str) -> bool {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        st.session_live = false;
        st.gen_id = st.gen_id.wrapping_add(1);
        if st.wifi_priority {
            st.wifi_priority = false;
            let mode_tag = st.apply_sysfs(false);
            cprx_life!(
                "BT_COEX",
                "state=1 wifi_priority=false reason={reason} mode={mode_tag}"
            );
            true
        } else {
            false
        }
    }
}

#[cfg(target_os = "linux")]
fn discover_wl12xx_bt_coex_path() -> Option<PathBuf> {
    if let Ok(entries) = std::fs::read_dir("/sys/bus/platform/devices") {
        for entry in entries.flatten() {
            if let Some(name) = entry.file_name().to_str()
                && name.starts_with("wl12xx")
            {
                let p = entry.path().join("bt_coex_state");
                if p.exists() {
                    return Some(p);
                }
            }
        }
    }
    if let Ok(sdio_devs) = std::fs::read_dir("/sys/bus/sdio/devices") {
        for dev in sdio_devs.flatten() {
            if let Ok(children) = std::fs::read_dir(dev.path()) {
                for child in children.flatten() {
                    if let Some(name) = child.file_name().to_str()
                        && name.starts_with("wl12xx")
                    {
                        let p = child.path().join("bt_coex_state");
                        if p.exists() {
                            return Some(p);
                        }
                    }
                }
            }
        }
    }
    None
}

#[cfg(not(target_os = "linux"))]
fn discover_wl12xx_bt_coex_path() -> Option<PathBuf> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bt_coex_controller_prevents_orphaned_watchdog_toctou_and_shutdown_races() {
        let dir = std::env::temp_dir().join(format!("cprx-coex-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let coex_path = dir.join("bt_coex_state");
        std::fs::write(&coex_path, "1\n").unwrap();

        let stop = AtomicBool::new(false);
        let ctl = BtCoexController::with_path(coex_path.clone());

        // 1) Overlapping enter_off_if_needed + handoff must never drop the watchdog!
        let (g1_opt, t1) = ctl.enter_off_if_needed("mdns_ctrl_found", &stop, || false);
        let g1 = g1_opt.expect("1->0 transition must return watchdog gen");
        assert!(t1);
        assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "0\n");

        // Second enter_off_if_needed while already off must NOT disturb g1
        assert_eq!(
            ctl.enter_off_if_needed("rtsp_accept", &stop, || false),
            (None, false)
        );
        assert_eq!(ctl.current_gen(), g1);

        // Overlapping post-creds handoff allocates g2 and STILL returns run_wd=true so it owns the watchdog
        let g2 = ctl.allocate_handoff_gen();
        assert_ne!(g1, g2);
        assert_eq!(
            ctl.set_off_for_handoff(g2, "post_wifi_creds", &stop, || false),
            (true, false)
        );
        // Stale g1 watchdog is a no-op; live g2 watchdog restores "1\n"
        assert!(!ctl.restore_if_gen(g1, "stale_wd", || false));
        assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "0\n");
        assert!(ctl.restore_if_gen(g2, "connect_watchdog", || false));
        assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "1\n");

        // 1b) Active authenticated RTSP session (`is_active == true`) during post-creds handoff
        //     still transitions `wifi_priority` 1->0 immediately (with run_wd=false since
        //     `on_session_ended` owns restoration once session_ctl is installed).
        let g_act = ctl.allocate_handoff_gen();
        assert_eq!(
            ctl.set_off_for_handoff(g_act, "post_wifi_creds", &stop, || true),
            (false, true)
        );
        assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "0\n");
        assert!(ctl.restore_unconditional("test_active_end"));
        assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "1\n");

        // 2) Stale-gen watchdog after enter_session_live (or when is_active=true) is a no-op
        let (g3_opt, t3) = ctl.enter_off_if_needed("rtsp_accept", &stop, || false);
        let g3 = g3_opt.expect("must transition 1->0");
        assert!(t3);
        assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "0\n");
        // Active session check blocks restore even for matching gen
        assert!(!ctl.restore_if_gen(g3, "connect_watchdog", || true));
        assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "0\n");
        // enter_session_live supersedes g3 atomically under the mutex
        assert!(!ctl.enter_session_live(&stop));
        assert!(!ctl.restore_if_gen(g3, "connect_watchdog", || false));
        assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "0\n");

        // 2b) Live session + Pair Phone (bt_pairing=true) restores "1\n" and blocks set_off;
        //     closing bt_pairing while session is still live automatically re-applies "0\n"!
        assert_eq!(ctl.set_bt_pairing(true, &stop), Some(false));
        assert!(ctl.is_bt_pairing());
        assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "1\n");
        assert_eq!(
            ctl.enter_off_if_needed("mdns_during_pair", &stop, || false),
            (None, false)
        );
        let g_pair = ctl.allocate_handoff_gen();
        assert_eq!(
            ctl.set_off_for_handoff(g_pair, "handoff_during_pair", &stop, || false),
            (false, false)
        );
        assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "1\n");
        assert_eq!(ctl.set_bt_pairing(false, &stop), Some(true));
        assert!(!ctl.is_bt_pairing());
        assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "0\n");

        // 3) Shutdown sets stop=true BEFORE restore_unconditional; subsequent set_off is blocked
        stop.store(true, Ordering::SeqCst);
        assert!(ctl.restore_unconditional("shutdown"));
        assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "1\n");
        assert_eq!(
            ctl.enter_off_if_needed("late_mdns", &stop, || false),
            (None, false)
        );
        let g4 = ctl.allocate_handoff_gen();
        assert_eq!(
            ctl.set_off_for_handoff(g4, "late_handoff", &stop, || false),
            (false, false)
        );
        assert!(!ctl.enter_session_live(&stop));
        assert_eq!(std::fs::read_to_string(&coex_path).unwrap(), "1\n");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
