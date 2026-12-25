// src/tr101.rs
use std::collections::HashMap;
use std::time::{Duration, Instant};

use serde::Serialize;
use crate::types::{PacketContext, CrcValidation};
use crate::constants::*;

// Local constants specific to TR-101 implementation
/// PCR accuracy tolerance for software-based checking.
/// TR 101 290 specifies ±500ns (≈14 ticks at 27MHz), but a software receiver
/// cannot achieve that precision due to system timer granularity and network jitter.
/// We use ±100µs (2700 ticks) as a practical threshold for detecting real PCR drift
/// while avoiding false positives from measurement noise.
const PCR_ACCURACY_TICKS: i64 = 2700;

/// PCR tracking information for repetition, absence, and accuracy validation (R19-P2-06).
#[derive(Debug, Clone)]
struct PcrInfo {
    declared_at: Instant,
    last_pcr_ticks: Option<u64>,
    last_wall_time: Option<Instant>,
}

/// Continuity-counter state per PID supporting ISO/IEC 13818-1 §2.4.3.3 single duplicates
/// and adaptation-only sequences before the first payload or after discontinuity (R15-P2-10).
#[derive(Debug, Clone, Copy)]
struct CcState {
    cc: u8,
    dup_used: bool,
    /// `Some(hash)` when the previous packet carried payload (eligible for 1 duplicate);
    /// `None` when the previous packet was adaptation-only.
    body_hash: Option<u64>,
    /// True right after an adaptation-only discontinuity packet: next payload packet may
    /// carry any CC, while a subsequent non-discontinuity adaptation-only packet must keep `cc`.
    after_discontinuity: bool,
}

/// Per-PMT-PID advertisement & observation tracking so never-observed PMTs time out
#[derive(Debug, Clone, Copy)]
struct PmtTiming {
    advertised_at: Instant,
    last_seen: Option<Instant>,
}

/// Hash a 188-byte TS packet for ISO/IEC 13818-1 §2.4.3.3 duplicate detection, masking
/// the 6-byte PCR field (bytes 6..12) when present so PCR-restamped legal duplicates match (R16-P2-06).
#[inline]
pub(crate) fn ts_duplicate_hash(chunk: &[u8]) -> u64 {
    let afc = (chunk[3] & 0x30) >> 4;
    let mask_pcr = afc == 3 && chunk[4] >= 7 && (chunk[5] & 0x10) != 0;
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for (i, &b) in chunk[..TS_PACKET_SIZE].iter().enumerate() {
        let byte = if mask_pcr && (6..12).contains(&i) { 0 } else { b };
        hash ^= byte as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

#[derive(Default, Debug, Clone,Serialize)]
pub struct Tr101Metrics {
    // Priority-1 counters
    pub sync_byte_errors:            u64, // 1.1
    pub ts_sync_loss:                u64, // 1.1b (TS synchronization loss)
    pub transport_error_indicator:   u64, // 1.2
    pub pat_crc_errors:              u64, // 1.3a
    pub pat_timeout:                 u64, // 1.3b
    pub continuity_counter_errors:   u64, // 1.4
    pub pmt_crc_errors:              u64, // 1.5a
    pub pmt_timeout:                 u64, // 1.5b
    pub pid_errors:                  u64, // 1.6 (unreferenced/unexpected PIDs)

    /* ───────── Priority-2 (new) ───────── */
    pub pcr_repetition_errors:       u64, // 2.4
    pub pcr_accuracy_errors:         u64, // 2.5
    pub null_packet_rate_errors:    u64, // 2.6
    pub cat_crc_errors:             u64, // 2.7a
    pub cat_timeout:                u64, // 2.7b
    pub pat_version_changes:         u64, // 2.8 (version change detection)
    pub pmt_version_changes:         u64, // 2.9 (version change detection)
    pub pts_errors:                  u64, // 2.10 (PTS discontinuity/errors)
 
     /* Priority-3 */
     pub service_id_mismatch:        u64, // 3.2-d
     pub nit_crc_errors:             u64, // 3.1a
     pub nit_timeout:                u64, // 3.1b
     pub sdt_crc_errors:             u64, // 3.2a
     pub sdt_timeout:                u64, // 3.2b
     pub eit_crc_errors:             u64, // 3.3a
     pub eit_timeout:                u64, // 3.3b
     pub tdt_timeout:                u64, // 3.4   (TDT/TOT presence)
     pub splice_count_errors: u64, // 3.5

    // internal state
    #[serde(skip)]
    last_pat_seen: Option<Instant>,
    #[serde(skip)]
    pmt_tracking: HashMap<(u16, u16), PmtTiming>, // (program_number, pmt_pid) → advertisement & last seen (R15-P2-08)
    #[serde(skip)]
    last_cc: HashMap<u16, CcState>,        // pid → continuity counter state
    #[serde(skip)]
    pat_versions: HashMap<u16, u8>,       // program_number → last version
    #[serde(skip)]
    pmt_versions: HashMap<(u16, u16), u8>, // (program_number, pmt_pid) → last version (R15-P2-08)
    #[serde(skip)]
    last_pcr_info: HashMap<u16, PcrInfo>, // pid → PCR tracking info
    #[serde(skip)]
    pcr_timeout_state: HashMap<u16, bool>, // pid → active >100ms PCR absence episode (R18-P2-06)
    #[serde(skip)]
    bytes_in_1s:           u64,
    #[serde(skip)]
    null_bytes_in_1s:      u64,
    #[serde(skip)]
    last_rate_check:       Option<Instant>,
    #[serde(skip)]
    last_cat_seen:         Option<Instant>,
    #[serde(skip)]
    last_nit_seen:         Option<Instant>,
    #[serde(skip)]
    last_sdt_seen:         Option<Instant>,
    #[serde(skip)]
    last_eit_seen:         Option<Instant>,
    #[serde(skip)]
    last_tdt_seen:         Option<Instant>,
    #[serde(skip)]
    pub last_splice_value: HashMap<u16, i8>,
    #[serde(skip)]
    startup_time: Option<Instant>,
    #[serde(skip)]
    p3_startup_time: Option<Instant>, // Priority 3 grace anchor, independent from P1 on priority upgrade (R18-P2-05)
    #[serde(skip)]
    pat_timeout_state: bool,  // Track if PAT is currently in timeout state
    #[serde(skip)]
    pmt_timeout_state: HashMap<(u16, u16), bool>,  // Track PMT timeout state per (program_number, pmt_pid) (R15-P2-08)
    #[serde(skip)]
    cat_timeout_state: bool,  // Track if CAT is currently in timeout state
    #[serde(skip)]
    nit_timeout_state: bool,  // Track NIT timeout state
    #[serde(skip)]
    sdt_timeout_state: bool,  // Track SDT timeout state
    #[serde(skip)]
    eit_timeout_state: bool,  // Track EIT timeout state
    #[serde(skip)]
    tdt_timeout_state: bool,  // Track TDT timeout state
    #[serde(skip)]
    known_pids: std::collections::HashSet<u16>,  // PIDs that are authorized/expected
    #[serde(skip)]
    last_pts_per_pid: HashMap<u16, u64>,  // Track last PTS per PID for discontinuity/duplicate detection
    #[serde(skip)]
    max_pts_per_pid: HashMap<u16, u64>,   // Track highest PTS per PID in GOP for B-frame reordering tolerance (R14-P2-06)
    #[serde(skip)]
    sync_loss_counter: u64,  // Track consecutive sync loss occurrences
}

impl Tr101Metrics {
    pub fn new() -> Self {
        let now = Instant::now();
        Self {
            last_rate_check: None,
            startup_time: Some(now),
            p3_startup_time: Some(now),
            pat_timeout_state: false,
            pmt_timeout_state: HashMap::new(),
            cat_timeout_state: false,
            nit_timeout_state: false,
            sdt_timeout_state: false,
            eit_timeout_state: false,
            tdt_timeout_state: false,
            ..Self::default()
        }
    }

    /// Get a filtered version with only Priority 1 errors
    pub fn priority_1_only(&self) -> Self {
        Self {
            // Priority 1 errors
            sync_byte_errors: self.sync_byte_errors,
            ts_sync_loss: self.ts_sync_loss,
            transport_error_indicator: self.transport_error_indicator,
            pat_crc_errors: self.pat_crc_errors,
            pat_timeout: self.pat_timeout,
            continuity_counter_errors: self.continuity_counter_errors,
            pmt_crc_errors: self.pmt_crc_errors,
            pmt_timeout: self.pmt_timeout,
            pid_errors: self.pid_errors,

            // Zero out Priority 2 and 3
            pcr_repetition_errors: 0,
            pcr_accuracy_errors: 0,
            null_packet_rate_errors: 0,
            cat_crc_errors: 0,
            cat_timeout: 0,
            pat_version_changes: 0,
            pmt_version_changes: 0,
            pts_errors: 0,
            service_id_mismatch: 0,
            nit_crc_errors: 0,
            nit_timeout: 0,
            sdt_crc_errors: 0,
            sdt_timeout: 0,
            eit_crc_errors: 0,
            eit_timeout: 0,
            tdt_timeout: 0,
            splice_count_errors: 0,

            // Keep internal state
            last_pat_seen: self.last_pat_seen,
            pmt_tracking: self.pmt_tracking.clone(),
            last_cc: self.last_cc.clone(),
            pat_versions: self.pat_versions.clone(),
            pmt_versions: self.pmt_versions.clone(),
            last_pcr_info: self.last_pcr_info.clone(),
            pcr_timeout_state: self.pcr_timeout_state.clone(),
            bytes_in_1s: self.bytes_in_1s,
            null_bytes_in_1s: self.null_bytes_in_1s,
            last_rate_check: self.last_rate_check,
            last_cat_seen: self.last_cat_seen,
            last_nit_seen: self.last_nit_seen,
            last_sdt_seen: self.last_sdt_seen,
            last_eit_seen: self.last_eit_seen,
            last_tdt_seen: self.last_tdt_seen,
            last_splice_value: self.last_splice_value.clone(),
            startup_time: self.startup_time,
            p3_startup_time: self.p3_startup_time,
            pat_timeout_state: self.pat_timeout_state,
            pmt_timeout_state: self.pmt_timeout_state.clone(),
            cat_timeout_state: self.cat_timeout_state,
            nit_timeout_state: self.nit_timeout_state,
            sdt_timeout_state: self.sdt_timeout_state,
            eit_timeout_state: self.eit_timeout_state,
            tdt_timeout_state: self.tdt_timeout_state,
            known_pids: self.known_pids.clone(),
            last_pts_per_pid: self.last_pts_per_pid.clone(),
            max_pts_per_pid: self.max_pts_per_pid.clone(),
            sync_loss_counter: self.sync_loss_counter,
        }
    }

    /// Get a filtered version with Priority 1+2 errors only
    pub fn priority_1_and_2_only(&self) -> Self {
        Self {
            // Priority 1 errors
            sync_byte_errors: self.sync_byte_errors,
            ts_sync_loss: self.ts_sync_loss,
            transport_error_indicator: self.transport_error_indicator,
            pat_crc_errors: self.pat_crc_errors,
            pat_timeout: self.pat_timeout,
            continuity_counter_errors: self.continuity_counter_errors,
            pmt_crc_errors: self.pmt_crc_errors,
            pmt_timeout: self.pmt_timeout,
            pid_errors: self.pid_errors,

            // Priority 2 errors
            pcr_repetition_errors: self.pcr_repetition_errors,
            pcr_accuracy_errors: self.pcr_accuracy_errors,
            null_packet_rate_errors: self.null_packet_rate_errors,
            cat_crc_errors: self.cat_crc_errors,
            cat_timeout: self.cat_timeout,
            pat_version_changes: self.pat_version_changes,
            pmt_version_changes: self.pmt_version_changes,
            pts_errors: self.pts_errors,

            // Zero out Priority 3
            service_id_mismatch: 0,
            nit_crc_errors: 0,
            nit_timeout: 0,
            sdt_crc_errors: 0,
            sdt_timeout: 0,
            eit_crc_errors: 0,
            eit_timeout: 0,
            tdt_timeout: 0,
            splice_count_errors: 0,

            // Keep internal state
            last_pat_seen: self.last_pat_seen,
            pmt_tracking: self.pmt_tracking.clone(),
            last_cc: self.last_cc.clone(),
            pat_versions: self.pat_versions.clone(),
            pmt_versions: self.pmt_versions.clone(),
            last_pcr_info: self.last_pcr_info.clone(),
            pcr_timeout_state: self.pcr_timeout_state.clone(),
            bytes_in_1s: self.bytes_in_1s,
            null_bytes_in_1s: self.null_bytes_in_1s,
            last_rate_check: self.last_rate_check,
            last_cat_seen: self.last_cat_seen,
            last_nit_seen: self.last_nit_seen,
            last_sdt_seen: self.last_sdt_seen,
            last_eit_seen: self.last_eit_seen,
            last_tdt_seen: self.last_tdt_seen,
            last_splice_value: self.last_splice_value.clone(),
            startup_time: self.startup_time,
            p3_startup_time: self.p3_startup_time,
            pat_timeout_state: self.pat_timeout_state,
            pmt_timeout_state: self.pmt_timeout_state.clone(),
            cat_timeout_state: self.cat_timeout_state,
            nit_timeout_state: self.nit_timeout_state,
            sdt_timeout_state: self.sdt_timeout_state,
            eit_timeout_state: self.eit_timeout_state,
            tdt_timeout_state: self.tdt_timeout_state,
            known_pids: self.known_pids.clone(),
            last_pts_per_pid: self.last_pts_per_pid.clone(),
            max_pts_per_pid: self.max_pts_per_pid.clone(),
            sync_loss_counter: self.sync_loss_counter,
        }
    }

    /// Check for PAT version change (Priority 2)
    pub fn check_pat_version_change(&mut self, program_number: u16, new_version: u8, priority_level: crate::types::AnalysisMode) -> bool {
        if !matches!(priority_level, crate::types::AnalysisMode::Tr101 | crate::types::AnalysisMode::Tr101Priority12) {
            return false;
        }

        match self.pat_versions.get(&program_number) {
            Some(&old_version) => {
                if old_version != new_version {
                    self.pat_version_changes = self.pat_version_changes.saturating_add(1);
                    self.pat_versions.insert(program_number, new_version);
                    true
                } else {
                    false
                }
            }
            None => {
                // First time seeing this program, store version
                self.pat_versions.insert(program_number, new_version);
                false
            }
        }
    }

    /// Check for PMT version change (Priority 2), keyed by `(program_number, pmt_pid)` (R15-P2-08)
    pub fn check_pmt_version_change(
        &mut self,
        program_number: u16,
        pmt_pid: u16,
        new_version: u8,
        priority_level: crate::types::AnalysisMode,
    ) -> bool {
        if !matches!(priority_level, crate::types::AnalysisMode::Tr101 | crate::types::AnalysisMode::Tr101Priority12) {
            return false;
        }
        let key = (program_number, pmt_pid);
        match self.pmt_versions.get(&key) {
            Some(&old_version) => {
                if old_version != new_version {
                    self.pmt_version_changes = self.pmt_version_changes.saturating_add(1);
                    self.pmt_versions.insert(key, new_version);
                    true
                } else {
                    false
                }
            }
            None => {
                // First time seeing this program's PMT, store version
                self.pmt_versions.insert(key, new_version);
                false
            }
        }
    }

    /// Check for TS sync loss (Priority 1)
    pub fn check_ts_sync_loss(&mut self, sync_byte_valid: bool, priority_level: crate::types::AnalysisMode) {
        if !matches!(priority_level, crate::types::AnalysisMode::Tr101 | crate::types::AnalysisMode::Tr101Priority12 | crate::types::AnalysisMode::Tr101Priority1) {
            return;
        }

        if sync_byte_valid {
            // Reset sync loss counter on valid sync
            self.sync_loss_counter = 0;
        } else {
            // Increment sync loss counter
            self.sync_loss_counter = self.sync_loss_counter.saturating_add(1);

            // After consecutive sync losses, count as TS sync loss
            if self.sync_loss_counter >= SYNC_LOSS_THRESHOLD {
                self.ts_sync_loss = self.ts_sync_loss.saturating_add(1);
            }
        }
    }

    /// Check for PID errors (Priority 1)
    /// Only flags truly invalid PIDs per TR 101 290 spec, not undeclared PIDs
    pub fn check_pid_error(&mut self, pid: u16, priority_level: crate::types::AnalysisMode) {
        if !matches!(priority_level, crate::types::AnalysisMode::Tr101 | crate::types::AnalysisMode::Tr101Priority12 | crate::types::AnalysisMode::Tr101Priority1) {
            return;
        }

        // Allow system PIDs (PAT, CAT, NIT, SDT, EIT, TDT, etc.)
        if SYSTEM_PIDS.contains(&pid) {
            self.known_pids.insert(pid);
            return;
        }

        // Allow null packets
        if pid == 0x1FFF {
            return;
        }

        // Allow PIDs declared in PMT
        if self.known_pids.contains(&pid) {
            return;
        }

        // Per TR 101 290, we should only flag PIDs that are:
        // 1. Reserved (0x0002-0x000F except those in SYSTEM_PIDS)
        // 2. Invalid range (> 0x1FFE)
        // We don't flag undeclared PIDs as errors since they may be legitimate
        // private data, stuffing, or services we haven't parsed yet

        // Flag reserved PIDs that shouldn't be used
        if (0x0002..=0x000F).contains(&pid) && !SYSTEM_PIDS.contains(&pid) {
            self.pid_errors = self.pid_errors.saturating_add(1);
            return;
        }

        // Flag invalid PID range (should never happen with 13-bit PID, but check anyway)
        if pid > 0x1FFE {
            self.pid_errors = self.pid_errors.saturating_add(1);
        }
    }

    /// Register a PID as known/authorized (called from PMT processing)
    pub fn register_known_pid(&mut self, pid: u16) {
        self.known_pids.insert(pid);
    }

    /// Sync expected `(program_number, pmt_pid)` pairs from the current PAT so multiple
    /// programs sharing a PMT PID are tracked independently and never-observed PMTs time out (R15-P2-08).
    /// Synchronize expected `(program_number, pmt_pid)` entries against the active PAT.
    /// When `prune_missing` is false (same-TSID multi-section PAT still assembling), newly
    /// advertised entries are added WITHOUT erasing existing PMT deadlines (R18-P2-04).
    pub fn sync_expected_pmts(
        &mut self,
        active_pmts: &std::collections::HashSet<(u16, u16)>,
        now: Instant,
        prune_missing: bool,
    ) {
        if prune_missing {
            self.pmt_tracking
                .retain(|key, _| active_pmts.contains(key));
            self.pmt_timeout_state
                .retain(|key, _| active_pmts.contains(key));
            self.pmt_versions
                .retain(|key, _| active_pmts.contains(key));
        }
        for &key in active_pmts {
            self.pmt_tracking.entry(key).or_insert(PmtTiming {
                advertised_at: now,
                last_seen: None,
            });
        }
    }

    /// Clear all PCR history on genuine transport identity switches (R18-P2-07).
    pub fn clear_pcr_tracking(&mut self) {
        self.last_pcr_info.clear();
        self.pcr_timeout_state.clear();
    }

    /// Clear all PMT timing/version history on genuine transport identity switches (R19-P2-09).
    pub fn clear_pmt_tracking(&mut self) {
        self.pmt_tracking.clear();
        self.pmt_timeout_state.clear();
        self.pmt_versions.clear();
    }

    /// Clear per-PID PTS history on genuine transport identity switches (R20-P2-14).
    pub fn clear_pts_tracking(&mut self) {
        self.last_pts_per_pid.clear();
        self.max_pts_per_pid.clear();
    }

    /// Seed per-PID continuity & duplicate-detection baseline from live MUX ES stats during a
    /// live `Mux -> Tr101*` promotion so the two duplicate trackers stay synchronized (R26-P2-01).
    pub fn seed_pid_cc(&mut self, pid: u16, cc: u8, body_hash: u64, dup_used: bool) {
        self.last_cc.insert(
            pid,
            CcState {
                cc: cc & 0x0F,
                dup_used,
                body_hash: Some(body_hash),
                after_discontinuity: false,
            },
        );
    }

    /// Clear PTS history for one ES PID (e.g., when its program's separate PCR PID signals
    /// a clock discontinuity, R21-P2-12).
    pub fn clear_pts_for_pid(&mut self, pid: u16) {
        self.last_pts_per_pid.remove(&pid);
        self.max_pts_per_pid.remove(&pid);
    }

    /// Retain PTS history ONLY for elementary PIDs still declared in active PMTs so retired
    /// PIDs reassigned to another program never inherit obsolete timelines (R22-P2-13).
    pub fn retain_pts_pids(&mut self, active_pids: &std::collections::HashSet<u16>) {
        self.last_pts_per_pid.retain(|pid, _| active_pids.contains(pid));
        self.max_pts_per_pid.retain(|pid, _| active_pids.contains(pid));
    }

    /// Clear CAT timing history on genuine transport identity switches so a clear replacement
    /// multiplex without CAT never inherits the previous multiplex's CAT deadline (R21-P2-13).
    pub fn clear_cat_tracking(&mut self) {
        self.last_cat_seen = None;
        self.cat_timeout_state = false;
    }

    /// Reset transient per-session timing/continuity/SI history on an upstream transport
    /// session switch (e.g. SRT/RTMP publisher replacement) while preserving cumulative
    /// error counters (R20-P2-09).
    pub fn reset_for_session(&mut self, now: Instant) {
        let empty_pmts = std::collections::HashSet::new();
        let empty_progs = std::collections::HashSet::new();
        self.rebase_on_resume(&empty_pmts, &empty_progs, now);
        self.clear_pmt_tracking();
        self.pat_versions.clear();
        self.known_pids.clear();
    }

    /// Register a PMT-declared PCR PID so missing initial PCRs trigger `pcr_repetition_errors`
    /// even if no PCR packet ever arrives (R19-P2-06).
    pub fn register_expected_pcr(&mut self, pcr_pid: u16, now: Instant) {
        if pcr_pid == 0x1FFF {
            return;
        }
        self.last_pcr_info.entry(pcr_pid).or_insert(PcrInfo {
            declared_at: now,
            last_pcr_ticks: None,
            last_wall_time: None,
        });
    }

    /// Retain PCR tracking only for PCR PIDs still referenced by active programs (R18-P2-07 + R19-P2-07).
    pub fn retain_pcr_pids(&mut self, active_pcr_pids: &std::collections::HashSet<u16>) {
        self.last_pcr_info.retain(|pid, _| active_pcr_pids.contains(pid));
        self.pcr_timeout_state.retain(|pid, _| active_pcr_pids.contains(pid));
    }

    /// Rebase per-packet histories and observation timers when TR-101 monitoring resumes
    /// after a MUX or stopped interval so gaps during paused monitoring do not cause false
    /// continuity or stale timeout alarms (R15-P2-09 + R17-P2-08).
    pub fn rebase_on_resume(
        &mut self,
        active_pmts: &std::collections::HashSet<(u16, u16)>,
        active_programs: &std::collections::HashSet<u16>,
        now: Instant,
    ) {
        self.sync_loss_counter = 0; // R17-P2-08: Do not carry pre-pause sync-loss streak across monitoring suspension
        self.last_cc.clear();
        self.last_pcr_info.clear();
        self.pcr_timeout_state.clear();
        self.last_pts_per_pid.clear();
        self.max_pts_per_pid.clear();
        self.last_splice_value.clear();
        self.startup_time = Some(now);
        self.p3_startup_time = Some(now);
        self.last_rate_check = Some(now);
        self.bytes_in_1s = 0;
        self.null_bytes_in_1s = 0;
        self.last_pat_seen = None;
        self.last_cat_seen = None;
        self.last_nit_seen = None;
        self.last_sdt_seen = None;
        self.last_eit_seen = None;
        self.last_tdt_seen = None;
        self.pat_timeout_state = false;
        self.cat_timeout_state = false;
        self.nit_timeout_state = false;
        self.sdt_timeout_state = false;
        self.eit_timeout_state = false;
        self.tdt_timeout_state = false;
        self.pmt_tracking.clear();
        self.pmt_timeout_state.clear();
        self.sync_expected_pmts(active_pmts, now, true);
        self.retain_pat_programs(active_programs);
    }

    /// Rebase ONLY newly activated Priority 2 / Priority 3 state when upgrading an already-active
    /// TR-101 mode, preserving continuously monitored Priority 1 history (`sync_loss_counter`,
    /// `last_cc`, PAT/PMT deadlines, `startup_time`, R18-P2-05).
    pub fn rebase_priority_upgrade(
        &mut self,
        prev_mode: crate::types::AnalysisMode,
        new_mode: crate::types::AnalysisMode,
        now: Instant,
    ) {
        if prev_mode == crate::types::AnalysisMode::Tr101Priority1
            && matches!(
                new_mode,
                crate::types::AnalysisMode::Tr101Priority12 | crate::types::AnalysisMode::Tr101
            )
        {
            self.last_pcr_info.clear();
            self.pcr_timeout_state.clear();
            self.last_pts_per_pid.clear();
            self.max_pts_per_pid.clear();
            self.last_cat_seen = None;
            self.cat_timeout_state = false;
            self.bytes_in_1s = 0;
            self.null_bytes_in_1s = 0;
            self.last_rate_check = Some(now);
        }
        if new_mode == crate::types::AnalysisMode::Tr101
            && prev_mode != crate::types::AnalysisMode::Tr101
        {
            self.last_nit_seen = None;
            self.last_sdt_seen = None;
            self.last_eit_seen = None;
            self.last_tdt_seen = None;
            self.nit_timeout_state = false;
            self.sdt_timeout_state = false;
            self.eit_timeout_state = false;
            self.tdt_timeout_state = false;
            self.last_splice_value.clear();
            self.p3_startup_time = Some(now);
        }
    }

    /// Prune obsolete PAT program version entries when PAT drops or replaces programs.
    pub fn retain_pat_programs(&mut self, active_programs: &std::collections::HashSet<u16>) {
        self.pat_versions
            .retain(|prog, _| active_programs.contains(prog));
    }

    /// Check for PTS errors (Priority 2) with B-frame presentation-reordering tolerance (R14-P2-06).
    ///
    /// Permits normal decode-order B-frame reordering (PTS behind the GOP maximum by at most 2s
    /// and distinct from the immediately preceding PTS), while flagging:
    /// - `PTS < DTS` (illegal per ISO/IEC 13818-1 §2.4.3.7)
    /// - Consecutive identical PTS values (`pts == last_pts`)
    /// - Unsignaled backward PTS jumps exceeding the 2s reorder window (non-wrap)
    /// - Unsignaled forward PTS jumps exceeding `MAX_PTS_JUMP` (non-wrap)
    pub fn check_pts_error(
        &mut self,
        pid: u16,
        pts: u64,
        dts_opt: Option<u64>,
        priority_level: crate::types::AnalysisMode,
    ) {
        if !matches!(
            priority_level,
            crate::types::AnalysisMode::Tr101 | crate::types::AnalysisMode::Tr101Priority12
        ) {
            return;
        }

        use crate::constants::{MAX_PTS_JUMP, PTS_CLOCK_HZ, PTS_WRAP_THRESHOLD};
        const MAX_BFRAME_REORDER_TICKS: u64 = PTS_CLOCK_HZ * 2; // 2s GOP reorder tolerance
        let wrap_threshold = (PTS_WRAP_THRESHOLD * 3) / 4; // 75% of 33-bit wrap point

        // ISO/IEC 13818-1 §2.4.3.7: presentation timestamp must never precede decode timestamp
        if let Some(dts) = dts_opt {
            if pts < dts && (dts - pts) < wrap_threshold {
                self.pts_errors = self.pts_errors.saturating_add(1);
                self.last_pts_per_pid.insert(pid, pts);
                return;
            }
        }

        if let Some(&last_pts) = self.last_pts_per_pid.get(&pid) {
            let max_pts = self.max_pts_per_pid.get(&pid).copied().unwrap_or(last_pts);
            if pts == last_pts {
                // Consecutive duplicate PTS on the same elementary PID
                self.pts_errors = self.pts_errors.saturating_add(1);
            } else if pts < max_pts {
                let behind = max_pts - pts;
                if behind >= wrap_threshold {
                    // 33-bit wrap-around: reset GOP maximum to wrapped PTS
                    self.max_pts_per_pid.insert(pid, pts);
                } else if behind > MAX_BFRAME_REORDER_TICKS {
                    // Unsignaled backward PTS discontinuity beyond normal B-frame reordering
                    self.pts_errors = self.pts_errors.saturating_add(1);
                    self.max_pts_per_pid.insert(pid, pts);
                }
                // else: legal B-frame presentation reordering within 2s of max_pts
            } else {
                let forward = pts - max_pts;
                if forward > MAX_PTS_JUMP && forward < wrap_threshold {
                    self.pts_errors = self.pts_errors.saturating_add(1);
                }
                self.max_pts_per_pid.insert(pid, pts);
            }
        } else {
            self.max_pts_per_pid.insert(pid, pts);
        }

        self.last_pts_per_pid.insert(pid, pts);
    }

    /// Deterministic packet handler accepting an explicit monotonic timestamp.
    /// Returns `true` when the packet was accepted as a legal byte-identical transport duplicate
    /// so elementary-stream PES/PTS parsing does not emit false duplicate-PTS errors (R15-P2-11).
    pub fn on_packet_with_context_at(
        &mut self,
        packet_ctx: PacketContext,
        crc_validation: CrcValidation,
        now: Instant,
    ) -> bool {
        use crate::constants::*;

        // Basic packet validation
        if packet_ctx.chunk.len() != TS_PACKET_SIZE {
            return false; // Invalid packet size
        }

        /* ───── 1.1 sync byte ───── */
        if packet_ctx.chunk[0] != TS_SYNC_BYTE {
            self.sync_byte_errors = self.sync_byte_errors.saturating_add(1);
            return false;
        }

        let mut is_legal_duplicate = false;

        /* ───── 1.2 TEI flag ───── */
        if packet_ctx.chunk[1] & 0x80 != 0 {
            self.transport_error_indicator = self.transport_error_indicator.saturating_add(1);
        }

        let tei = (packet_ctx.chunk[1] & 0x80) != 0;
        let adaptation_field_control = (packet_ctx.chunk[3] & 0x30) >> 4;
        let has_adaptation = adaptation_field_control & 0x02 != 0;
        let has_payload = adaptation_field_control & 0x01 != 0;
        // R22-P2-11: Never trust `discontinuity_indicator` inside a TEI-corrupted TS packet.
        let discontinuity = !tei
            && has_adaptation
            && packet_ctx.chunk[4] >= 1
            && (packet_ctx.chunk[5] & 0x80 != 0);

        // R14-P2-11 + R20-P2-13: Reset PCR time-base (`last_pcr_ticks`) and PTS tracking on
        // explicitly signaled discontinuities, but ONLY postpone the PCR wall-clock deadline
        // (`declared_at` / `last_wall_time` / `pcr_timeout_state`) when the packet actually
        // carries a replacement PCR so repeated non-PCR discontinuity flags cannot conceal
        // complete PCR absence.
        if discontinuity {
            if let Some(info) = self.last_pcr_info.get_mut(&packet_ctx.pid) {
                info.last_pcr_ticks = None;
                if packet_ctx.pcr_opt.is_some() {
                    info.declared_at = now;
                    info.last_wall_time = None;
                    self.pcr_timeout_state.remove(&packet_ctx.pid);
                }
            }
            self.last_pts_per_pid.remove(&packet_ctx.pid);
            self.max_pts_per_pid.remove(&packet_ctx.pid);
        }

        /* ───── 1.4 continuity-counter (ISO/IEC 13818-1 §2.4.3.3 & §2.4.3.4) ───── */
        // Skip continuity counter check for null packets (PID 0x1FFF)
        if packet_ctx.pid != 0x1FFF {
            let cc = packet_ctx.chunk[3] & 0x0F;
            let pkt_hash = ts_duplicate_hash(packet_ctx.chunk);

            if discontinuity {
                if has_payload {
                    self.last_cc.insert(
                        packet_ctx.pid,
                        CcState {
                            cc,
                            dup_used: false,
                            body_hash: Some(pkt_hash),
                            after_discontinuity: false,
                        },
                    );
                } else {
                    // Adaptation-only discontinuity: record CC baseline for subsequent
                    // adaptation-only checks while allowing the next payload packet any CC (R15-P2-10).
                    self.last_cc.insert(
                        packet_ctx.pid,
                        CcState {
                            cc,
                            dup_used: false,
                            body_hash: None,
                            after_discontinuity: true,
                        },
                    );
                }
            } else if has_payload {
                match self.last_cc.get_mut(&packet_ctx.pid) {
                    None => {
                        self.last_cc.insert(
                            packet_ctx.pid,
                            CcState {
                                cc,
                                dup_used: false,
                                body_hash: Some(pkt_hash),
                                after_discontinuity: false,
                            },
                        );
                    }
                    Some(prev) => {
                        if prev.after_discontinuity || ((prev.cc + 1) & 0x0F) == cc {
                            prev.cc = cc;
                            prev.dup_used = false;
                            prev.body_hash = Some(pkt_hash);
                            prev.after_discontinuity = false;
                        } else if cc == prev.cc
                            && !prev.dup_used
                            && prev.body_hash == Some(pkt_hash)
                        {
                            // At most one byte-identical duplicate TS packet (including header/PUSI, R14-P2-05)
                            prev.dup_used = true;
                            is_legal_duplicate = true;
                        } else {
                            self.continuity_counter_errors =
                                self.continuity_counter_errors.saturating_add(1);
                            prev.cc = cc;
                            prev.dup_used = false;
                            prev.body_hash = Some(pkt_hash);
                            prev.after_discontinuity = false;
                        }
                    }
                }
            } else {
                // Adaptation-only (0b10) without discontinuity: ISO/IEC 13818-1 §2.4.3.3
                // requires CC to NOT increment (track baseline even before first payload, R15-P2-10).
                match self.last_cc.get_mut(&packet_ctx.pid) {
                    None => {
                        self.last_cc.insert(
                            packet_ctx.pid,
                            CcState {
                                cc,
                                dup_used: false,
                                body_hash: None,
                                after_discontinuity: false,
                            },
                        );
                    }
                    Some(prev) => {
                        if cc != prev.cc {
                            self.continuity_counter_errors =
                                self.continuity_counter_errors.saturating_add(1);
                            prev.cc = cc;
                        }
                        prev.body_hash = None;
                        prev.dup_used = false;
                    }
                }
            }
        }

        /* ───── Evaluate existing table deadlines BEFORE applying fresh observations (R16-P2-08) ───── */
        // Catches sub-report-interval silence outages whose first returning packet is PAT/PMT,
        // while preserving one increment per timeout episode (fresh observations reset timeout_state).
        self.evaluate_timeouts_at(packet_ctx.priority_level, now);

        /* ───── PAT / PMT handling (separate CRC validation from current-table timing, R14-P2-03 + R15-P2-08) ───── */
        if packet_ctx.pid == packet_ctx.pat_pid {
            if crc_validation.pat_crc_ok == Some(false) {
                self.pat_crc_errors = self.pat_crc_errors.saturating_add(1);
            }
            if crc_validation.pat_current_seen {
                self.last_pat_seen = Some(now);
                self.pat_timeout_state = false;
            }
        } else {
            if crc_validation.pmt_crc_ok == Some(false) {
                self.pmt_crc_errors = self.pmt_crc_errors.saturating_add(1);
            }
            for &prog in &crc_validation.pmt_current_programs {
                let entry = self
                    .pmt_tracking
                    .entry((prog, packet_ctx.pid))
                    .or_insert(PmtTiming {
                        advertised_at: now,
                        last_seen: Some(now),
                    });
                entry.last_seen = Some(now);
                self.pmt_timeout_state.insert((prog, packet_ctx.pid), false);
            }
        }

        /* ───── CAT / NIT / SDT / EIT / TDT reception observations ───── */
        if matches!(
            packet_ctx.priority_level,
            crate::types::AnalysisMode::Tr101 | crate::types::AnalysisMode::Tr101Priority12
        ) && packet_ctx.pid == 0x0001
        {
            if crc_validation.cat_crc_ok == Some(false) {
                self.cat_crc_errors = self.cat_crc_errors.saturating_add(1);
            }
            // R17-P2-09: Only current (`current_next_indicator == 1`) CAT sections refresh CAT timing.
            if crc_validation.cat_seen {
                self.last_cat_seen = Some(now);
                self.cat_timeout_state = false;
            }
        }

        if matches!(packet_ctx.priority_level, crate::types::AnalysisMode::Tr101) {
            match packet_ctx.pid {
                0x0010 => {
                    if crc_validation.nit_crc_ok == Some(false) {
                        self.nit_crc_errors += 1;
                    }
                    if crc_validation.nit_seen {
                        self.last_nit_seen = Some(now);
                        self.nit_timeout_state = false;
                    }
                }
                0x0011 => {
                    if crc_validation.sdt_crc_ok == Some(false) {
                        self.sdt_crc_errors += 1;
                    }
                    if crc_validation.sdt_seen {
                        self.last_sdt_seen = Some(now);
                        self.sdt_timeout_state = false;
                    }
                }
                0x0012 => {
                    if crc_validation.eit_crc_ok == Some(false) {
                        self.eit_crc_errors += 1;
                    }
                    if crc_validation.eit_seen {
                        self.last_eit_seen = Some(now);
                        self.eit_timeout_state = false;
                    }
                }
                0x0014 => {
                    if crc_validation.tdt_seen {
                        self.last_tdt_seen = Some(now);
                        self.tdt_timeout_state = false;
                    }
                }
                _ => {}
            }
        }

        /* ───── PCR checks (2.4 / 2.5) - Priority 2 ───── */
        if matches!(packet_ctx.priority_level, crate::types::AnalysisMode::Tr101 | crate::types::AnalysisMode::Tr101Priority12)
            && let Some((base, ext)) = packet_ctx.pcr_opt
            && base <= (1u64 << 33)
            && ext <= 299
        {
            // PCR base is in 90kHz units, extension in 27MHz units
            // Convert to full 27MHz ticks: base * 300 + extension
            let pcr_ticks = base.saturating_mul(300).saturating_add(ext as u64);

            match self.last_pcr_info.get_mut(&packet_ctx.pid) {
                None => {
                    // Initialize: store PCR ticks and wall-clock time
                    self.last_pcr_info.insert(packet_ctx.pid, PcrInfo {
                        declared_at: now,
                        last_pcr_ticks: Some(pcr_ticks),
                        last_wall_time: Some(now),
                    });
                }
                Some(prev_info) => {
                    if let (Some(prev_ticks), Some(prev_wall)) =
                        (prev_info.last_pcr_ticks, prev_info.last_wall_time)
                    {
                        // Handle PCR wrap-around (33-bit counter wraps every ~26.5 hours)
                        const PCR_WRAP: u64 = (1u64 << 33) * 300; // PCR wraps at 2^33 in 90kHz units
                        let ticks_delta = if pcr_ticks >= prev_ticks {
                            pcr_ticks - prev_ticks
                        } else {
                            // Handle wrap-around
                            (PCR_WRAP - prev_ticks) + pcr_ticks
                        };

                        /* 2.4 repetition check */
                        // TR 101 290: PCR shall occur at least every 100ms (2,700,000 ticks at 27 MHz).
                        // R17-P2-06 + R18-P2-06 + R21-P2-11: Compare exact 27 MHz ticks (no truncation
                        // of fractional 100.x ms violations) and avoid double-counting timeouts.
                        const PCR_REPETITION_MAX_TICKS: u64 = PCR_REPETITION_MS * 27_000;
                        let already_flagged = self
                            .pcr_timeout_state
                            .insert(packet_ctx.pid, false)
                            .unwrap_or(false);
                        if !already_flagged && ticks_delta > PCR_REPETITION_MAX_TICKS {
                            self.pcr_repetition_errors = self.pcr_repetition_errors.saturating_add(1);
                        }

                        /* 2.5 accuracy check - monotonic timestamp comparison (R14-P2-11) */
                        let wall_elapsed = now.saturating_duration_since(prev_wall);
                        let wall_elapsed_ns = wall_elapsed.as_nanos() as i64;

                        // Only check if reasonable interval (10ms-500ms) to avoid noise
                        if (10_000_000..=500_000_000).contains(&wall_elapsed_ns) {
                            let expected_ticks = (wall_elapsed_ns as f64 * 0.027) as i64;
                            let actual_ticks = ticks_delta as i64;
                            let deviation = (actual_ticks - expected_ticks).abs();

                            if deviation > PCR_ACCURACY_TICKS {
                                self.pcr_accuracy_errors = self.pcr_accuracy_errors.saturating_add(1);
                            }
                        }

                        prev_info.last_pcr_ticks = Some(pcr_ticks);
                        prev_info.last_wall_time = Some(now);
                    } else {
                        // First PCR observed after PMT declaration or signaled discontinuity:
                        // record baseline WITHOUT early-returning so byte-rate accounting below
                        // still counts this packet (R20-P2-20).
                        prev_info.last_pcr_ticks = Some(pcr_ticks);
                        prev_info.last_wall_time = Some(now);
                        self.pcr_timeout_state.insert(packet_ctx.pid, false);
                    }
                }
            }
        }

        /* ───── byte rate / null packet rate check (2.6) ───── */
        self.bytes_in_1s += packet_ctx.chunk.len() as u64;
        if packet_ctx.pid == 0x1FFF {
            self.null_bytes_in_1s += packet_ctx.chunk.len() as u64;
        }

        if let Some(last_check) = self.last_rate_check {
            if now.saturating_duration_since(last_check) >= Duration::from_secs(1) {
                let total = self.bytes_in_1s;
                let null_bytes = self.null_bytes_in_1s;
                if total > 0 {
                    let rate = null_bytes as f64 / total as f64;

                    // Only increment error counter if we're monitoring Priority 2+
                    if matches!(packet_ctx.priority_level, crate::types::AnalysisMode::Tr101 | crate::types::AnalysisMode::Tr101Priority12) && rate > NULL_RATE_THRESHOLD {
                        self.null_packet_rate_errors = self.null_packet_rate_errors.saturating_add(1);
                    }
                }

                // Reset counters and update timestamp
                self.bytes_in_1s = 0;
                self.null_bytes_in_1s = 0;
                self.last_rate_check = Some(now);
            }
        } else {
            self.last_rate_check = Some(now);
        }

        is_legal_duplicate
    }

    /// Evaluate clock-driven PAT/PMT/CAT/NIT/SDT/EIT/TDT timeout transitions at `now`,
    /// preserving exactly one increment per timeout episode (called on both packet reception
    /// AND periodic report ticks so complete upstream silence still records timeouts, R15-P2-13).
    pub fn evaluate_timeouts_at(
        &mut self,
        priority_level: crate::types::AnalysisMode,
        now: Instant,
    ) {
        // R18-P2-06 + R19-P2-06: Clock-driven PCR absence check (Priority 2+) covering BOTH
        // previously observed PCRs (immediate >100ms deadline) AND PMT-declared PCR PIDs that
        // never emitted their first PCR (checked past the 1s startup grace period).
        if matches!(
            priority_level,
            crate::types::AnalysisMode::Tr101 | crate::types::AnalysisMode::Tr101Priority12
        ) {
            let past_startup_grace = self
                .startup_time
                .is_some_and(|st| now.saturating_duration_since(st) > Duration::from_millis(1000));
            for (&pcr_pid, info) in &self.last_pcr_info {
                let is = match info.last_wall_time {
                    Some(last_wall) => {
                        now.saturating_duration_since(last_wall)
                            > Duration::from_millis(PCR_REPETITION_MS)
                    }
                    None => {
                        past_startup_grace
                            && now.saturating_duration_since(info.declared_at)
                                > Duration::from_millis(PCR_REPETITION_MS)
                    }
                };
                let was = self.pcr_timeout_state.get(&pcr_pid).copied().unwrap_or(false);
                if is && !was {
                    self.pcr_repetition_errors = self.pcr_repetition_errors.saturating_add(1);
                }
                self.pcr_timeout_state.insert(pcr_pid, is);
            }
        }

        let Some(start_time) = self.startup_time else {
            return;
        };

        if now.saturating_duration_since(start_time) > Duration::from_millis(1000) {
            // Check PAT timeout
            let was_timeout = self.pat_timeout_state;
            let is_timeout = self.last_pat_seen.is_none_or(|last| {
                now.saturating_duration_since(last) > Duration::from_millis(PAT_TIMEOUT_MS)
            });
            if is_timeout && !was_timeout {
                self.pat_timeout = self.pat_timeout.saturating_add(1);
            }
            self.pat_timeout_state = is_timeout;

            // Check PMT timeouts per `(program_number, pmt_pid)` (including shared PMT PIDs, R15-P2-08)
            for (&key, timing) in &self.pmt_tracking {
                let was_timeout = self.pmt_timeout_state.get(&key).copied().unwrap_or(false);
                let ref_time = timing.last_seen.unwrap_or(timing.advertised_at);
                let is_timeout =
                    now.saturating_duration_since(ref_time) > Duration::from_millis(PMT_TIMEOUT_MS);
                if is_timeout && !was_timeout {
                    self.pmt_timeout = self.pmt_timeout.saturating_add(1);
                }
                self.pmt_timeout_state.insert(key, is_timeout);
            }

            // Check CAT timeout (Priority 2) - only if CAT has been seen at least once
            if matches!(
                priority_level,
                crate::types::AnalysisMode::Tr101 | crate::types::AnalysisMode::Tr101Priority12
            ) && self.last_cat_seen.is_some()
            {
                let was_timeout = self.cat_timeout_state;
                let is_timeout = self.last_cat_seen.is_none_or(|last| {
                    now.saturating_duration_since(last) > Duration::from_millis(CAT_TIMEOUT_MS)
                });
                if is_timeout && !was_timeout {
                    self.cat_timeout = self.cat_timeout.saturating_add(1);
                }
                self.cat_timeout_state = is_timeout;
            }
        }

        let p3_start = self.p3_startup_time.unwrap_or(start_time);
        if matches!(priority_level, crate::types::AnalysisMode::Tr101)
            && now.saturating_duration_since(p3_start) > Duration::from_millis(3000)
        {
            // NIT timeout
            let was = self.nit_timeout_state;
            let is = self.last_nit_seen.is_none_or(|t| {
                now.saturating_duration_since(t) > Duration::from_millis(NIT_TIMEOUT_MS)
            });
            if is && !was {
                self.nit_timeout += 1;
            }
            self.nit_timeout_state = is;

            // SDT timeout
            let was = self.sdt_timeout_state;
            let is = self.last_sdt_seen.is_none_or(|t| {
                now.saturating_duration_since(t) > Duration::from_millis(SDT_TIMEOUT_MS)
            });
            if is && !was {
                self.sdt_timeout += 1;
            }
            self.sdt_timeout_state = is;

            // EIT timeout
            let was = self.eit_timeout_state;
            let is = self.last_eit_seen.is_none_or(|t| {
                now.saturating_duration_since(t) > Duration::from_millis(EIT_TIMEOUT_MS)
            });
            if is && !was {
                self.eit_timeout += 1;
            }
            self.eit_timeout_state = is;

            // TDT timeout
            let was = self.tdt_timeout_state;
            let is = self.last_tdt_seen.is_none_or(|t| {
                now.saturating_duration_since(t) > Duration::from_millis(TDT_TIMEOUT_MS)
            });
            if is && !was {
                self.tdt_timeout += 1;
            }
            self.tdt_timeout_state = is;
        }
    }
}