//! Main packet processing logic

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use crate::constants::*;
use crate::parsers::{LatmAdvance, parse_aac_latm_with_skip, parse_audio_codec, parse_video_codec};
use crate::psi::pat::PatEntry;
use crate::psi::section::SectionReader;
use crate::psi::{
    parse_cat, parse_eit_pf, parse_nit, parse_pat, parse_pmt, parse_sdt, parse_tdt_tot,
    PatSection, PmtSection, SectionAssembler,
};
use crate::si_cache::SiCache;
use crate::stats::StatsManager;
use crate::tr101::Tr101Metrics;
use crate::types::{
    AnalysisMode, CodecInfo, CrcValidation, PacketContext, SiTableContext, SubtitleInfo,
};

/// Maximum elapsed time since last valid PAT section or PMT reception
/// (relative to the latest structurally valid TS packet) before PSI is considered stale.
pub const PSI_FRESHNESS_WINDOW: Duration = Duration::from_secs(2);

#[inline]
fn is_system_psi_pid(pid: u16) -> bool {
    matches!(pid, 0x0000 | 0x0001 | 0x0010 | 0x0011 | 0x0012 | 0x0014)
}

#[inline]
fn record_crc_ok(slot: &mut Option<bool>) {
    if *slot != Some(false) {
        *slot = Some(true);
    }
}

/// Validate ISO/IEC 13818-1 §2.4.3.5 adaptation_field flag-implied lengths against `ad_len` (R23-P2-03).
#[inline]
fn adaptation_field_valid(chunk: &[u8], ad_len: usize) -> bool {
    if ad_len == 0 {
        return true;
    }
    let af_end = 5 + ad_len;
    if af_end > TS_PACKET_SIZE {
        return false;
    }
    let flags = chunk[5];
    let mut pos = 6usize;
    if flags & 0x10 != 0 {
        pos += 6; // PCR
    }
    if flags & 0x08 != 0 {
        pos += 6; // OPCR
    }
    if flags & 0x04 != 0 {
        pos += 1; // splice_countdown
    }
    if pos > af_end {
        return false;
    }
    if flags & 0x02 != 0 {
        if pos >= af_end {
            return false;
        }
        pos += 1 + chunk[pos] as usize; // transport_private_data
        if pos > af_end {
            return false;
        }
    }
    if flags & 0x01 != 0 {
        if pos >= af_end {
            return false;
        }
        pos += 1 + chunk[pos] as usize; // adaptation_field_extension
        if pos > af_end {
            return false;
        }
    }
    true
}

pub struct PacketProcessor {
    pub pat_map: HashMap<u16, PatSection>,
    pub pmt_map: HashMap<u16, PmtSection>,
    pub pcr_pid_map: HashMap<u16, u16>, // program_number -> pcr_pid
    pub stats_manager: StatsManager,
    pub si_cache: SiCache,
    pub tr101: Option<Tr101Metrics>,
    active_tr101_mode: Option<AnalysisMode>,
    pub total_bytes_processed: u64, // Total bytes processed for PCR accuracy calculation
    pub packets_analyzed: u64,
    pub invalid_packets: u64,
    last_valid_ts_instant: Option<Instant>,
    last_valid_ts_utc: Option<chrono::DateTime<chrono::Utc>>,
    pat_ts_id: Option<u16>,
    pat_version: Option<u8>,
    pat_last_section: u8,
    pat_sections: HashMap<u8, (Instant, PatSection)>,
    /// Reverse index for O(1) PMT PID validation: `pmt_pid -> expected program_numbers`
    expected_pmt_pids: HashMap<u16, HashSet<u16>>,
    /// `(program_number, pmt_pid) -> (last_seen_instant, PmtSection)`
    pmt_fresh_map: HashMap<(u16, u16), (Instant, PmtSection)>,
    psi_assemblers: HashMap<u16, SectionAssembler>,
    /// Per-PSI-PID `(cc, dup_hash, dup_used)` so legal duplicate continuation packets
    /// never corrupt multi-packet PSI assembly in either MUX or TR-101 mode (R16-P2-07).
    psi_last_pkt: HashMap<u16, (u8, u64, bool)>,
}

impl PacketProcessor {
    pub fn new(enable_tr101: bool) -> Self {
        Self {
            pat_map: HashMap::new(),
            pmt_map: HashMap::new(),
            pcr_pid_map: HashMap::new(),
            stats_manager: StatsManager::new(),
            si_cache: SiCache::default(),
            tr101: if enable_tr101 {
                Some(Tr101Metrics::new())
            } else {
                None
            },
            active_tr101_mode: enable_tr101.then_some(AnalysisMode::Tr101),
            total_bytes_processed: 0,
            packets_analyzed: 0,
            invalid_packets: 0,
            last_valid_ts_instant: None,
            last_valid_ts_utc: None,
            pat_ts_id: None,
            pat_version: None,
            pat_last_section: 0,
            pat_sections: HashMap::new(),
            expected_pmt_pids: HashMap::new(),
            pmt_fresh_map: HashMap::new(),
            psi_assemblers: HashMap::new(),
            psi_last_pkt: HashMap::new(),
        }
    }

    /// Create a processor initialized to an exact `AnalysisMode` so initial Priority 1 /
    /// Priority 1+2 monitoring accurately records `active_tr101_mode` before any later
    /// priority upgrade (R20-P2-12).
    pub fn with_analysis_mode(mode: Option<AnalysisMode>) -> Self {
        let active_tr101_mode = match mode {
            Some(
                m @ (AnalysisMode::Tr101
                | AnalysisMode::Tr101Priority1
                | AnalysisMode::Tr101Priority12),
            ) => Some(m),
            _ => None,
        };
        let mut proc = Self::new(active_tr101_mode.is_some());
        proc.active_tr101_mode = active_tr101_mode;
        proc
    }

    /// Clear cached PSI/SI/ES state (including SDT service names) and rebase transient TR-101
    /// baselines when the upstream transport switches publisher sessions while preserving
    /// cumulative packet/error counters (R20-P2-09).
    pub fn reset_for_session(&mut self) {
        let now = match self.last_valid_ts_instant {
            Some(last) => Instant::now().max(last),
            None => Instant::now(),
        };
        self.reset_for_session_at(now);
    }

    pub fn reset_for_session_at(&mut self, now: Instant) {
        self.pat_map.clear();
        self.pmt_map.clear();
        self.pcr_pid_map.clear();
        self.stats_manager = StatsManager::new();
        self.si_cache = SiCache::default();
        self.pat_ts_id = None;
        self.pat_version = None;
        self.pat_last_section = 0;
        self.pat_sections.clear();
        self.expected_pmt_pids.clear();
        self.pmt_fresh_map.clear();
        self.psi_assemblers.clear();
        self.psi_last_pkt.clear();
        if let Some(ref mut tr101) = self.tr101 {
            tr101.reset_for_session(now);
        }
    }

    fn active_expected_pmt_pairs(&self) -> HashSet<(u16, u16)> {
        let mut pairs = HashSet::new();
        for (&pmt_pid, progs) in &self.expected_pmt_pids {
            for &prog in progs {
                pairs.insert((prog, pmt_pid));
            }
        }
        pairs
    }

    pub fn set_analysis_mode(&mut self, mode: Option<AnalysisMode>) {
        // R16-P2-05: Always rebase resumed TR-101 timers against current resume time (never a
        // stale pre-Stop `last_valid_ts_instant`), clamping up to `last_valid_ts_instant` only
        // when deterministic synthetic clocks advance past wall-clock `Instant::now()`.
        let now = match self.last_valid_ts_instant {
            Some(last) => Instant::now().max(last),
            None => Instant::now(),
        };
        self.set_analysis_mode_at(mode, now);
    }

    pub fn set_analysis_mode_at(&mut self, mode: Option<AnalysisMode>, now: Instant) {
        let priority_rank = |m: AnalysisMode| -> u8 {
            match m {
                AnalysisMode::Tr101Priority1 => 1,
                AnalysisMode::Tr101Priority12 => 2,
                AnalysisMode::Tr101 => 3,
                AnalysisMode::Mux | AnalysisMode::None => 0,
            }
        };
        match mode {
            Some(new_mode @ (AnalysisMode::Tr101 | AnalysisMode::Tr101Priority1 | AnalysisMode::Tr101Priority12)) => {
                let active_pmts = self.active_expected_pmt_pairs();
                let active_progs: HashSet<u16> = self.pat_map.keys().copied().collect();
                if self.tr101.is_none() {
                    // R14-P2-04: Seed newly enabled TR-101 tracking from already-discovered
                    // PAT/PMT indexes so switching MUX -> TR-101 tracks never-observed PMTs.
                    let mut tr = Tr101Metrics::new();
                    if !active_pmts.is_empty() {
                        tr.sync_expected_pmts(&active_pmts, now, true);
                        tr.retain_pat_programs(&active_progs);
                    }
                    for (_, pmt) in self.pmt_fresh_map.values() {
                        tr.register_known_pid(pmt.pcr_pid);
                        tr.register_expected_pcr(pmt.pcr_pid, now);
                        for s in &pmt.streams {
                            tr.register_known_pid(s.elementary_pid);
                        }
                    }
                    // R26-P2-01: Seed live MUX ES continuity & duplicate history into TR-101 so
                    // live MUX -> TR-101 promotion never permits two consecutive duplicates.
                    for (&pid, stats) in &self.stats_manager.es_stats {
                        if let (Some(cc), Some(hash)) =
                            (stats.last_payload_cc, stats.last_payload_hash)
                        {
                            tr.seed_pid_cc(pid, cc, hash, stats.dup_used);
                        }
                    }
                    self.tr101 = Some(tr);
                } else if let Some(ref mut tr) = self.tr101 {
                    match self.active_tr101_mode {
                        None => {
                            // R15-P2-09 + R16-P2-05 + R17-P2-08: Full rebase when resuming from MUX/Stop.
                            tr.rebase_on_resume(&active_pmts, &active_progs, now);
                            for (_, pmt) in self.pmt_fresh_map.values() {
                                tr.register_known_pid(pmt.pcr_pid);
                                tr.register_expected_pcr(pmt.pcr_pid, now);
                                for s in &pmt.streams {
                                    tr.register_known_pid(s.elementary_pid);
                                }
                            }
                            // R26-P2-01: Seed live MUX ES continuity/duplicate history (Stop clears
                            // `last_payload_cc`/`last_payload_hash` so Stop/Start starts fresh).
                            for (&pid, stats) in &self.stats_manager.es_stats {
                                if let (Some(cc), Some(hash)) =
                                    (stats.last_payload_cc, stats.last_payload_hash)
                                {
                                    tr.seed_pid_cc(pid, cc, hash, stats.dup_used);
                                }
                            }
                        }
                        Some(prev) if priority_rank(new_mode) > priority_rank(prev) => {
                            // R17-P2-07 + R18-P2-05: Rebase ONLY newly enabled P2/P3 baselines;
                            // preserve continuously monitored P1 history (sync_loss_counter, CC, PAT/PMT).
                            tr.rebase_priority_upgrade(prev, new_mode, now);
                            if prev == AnalysisMode::Tr101Priority1 {
                                for &pcr_pid in self.pcr_pid_map.values() {
                                    tr.register_expected_pcr(pcr_pid, now);
                                }
                            }
                        }
                        _ => {}
                    }
                }
                self.active_tr101_mode = Some(new_mode);
            }
            Some(AnalysisMode::Mux) => {
                self.active_tr101_mode = None;
            }
            Some(AnalysisMode::None) | None => {
                // R25-P2-03: Stopping analysis leaves arbitrary packets unprocessed until resume,
                // so clear ES continuity/duplicate/PES assembly history to avoid stale duplicate
                // suppression or cross-gap PES stitching after Start.
                self.active_tr101_mode = None;
                for stats in self.stats_manager.es_stats.values_mut() {
                    stats.pes_hdr_buf.clear();
                    stats.pes_hdr_complete = false;
                    stats.video_es_buf.clear();
                    stats.last_payload_cc = None;
                    stats.last_payload_hash = None;
                    stats.dup_used = false;
                    stats.latm_skip_bytes = 0;
                }
            }
        }
    }

    /// Evaluate clock-driven TR-101 table timeouts on report ticks during upstream silence (R15-P2-13).
    pub fn tick_timeouts_at(&mut self, analysis_mode: Option<AnalysisMode>, now: Instant) {
        if let Some(mode) = analysis_mode
            && matches!(
                mode,
                AnalysisMode::Tr101 | AnalysisMode::Tr101Priority1 | AnalysisMode::Tr101Priority12
            )
            && let Some(ref mut tr101) = self.tr101
        {
            tr101.evaluate_timeouts_at(mode, now);
        }
    }

    /// Returns true once at least one valid or invalid packet/chunk has been observed.
    pub fn has_received_packets(&self) -> bool {
        self.packets_analyzed > 0 || self.invalid_packets > 0
    }

    /// RFC 3339 UTC timestamp of the most recent structurally valid TS packet.
    pub fn last_valid_ts_timestamp(&self) -> Option<String> {
        self.last_valid_ts_utc.map(|dt| dt.to_rfc3339())
    }

    /// Process a buffer of incoming transport stream bytes, including non-188B remainder
    /// detection and non-0x47 sync-byte accounting.
    pub fn process_buffer(&mut self, buf: &[u8], analysis_mode: Option<AnalysisMode>) {
        self.process_buffer_at(buf, analysis_mode, Instant::now());
    }

    /// Deterministic variant of [`process_buffer`] accepting an explicit monotonic timestamp.
    pub fn process_buffer_at(
        &mut self,
        buf: &[u8],
        analysis_mode: Option<AnalysisMode>,
        now: Instant,
    ) {
        if buf.is_empty() {
            return;
        }
        let chunks = buf.chunks_exact(TS_PACKET_SIZE);
        let has_remainder = !chunks.remainder().is_empty();
        for chunk in chunks {
            self.process_packet_at(chunk, analysis_mode, now);
        }
        if has_remainder {
            self.record_sync_invalid(analysis_mode);
        }
    }

    fn invalidate_es_assembly(&mut self, pid: u16) {
        if let Some(stats) = self.stats_manager.get_mut(pid) {
            stats.pes_hdr_buf.clear();
            stats.pes_hdr_complete = false;
            stats.video_es_buf.clear();
            stats.last_payload_cc = None;
            stats.last_payload_hash = None;
            stats.dup_used = false;
            stats.latm_skip_bytes = 0;
        }
    }

    fn record_sync_invalid(&mut self, analysis_mode: Option<AnalysisMode>) {
        self.invalid_packets = self.invalid_packets.saturating_add(1);
        for stats in self.stats_manager.es_stats.values_mut() {
            stats.pes_hdr_buf.clear();
            stats.pes_hdr_complete = false;
            stats.video_es_buf.clear();
            stats.last_payload_cc = None;
            stats.last_payload_hash = None;
            stats.dup_used = false;
            stats.latm_skip_bytes = 0;
        }
        let mode = analysis_mode.unwrap_or(AnalysisMode::None);
        if matches!(
            mode,
            AnalysisMode::Tr101 | AnalysisMode::Tr101Priority1 | AnalysisMode::Tr101Priority12
        ) && let Some(ref mut tr101) = self.tr101
        {
            tr101.sync_byte_errors = tr101.sync_byte_errors.saturating_add(1);
            tr101.check_ts_sync_loss(false, mode);
        }
    }

    fn record_structural_invalid(&mut self, pid: u16, analysis_mode: Option<AnalysisMode>) {
        self.invalid_packets = self.invalid_packets.saturating_add(1);
        // R23-P2-03: Structurally malformed packets (AFC=0 or out-of-bounds ad_len) still carry
        // a valid sync byte + PID and MUST invalidate any in-flight PSI/PES assembly on that PID.
        if let Some(assembler) = self.psi_assemblers.get_mut(&pid) {
            assembler.reset();
        }
        self.psi_last_pkt.remove(&pid);
        self.invalidate_es_assembly(pid);
        let mode = analysis_mode.unwrap_or(AnalysisMode::None);
        if matches!(
            mode,
            AnalysisMode::Tr101 | AnalysisMode::Tr101Priority1 | AnalysisMode::Tr101Priority12
        ) && let Some(ref mut tr101) = self.tr101
        {
            tr101.transport_error_indicator = tr101.transport_error_indicator.saturating_add(1);
        }
    }

    /// Deterministic single-packet processor accepting an explicit monotonic timestamp.
    pub fn process_packet_at(
        &mut self,
        chunk: &[u8],
        analysis_mode: Option<AnalysisMode>,
        now: Instant,
    ) {
        // 1. Validate packet length and sync byte (ISO/IEC 13818-1 §2.4.3.2)
        if chunk.len() != TS_PACKET_SIZE || chunk[0] != TS_SYNC_BYTE {
            self.record_sync_invalid(analysis_mode);
            return;
        }

        // 2. Validate adaptation_field_control and adaptation_field_length bounds
        //    (ISO/IEC 13818-1 §2.4.3.5) BEFORE counting as structurally valid TS.
        let pid = (((chunk[1] & 0x1F) as u16) << 8) | (chunk[2] as u16);
        let adaption_field_ctrl = (chunk[3] & 0x30) >> 4;
        let has_adaptation = adaption_field_ctrl & 0x02 != 0;
        let has_payload = adaption_field_ctrl & 0x01 != 0;
        let payload_offset = match adaption_field_ctrl {
            1 => 4usize,
            2 => {
                // Adaptation-only packet MUST fill the remaining 183 bytes and (for non-null PIDs) fit declared flags
                if chunk[4] as usize != TS_PACKET_SIZE - 5
                    || (pid != 0x1FFF && !adaptation_field_valid(chunk, TS_PACKET_SIZE - 5))
                {
                    self.record_structural_invalid(pid, analysis_mode);
                    return;
                }
                TS_PACKET_SIZE
            }
            3 => {
                // Adaptation + payload MUST leave >=1 payload byte AND (for non-null PIDs) fit declared flags (R23-P2-03)
                let ad_len = chunk[4] as usize;
                if ad_len > TS_PACKET_SIZE - 6
                    || (pid != 0x1FFF && !adaptation_field_valid(chunk, ad_len))
                {
                    self.record_structural_invalid(pid, analysis_mode);
                    return;
                }
                5 + ad_len
            }
            _ => {
                // Reserved adaptation_field_control == 0
                self.record_structural_invalid(pid, analysis_mode);
                return;
            }
        };

        // Structurally valid MPEG-TS packet
        self.packets_analyzed = self.packets_analyzed.saturating_add(1);
        self.last_valid_ts_instant = Some(now);
        self.last_valid_ts_utc = Some(chrono::Utc::now());

        let mode = analysis_mode.unwrap_or(AnalysisMode::None);
        if let Some(ref mut tr101) = self.tr101 {
            tr101.check_ts_sync_loss(true, mode);
        }

        let tei = chunk[1] & 0x80 != 0;
        let payload_unit_start = chunk[1] & 0x40 != 0;

        let mut si_context = SiTableContext {
            table_id: 0xFF,
            ..Default::default()
        };

        let parse_tables_and_es = matches!(
            analysis_mode,
            Some(AnalysisMode::Mux)
                | Some(AnalysisMode::Tr101)
                | Some(AnalysisMode::Tr101Priority1)
                | Some(AnalysisMode::Tr101Priority12)
        );

        // 3. Process SI/PSI tables BEFORE TR-101 packet accounting so CRC validation flags
        //    (pat_crc_ok, pmt_crc_ok, cat/nit/sdt/eit) and PCR PIDs are populated for TR-101.
        //    Skip legal duplicate TS packets BEFORE PSI reassembly so duplicate continuation
        //    packets never corrupt multi-packet sections (R16-P2-07).
        if tei {
            if let Some(assembler) = self.psi_assemblers.get_mut(&pid) {
                assembler.reset();
            }
            self.psi_last_pkt.remove(&pid);
            // R23-P2-03 + R24-P2-03: Invalidate ALL in-flight PES/ES assembly (including
            // `pes_hdr_complete = false`) so neither split PES headers nor a TEI-corrupted new
            // PES start can ever feed PES-private/unrelated bytes into PTS or audio parsers.
            self.invalidate_es_assembly(pid);
        } else if parse_tables_and_es && has_payload && payload_offset < TS_PACKET_SIZE {
            let is_expected_pmt = self.expected_pmt_pids.contains_key(&pid);
            let is_psi_pid = is_system_psi_pid(pid) || is_expected_pmt;
            let discontinuity = has_adaptation && chunk[4] >= 1 && (chunk[5] & 0x80 != 0);
            let skip_psi_dup = if is_psi_pid {
                let cc = chunk[3] & 0x0F;
                let hash = crate::tr101::ts_duplicate_hash(chunk);
                let mut is_dup = false;
                let is_assembling = self
                    .psi_assemblers
                    .get(&pid)
                    .is_some_and(|a| a.is_assembling());
                if is_assembling
                    && !discontinuity
                    && let Some((prev_cc, prev_hash, dup_used)) =
                        self.psi_last_pkt.get_mut(&pid)
                    && cc == *prev_cc
                    && hash == *prev_hash
                    && !*dup_used
                {
                    *dup_used = true;
                    is_dup = true;
                }
                if !is_dup {
                    self.psi_last_pkt.insert(pid, (cc, hash, false));
                }
                is_dup
            } else {
                false
            };
            if !skip_psi_dup {
                // R17-P2-04 + R20-P2-11 + R21-P2-09: Evaluate existing TR-101 table/PCR deadlines
                // BEFORE PAT or PMT processing can reconcile/retire `pmt_tracking` or `last_pcr_info`
                // (only skip pre-eval when the PMT PID itself is a PCR carrier signaling discontinuity).
                let is_own_pcr_disc =
                    discontinuity && self.pcr_pid_map.values().any(|&p| p == pid);
                if (pid == 0x0000 || (is_expected_pmt && !is_own_pcr_disc))
                    && let Some(ref mut tr101) = self.tr101
                    && matches!(
                        mode,
                        AnalysisMode::Tr101
                            | AnalysisMode::Tr101Priority1
                            | AnalysisMode::Tr101Priority12
                    )
                {
                    tr101.evaluate_timeouts_at(mode, now);
                }
                let payload = &chunk[payload_offset..];
                self.process_si_tables(
                    pid,
                    payload_unit_start,
                    payload,
                    &mut si_context,
                    analysis_mode,
                    now,
                );
            }
        }

        // Check for PID errors after SI registration
        if let Some(ref mut tr101) = self.tr101 {
            tr101.check_pid_error(pid, mode);
        }

        // 4. Extract PCR from adaptation field (can appear in AFC == 2 or AFC == 3)
        let mut pcr_found: Option<(u64, u16)> = None;
        if has_adaptation && !tei {
            let ad_len = chunk[4] as usize;
            let is_pcr_pid = self.pcr_pid_map.values().any(|&pcr_pid| pcr_pid == pid);
            if is_pcr_pid && ad_len >= 7 && (chunk[5] & 0x10 != 0) {
                let p = &chunk[6..12];
                let base = ((p[0] as u64) << 25)
                    | ((p[1] as u64) << 17)
                    | ((p[2] as u64) << 9)
                    | ((p[3] as u64) << 1)
                    | ((p[4] as u64) >> 7);
                let ext = (((p[4] & 0x01) as u16) << 8) | (p[5] as u16);
                // R21-P2-10: Reject out-of-spec PCR extension (>299) BEFORE passing `pcr_opt`
                // to TR-101 so invalid PCRs with `discontinuity_indicator=1` cannot postpone deadlines.
                if ext <= 299 {
                    pcr_found = Some((base, ext));
                }
            }
        }

        // 5. TR-101 analysis runs for ALL structurally valid packets (including adaptation-only)
        let mut is_legal_duplicate = false;
        if matches!(
            analysis_mode,
            Some(AnalysisMode::Tr101)
                | Some(AnalysisMode::Tr101Priority1)
                | Some(AnalysisMode::Tr101Priority12)
        ) && let Some(ref mut tr101) = self.tr101
        {
            // Handle splice_countdown in adaptation field - Priority 3
            if matches!(analysis_mode, Some(AnalysisMode::Tr101)) && has_adaptation && !tei {
                let ad_len = chunk[4] as usize;
                if ad_len >= 1 {
                    let flags = chunk[5];
                    if flags & 0x04 != 0 {
                        let mut sc_pos = 6usize;
                        if flags & 0x10 != 0 {
                            sc_pos += 6;
                        } // PCR (6 bytes)
                        if flags & 0x08 != 0 {
                            sc_pos += 6;
                        } // OPCR (6 bytes)
                        if sc_pos < 5 + ad_len {
                            let val = chunk[sc_pos] as i8;
                            // R22-P2-14: Track splice_countdown independently per PID
                            match tr101.last_splice_value.get(&pid).copied() {
                                None => {
                                    tr101.last_splice_value.insert(pid, val);
                                }
                                Some(prev) => {
                                    // Legal: same value, decrement by 1, or wrap -1→0
                                    if !(val == prev
                                        || val == prev.wrapping_sub(1)
                                        || (prev == -1 && val == 0))
                                    {
                                        tr101.splice_count_errors += 1;
                                    }
                                    tr101.last_splice_value.insert(pid, val);
                                }
                            }
                        }
                    }
                }
            }

            // R21-P2-12: When a program's PCR PID signals a valid clock discontinuity, rebase
            // PTS history for all elementary streams belonging to programs using this PCR PID.
            if pcr_found.is_some()
                && has_adaptation
                && !tei
                && chunk[4] >= 1
                && (chunk[5] & 0x80 != 0)
            {
                for (&prog, &prog_pcr) in &self.pcr_pid_map {
                    if prog_pcr == pid {
                        for (&(pmt_prog, _), (_, pmt)) in &self.pmt_fresh_map {
                            if pmt_prog == prog {
                                for s in &pmt.streams {
                                    tr101.clear_pts_for_pid(s.elementary_pid);
                                }
                            }
                        }
                    }
                }
            }

            self.total_bytes_processed += chunk.len() as u64;

            let packet_ctx = PacketContext {
                chunk,
                pid,
                payload_unit_start,
                pat_pid: 0x0000,
                pcr_opt: pcr_found,
                table_id: si_context.table_id,
                priority_level: mode,
                total_bytes_processed: self.total_bytes_processed,
            };

            let crc_validation = CrcValidation {
                pat_crc_ok: si_context.pat_crc_ok,
                pmt_crc_ok: si_context.pmt_crc_ok,
                cat_crc_ok: si_context.cat_crc_ok,
                nit_crc_ok: si_context.nit_crc_ok,
                sdt_crc_ok: si_context.sdt_crc_ok,
                eit_crc_ok: si_context.eit_crc_ok,
                pat_current_seen: si_context.pat_current_seen,
                pmt_current_programs: si_context.pmt_current_programs,
                cat_seen: si_context.cat_seen,
                nit_seen: si_context.nit_seen,
                sdt_seen: si_context.sdt_seen,
                eit_seen: si_context.eit_seen,
                tdt_seen: si_context.tdt_seen,
            };

            is_legal_duplicate = tr101.on_packet_with_context_at(packet_ctx, crc_validation, now);
        }

        // 6. Elementary stream stats & codec detection (skip repeated PES/PTS on legal TS duplicates, R15-P2-11)
        let valid_discontinuity =
            !tei && has_adaptation && chunk[4] >= 1 && (chunk[5] & 0x80 != 0);
        if valid_discontinuity {
            self.invalidate_es_assembly(pid);
        }
        if is_legal_duplicate
            && let Some(stats) = self.stats_manager.get_mut(pid)
        {
            stats.dup_used = true;
        }
        if !tei
            && !is_legal_duplicate
            && parse_tables_and_es
            && has_payload
            && payload_offset < TS_PACKET_SIZE
        {
            let cc = chunk[3] & 0x0F;
            let pkt_hash = crate::tr101::ts_duplicate_hash(chunk);
            let payload = &chunk[payload_offset..];
            self.process_elementary_streams(
                pid,
                payload_unit_start,
                cc,
                pkt_hash,
                payload,
                analysis_mode,
            );
        }
    }

    fn process_si_tables(
        &mut self,
        pid: u16,
        payload_unit_start: bool,
        payload: &[u8],
        context: &mut SiTableContext,
        analysis_mode: Option<AnalysisMode>,
        now: Instant,
    ) {
        let is_psi_pid = is_system_psi_pid(pid) || self.expected_pmt_pids.contains_key(&pid);

        if !is_psi_pid {
            return;
        }

        let assembler = self
            .psi_assemblers
            .entry(pid)
            .or_insert_with(SectionAssembler::new);

        let sections = assembler.push(payload, payload_unit_start);

        for section_buf in sections {
            self.dispatch_section(pid, &section_buf, context, analysis_mode, now);
        }
    }

    fn dispatch_section(
        &mut self,
        pid: u16,
        parse_buf: &[u8],
        context: &mut SiTableContext,
        analysis_mode: Option<AnalysisMode>,
        now: Instant,
    ) {
        match pid {
            // PAT (PID 0x0000)
            0x0000 => match parse_pat(parse_buf) {
                Ok(pat) => {
                    record_crc_ok(&mut context.pat_crc_ok);
                    if !pat.current_next {
                        return;
                    }
                    context.pat_current_seen = true;

                    // R14-P2-08: Always reconcile cached SDT (including one seen before the
                    // first PAT) against the active PAT's transport_stream_id.
                    self.si_cache.reconcile_sdt_for_ts(pat.transport_stream_id);

                    let ts_id_changed = self.pat_ts_id.is_some()
                        && self.pat_ts_id != Some(pat.transport_stream_id);
                    let identity_changed = self.pat_version != Some(pat.version)
                        || self.pat_ts_id != Some(pat.transport_stream_id)
                        || self.pat_last_section != pat.last_section_number;

                    if identity_changed {
                        self.pat_version = Some(pat.version);
                        self.pat_ts_id = Some(pat.transport_stream_id);
                        self.pat_last_section = pat.last_section_number;
                        self.pat_sections.clear();
                        self.pat_map.clear();
                        if ts_id_changed {
                            // Genuine multiplex switch: invalidate old transport PMT/PCR/TR-101 state immediately.
                            // On same-TSID PAT version changes (R18-P2-04 + R18-P2-07), preserve compatible
                            // PMT/PCR mappings until all sections of the replacement PAT arrive.
                            self.pmt_map.clear();
                            self.pmt_fresh_map.clear();
                            self.pcr_pid_map.clear();
                            self.si_cache.pmts.clear();
                            self.psi_assemblers.retain(|&p, _| is_system_psi_pid(p));
                            self.psi_last_pkt.retain(|&p, _| is_system_psi_pid(p));
                            if let Some(ref mut tr101) = self.tr101 {
                                tr101.clear_pcr_tracking();
                                // R19-P2-09: Genuine TSID switch must not inherit previous transport's PMT deadlines.
                                tr101.clear_pmt_tracking();
                                // R20-P2-14: Genuine TSID switch must not compare new PTS against prior transport.
                                tr101.clear_pts_tracking();
                                // R21-P2-13: Genuine TSID switch must not inherit previous transport's CAT deadline.
                                tr101.clear_cat_tracking();
                            }
                        }
                    }

                    if let Some(ref mut tr101) = self.tr101 {
                        let mode = analysis_mode.unwrap_or(AnalysisMode::None);
                        for entry in &pat.programs {
                            tr101.check_pat_version_change(entry.program_number, pat.version, mode);
                        }
                    }

                    let section_changed = match self.pat_sections.get(&pat.section_number) {
                        Some((_, prev)) => prev.programs != pat.programs,
                        None => true,
                    };

                    self.pat_sections.insert(pat.section_number, (now, pat));

                    if identity_changed || section_changed {
                        self.rebuild_pat_indexes(now, ts_id_changed);
                    }

                    // Check service ID mismatch after PAT update (Priority 3)
                    if matches!(analysis_mode, Some(AnalysisMode::Tr101))
                        && let Some(ref mut tr101) = self.tr101
                        && self.si_cache.check_service_id_mismatch()
                    {
                        tr101.service_id_mismatch += 1;
                    }
                }
                Err(_) => {
                    context.pat_crc_ok = Some(false);
                }
            },

            // CAT (PID 0x0001)
            0x0001 => match parse_cat(parse_buf) {
                Ok((table_id, cat)) => {
                    record_crc_ok(&mut context.cat_crc_ok);
                    context.table_id = table_id;
                    if cat.current_next {
                        context.cat_seen = true;
                    }
                }
                Err(_) => {
                    context.cat_crc_ok = Some(false);
                }
            },

            // NIT (PID 0x0010)
            0x0010 => {
                let raw_tid = parse_buf.get(1).copied();
                if raw_tid == Some(0x72) {
                    return; // DVB Stuffing Table (ST) has no CRC and does NOT refresh NIT timer
                }
                match parse_nit(parse_buf) {
                    Ok((tid, nit)) => {
                        record_crc_ok(&mut context.nit_crc_ok);
                        context.table_id = tid;
                        if tid == 0x40 && nit.current_next {
                            context.nit_seen = true;
                            self.si_cache.update_nit(nit);
                        }
                    }
                    Err(_) => {
                        context.nit_crc_ok = Some(false);
                    }
                }
            }

            // SDT/BAT (PID 0x0011)
            0x0011 => match parse_buf.get(1).copied() {
                // BAT (0x4A) or ST (0x72) share PID 0x0011 per EN 300 468 — never count as SDT CRC failure
                // and NEVER refresh last_sdt_seen (R14-P2-10).
                Some(0x4A) | Some(0x72) => {}
                Some(0x42 | 0x46) => match parse_sdt(parse_buf) {
                    Ok((tid, sdt)) => {
                        record_crc_ok(&mut context.sdt_crc_ok);
                        context.table_id = tid;
                        // Only actual-transport current SDT matching current TS ID populates active
                        // service names and refreshes SDT reception timing (R15-P2-12).
                        let matches_ts = self.pat_ts_id.is_none()
                            || self.pat_ts_id == Some(sdt.transport_stream_id);
                        if tid == 0x42 && sdt.current_next && matches_ts {
                            context.sdt_seen = true;
                            self.si_cache.update_sdt(sdt);
                            if matches!(analysis_mode, Some(AnalysisMode::Tr101))
                                && let Some(ref mut tr101) = self.tr101
                                && self.si_cache.check_service_id_mismatch()
                            {
                                tr101.service_id_mismatch += 1;
                            }
                        }
                    }
                    Err(_) => {
                        context.sdt_crc_ok = Some(false);
                    }
                },
                _ => {}
            },

            // EIT (PID 0x0012): p/f (0x4E/0x4F) and schedule (0x50..=0x6F) share PID 0x0012
            0x0012 => match parse_buf.get(1).copied() {
                Some(0x72) => {} // DVB Stuffing Table does NOT refresh EIT timer
                Some(0x4E | 0x4F) => match parse_eit_pf(parse_buf) {
                    Ok((tid, eit)) => {
                        record_crc_ok(&mut context.eit_crc_ok);
                        context.table_id = tid;
                        if tid == 0x4E && eit.current_next {
                            context.eit_seen = true;
                        }
                    }
                    Err(_) => {
                        context.eit_crc_ok = Some(false);
                    }
                },
                Some(tid @ 0x50..=0x6F) => match SectionReader::new(parse_buf) {
                    Ok(sec) => {
                        record_crc_ok(&mut context.eit_crc_ok);
                        context.table_id = tid;
                        if (0x50..=0x5F).contains(&tid) && sec.current_next {
                            context.eit_seen = true;
                        }
                    }
                    Err(_) => {
                        context.eit_crc_ok = Some(false);
                    }
                },
                _ => {}
            },

            // TDT/TOT (PID 0x0014)
            0x0014 => {
                if parse_buf.get(1).copied() == Some(0x72) {
                    return; // DVB Stuffing Table does NOT refresh TDT timer
                }
                match parse_tdt_tot(parse_buf) {
                    Ok((tid, _tdt_tot)) => {
                        context.tdt_seen = true;
                        context.table_id = tid;
                        if tid == 0x73 {
                            record_crc_ok(&mut context.tdt_crc_ok);
                        }
                    }
                    Err(_) => {
                        context.tdt_crc_ok = Some(false);
                    }
                }
            }

            // PMT (any PID referenced by current PAT)
            _ => match parse_pmt(parse_buf) {
                Ok(pmt) => {
                    if !pmt.current_next {
                        // Valid CRC for future PMT, but NOT a current table (do not refresh pmt_timeout, R14-P2-03)
                        record_crc_ok(&mut context.pmt_crc_ok);
                        return;
                    }

                    // Verify the PMT's own program_number matches a PAT entry on THIS PID
                    let matches_pat = self
                        .expected_pmt_pids
                        .get(&pid)
                        .is_some_and(|progs| progs.contains(&pmt.program_number));
                    if !matches_pat {
                        return;
                    }

                    record_crc_ok(&mut context.pmt_crc_ok);
                    context.pmt_current_programs.push(pmt.program_number);

                    if let Some(ref mut tr101) = self.tr101 {
                        tr101.check_pmt_version_change(
                            pmt.program_number,
                            pid,
                            pmt.version,
                            analysis_mode.unwrap_or(AnalysisMode::None),
                        );
                        tr101.register_known_pid(pmt.pcr_pid);
                        for stream in &pmt.streams {
                            tr101.register_known_pid(stream.elementary_pid);
                        }
                    }

                    let prev_streams = self
                        .pmt_fresh_map
                        .get(&(pmt.program_number, pid))
                        .map(|(_, prev)| prev.streams.clone());
                    let streams_changed = prev_streams
                        .as_ref()
                        .is_some_and(|prev| *prev != pmt.streams);

                    self.pcr_pid_map.insert(pmt.program_number, pmt.pcr_pid);
                    // R19-P2-06 + R19-P2-07: Register newly declared PCR PID and immediately retire
                    // any previous PCR PID no longer referenced by any active program.
                    if let Some(ref mut tr101) = self.tr101 {
                        tr101.register_expected_pcr(pmt.pcr_pid, now);
                        let active_pcr_pids: HashSet<u16> =
                            self.pcr_pid_map.values().copied().collect();
                        tr101.retain_pcr_pids(&active_pcr_pids);
                    }
                    self.si_cache.update_pmt(pid, pmt.clone());
                    self.pmt_map.insert(pid, pmt.clone());
                    self.pmt_fresh_map
                        .insert((pmt.program_number, pid), (now, pmt.clone()));

                    if streams_changed {
                        // R19-P2-10: Invalidate cached codec classification whenever ES descriptors
                        // change on the same PID/stream_type (e.g. DVB 0x06 subtitle 0x59 -> AC-3 0x6A).
                        if let Some(ref prev) = prev_streams {
                            for s in &pmt.streams {
                                let changed_desc = prev.iter().find(|o| o.elementary_pid == s.elementary_pid)
                                    .is_some_and(|o| o.descriptor_tags != s.descriptor_tags);
                                if changed_desc {
                                    self.stats_manager.clear_codec(s.elementary_pid);
                                }
                            }
                        }
                        self.prune_obsolete_es_stats();
                    }
                }
                Err(_) => {
                    context.pmt_crc_ok = Some(false);
                }
            },
        }
    }

    /// Rebuilds PAT lookup tables and prunes obsolete PMT/PCR/TR-101/ES state whenever
    /// PAT identity or section program lists change. On same-TSID multi-section replacements,
    /// defers pruning until all sections arrive so unchanged services preserve their PMT
    /// deadlines and PCR continuity (R18-P2-04 + R18-P2-07).
    fn rebuild_pat_indexes(&mut self, now: Instant, ts_id_changed: bool) {
        self.pat_map.clear();
        let prev_expected = std::mem::take(&mut self.expected_pmt_pids);

        let mut sec_nums: Vec<u8> = self.pat_sections.keys().copied().collect();
        sec_nums.sort_unstable();

        let mut advertised: HashMap<u16, u16> = HashMap::new();
        for sec_num in sec_nums {
            if let Some((_, pat_sec)) = self.pat_sections.get(&sec_num) {
                for entry in &pat_sec.programs {
                    advertised.insert(entry.program_number, entry.pmt_pid);
                    self.pat_map.insert(entry.program_number, pat_sec.clone());
                }
            }
        }

        let all_pat_sections_present =
            (0..=self.pat_last_section).all(|s| self.pat_sections.contains_key(&s));
        let should_prune = ts_id_changed || all_pat_sections_present;

        for (&prog_num, &pmt_pid) in &advertised {
            self.expected_pmt_pids
                .entry(pmt_pid)
                .or_default()
                .insert(prog_num);
        }
        // R19-P2-08: While a same-TSID multi-section replacement PAT is still assembling, preserve
        // ALL previously advertised `(prog_num, pmt_pid)` pairs (even services whose first PMT has
        // not yet arrived) so valid PMTs arriving between section 0 and section 1 are dispatched.
        if !should_prune {
            for (pmt_pid, progs) in prev_expected {
                for prog_num in progs {
                    if !advertised.contains_key(&prog_num) {
                        self.expected_pmt_pids
                            .entry(pmt_pid)
                            .or_default()
                            .insert(prog_num);
                    }
                }
            }
        }

        let mut combined_entries: Vec<PatEntry> = advertised
            .iter()
            .map(|(&program_number, &pmt_pid)| PatEntry {
                program_number,
                pmt_pid,
            })
            .collect();
        combined_entries.sort_unstable_by_key(|e| e.program_number);

        self.si_cache.update_pat(PatSection {
            transport_stream_id: self.pat_ts_id.unwrap_or(0),
            version: self.pat_version.unwrap_or(0),
            current_next: true,
            section_number: 0,
            last_section_number: self.pat_last_section,
            programs: combined_entries,
        });

        // R20-P2-10 + R20-P2-15: Because `expected` ALREADY preserves every still-unconfirmed
        // `(prog, pmt_pid)` pair while `!should_prune`, unconditionally retaining against
        // `expected` keeps untouched services intact while immediately retiring any service
        // explicitly reassigned to a new PMT PID (preventing both false old-PMT timeouts and
        // stale `0x06` descriptor classifications across PMT PID migration).
        let expected = &self.expected_pmt_pids;
        self.pmt_fresh_map.retain(|&(prog, pmt_pid), _| {
            expected
                .get(&pmt_pid)
                .is_some_and(|progs| progs.contains(&prog))
        });
        self.pmt_map.retain(|pmt_pid, pmt| {
            expected
                .get(pmt_pid)
                .is_some_and(|progs| progs.contains(&pmt.program_number))
        });
        self.si_cache.pmts.retain(|pmt_pid, pmt| {
            expected
                .get(pmt_pid)
                .is_some_and(|progs| progs.contains(&pmt.program_number))
        });
        self.pcr_pid_map.retain(|prog, _| {
            self.pmt_fresh_map.keys().any(|&(p, _)| p == *prog)
        });
        self.psi_assemblers
            .retain(|&pid, _| is_system_psi_pid(pid) || expected.contains_key(&pid));
        self.psi_last_pkt
            .retain(|&pid, _| is_system_psi_pid(pid) || expected.contains_key(&pid));

        if self.tr101.is_some() {
            let active_pmts = self.active_expected_pmt_pairs();
            let active_progs: HashSet<u16> = advertised.keys().copied().collect();
            let active_pcr_pids: HashSet<u16> = self.pcr_pid_map.values().copied().collect();
            if let Some(ref mut tr101) = self.tr101 {
                tr101.sync_expected_pmts(&active_pmts, now, true);
                tr101.retain_pcr_pids(&active_pcr_pids);
                if should_prune {
                    tr101.retain_pat_programs(&active_progs);
                }
            }
        }

        self.prune_obsolete_es_stats();
    }

    fn prune_obsolete_es_stats(&mut self) {
        let mut active_es: HashMap<u16, u8> = HashMap::new();
        for (_, pmt) in self.pmt_fresh_map.values() {
            for s in &pmt.streams {
                active_es.insert(s.elementary_pid, s.stream_type);
            }
        }
        self.stats_manager.retain_matching(&active_es);
        // R22-P2-13: Prune TR-101 PTS history for retired ES PIDs so a PID later reassigned
        // to another program never inherits the retired program's PTS timeline.
        if let Some(ref mut tr101) = self.tr101 {
            let active_pids: HashSet<u16> = active_es.keys().copied().collect();
            tr101.retain_pts_pids(&active_pids);
        }
    }

    /// Returns `(fresh_programs, psi_complete)` evaluated strictly against `now` (and the
    /// latest valid TS instant) using `PSI_FRESHNESS_WINDOW`.
    ///
    /// Only **fresh** PAT sections contribute published programs, and both PAT sections and
    /// PMTs expire during sustained upstream silence (`R13-P2-03`).
    pub fn psi_topology_at(&self, now: Instant) -> (Vec<(u16, u16, PmtSection)>, bool) {
        let Some(last_ts) = self.last_valid_ts_instant else {
            return (Vec::new(), false);
        };
        if self.pat_version.is_none() || self.pat_sections.is_empty() {
            return (Vec::new(), false);
        }
        let ref_now = now.max(last_ts);

        let mut sec_nums: Vec<u8> = self.pat_sections.keys().copied().collect();
        sec_nums.sort_unstable();

        // Only fresh PAT sections may advertise published programs (R13-P2-03)
        let mut advertised_map: HashMap<u16, u16> = HashMap::new();
        for sec_num in sec_nums {
            if let Some((seen_at, pat_sec)) = self.pat_sections.get(&sec_num)
                && ref_now.saturating_duration_since(*seen_at) <= PSI_FRESHNESS_WINDOW
            {
                for entry in &pat_sec.programs {
                    advertised_map.insert(entry.program_number, entry.pmt_pid);
                }
            }
        }

        let mut advertised: Vec<(u16, u16)> = advertised_map.into_iter().collect();
        advertised.sort_unstable_by_key(|&(prog, _)| prog);

        let mut fresh_programs: Vec<(u16, u16, PmtSection)> = Vec::new();
        for &(prog_num, pmt_pid) in &advertised {
            if let Some((seen_at, pmt)) = self.pmt_fresh_map.get(&(prog_num, pmt_pid))
                && ref_now.saturating_duration_since(*seen_at) <= PSI_FRESHNESS_WINDOW
            {
                fresh_programs.push((prog_num, pmt_pid, pmt.clone()));
            }
        }

        let all_pat_sections_fresh = (0..=self.pat_last_section).all(|sec_num| {
            self.pat_sections.get(&sec_num).is_some_and(|(seen_at, _)| {
                ref_now.saturating_duration_since(*seen_at) <= PSI_FRESHNESS_WINDOW
            })
        });

        let psi_complete = all_pat_sections_fresh
            && !advertised.is_empty()
            && fresh_programs.len() == advertised.len()
            && fresh_programs
                .iter()
                .all(|(_, _, pmt)| !pmt.streams.is_empty());

        (fresh_programs, psi_complete)
    }

    fn process_elementary_streams(
        &mut self,
        pid: u16,
        payload_unit_start: bool,
        cc: u8,
        pkt_hash: u64,
        payload: &[u8],
        analysis_mode: Option<AnalysisMode>,
    ) {
        // Ensure elementary stream is tracked (discovering from active PMTs on PUSI)
        if !self.stats_manager.contains_pid(pid) {
            if !payload_unit_start {
                return;
            }
            let stream_type = self
                .pmt_fresh_map
                .values()
                .flat_map(|(_, p)| p.streams.iter())
                .find(|s| s.elementary_pid == pid)
                .map(|s| s.stream_type);
            let Some(st) = stream_type else {
                return;
            };
            self.stats_manager.add_stream(pid, st);
        }

        // R24-P2-02 + R25-P2-03 + R26-P2-01: Skip legal byte-identical single TS duplicate packets
        // consistently across MUX, TR-101, AND live MUX->TR-101 promotions (Stop/Start clears
        // `last_payload_hash` above, and TR-101 syncs `dup_used = true` on its own legal duplicate
        // so illegal 2nd duplicates still invalidate PES assembly; fresh PUSI after `clear_codec`
        // still reclassifies immediately).
        if let Some(stats) = self.stats_manager.get_mut(pid)
            && !(payload_unit_start && stats.codec.is_none())
            && stats.last_payload_cc == Some(cc)
            && stats.last_payload_hash == Some(pkt_hash)
            && !stats.dup_used
        {
            stats.dup_used = true;
            return;
        }

        self.stats_manager.update_bytes(pid, TS_PACKET_SIZE);

        // R22-P2-12: Assemble PES headers across TS packet boundaries (bounded to <=264 bytes)
        // so split video PTS headers are never skipped and audio/video codec discovery only
        // consumes true post-PES-header elementary stream bytes (never PES stuffing).
        let (completed_pes_hdr, es_start_offset, is_raw_es): (Option<Vec<u8>>, usize, bool) = {
            let Some(stats) = self.stats_manager.get_mut(pid) else {
                return;
            };
            let prev_cc = stats.last_payload_cc;
            stats.last_payload_cc = Some(cc);
            stats.last_payload_hash = Some(pkt_hash);
            stats.dup_used = false;
            if !payload_unit_start {
                let continuous = prev_cc.is_some_and(|prev| ((prev + 1) & 0x0F) == cc);
                if !continuous {
                    // R23-P2-03 + R24-P2-03: Invalidate incomplete or interrupted PES assembly on CC loss.
                    stats.pes_hdr_buf.clear();
                    stats.pes_hdr_complete = false;
                    stats.video_es_buf.clear();
                    stats.latm_skip_bytes = 0;
                }
            }
            if payload_unit_start {
                stats.pes_hdr_buf.clear();
                stats.pes_hdr_complete = false;
                stats.video_es_buf.clear();
                stats.video_pes_sps_parsed = false;
                stats.latm_skip_bytes = 0;

                // Non-PES raw payload (does not begin with PES start-code prefix `00 00 01`)
                let maybe_pes = (payload.len() >= 3 && payload.starts_with(&[0x00, 0x00, 0x01]))
                    || (payload.len() == 2 && payload == [0x00, 0x00])
                    || (payload.len() == 1 && payload[0] == 0x00);
                if !maybe_pes {
                    stats.pes_hdr_complete = true;
                    (None, 0, true)
                } else if payload.len() >= 9 {
                    let hdr_len = 9 + payload[8] as usize;
                    if payload.len() >= hdr_len {
                        stats.pes_hdr_complete = true;
                        (Some(payload[..hdr_len].to_vec()), hdr_len, false)
                    } else {
                        stats.pes_hdr_buf.extend_from_slice(payload);
                        (None, payload.len(), false)
                    }
                } else {
                    stats.pes_hdr_buf.extend_from_slice(payload);
                    (None, payload.len(), false)
                }
            } else if !stats.pes_hdr_complete && !stats.pes_hdr_buf.is_empty() {
                // Continuation packet completing a split PES header
                let mut consumed = 0usize;
                if stats.pes_hdr_buf.len() < 9 {
                    let need = 9 - stats.pes_hdr_buf.len();
                    let take = payload.len().min(need);
                    stats.pes_hdr_buf.extend_from_slice(&payload[..take]);
                    consumed += take;
                }
                if stats.pes_hdr_buf.len() >= 9 {
                    if !stats.pes_hdr_buf.starts_with(&[0x00, 0x00, 0x01]) {
                        stats.pes_hdr_complete = true;
                        stats.pes_hdr_buf.clear();
                        (None, 0, true)
                    } else {
                        let hdr_len = 9 + stats.pes_hdr_buf[8] as usize;
                        if stats.pes_hdr_buf.len() < hdr_len {
                            let need = hdr_len - stats.pes_hdr_buf.len();
                            let rem = &payload[consumed..];
                            let take = rem.len().min(need);
                            stats.pes_hdr_buf.extend_from_slice(&rem[..take]);
                            consumed += take;
                        }
                        if stats.pes_hdr_buf.len() >= hdr_len {
                            stats.pes_hdr_complete = true;
                            let hdr = stats.pes_hdr_buf[..hdr_len].to_vec();
                            stats.pes_hdr_buf.clear();
                            (Some(hdr), consumed, false)
                        } else {
                            (None, payload.len(), false)
                        }
                    }
                } else {
                    (None, payload.len(), false)
                }
            } else if stats.pes_hdr_complete {
                (None, 0, false)
            } else {
                // Incomplete PES header was invalidated by TEI / CC loss / discontinuity;
                // wait for the next payload_unit_start to resynchronize (R23-P2-03).
                (None, payload.len(), false)
            }
        };

        let es_chunk = if es_start_offset <= payload.len() {
            &payload[es_start_offset..]
        } else {
            &[]
        };
        self.parse_codec_info(pid, es_chunk, is_raw_es);
        if let Some(ref pes_hdr) = completed_pes_hdr {
            self.calculate_fps_from_pts(pid, pes_hdr, analysis_mode);
        }
    }

    fn parse_codec_info(&mut self, pid: u16, es_chunk: &[u8], _is_raw_es: bool) {
        const MAX_VIDEO_SPS_WINDOW_BYTES: usize = 512;
        const AUDIO_HEADER_TAIL_BYTES: usize = 16;
        fn find_video_header_start(stream_type: u8, buf: &[u8]) -> Option<usize> {
            let mut i = 0;
            while i + 3 < buf.len() {
                if buf[i] == 0x00 && buf[i + 1] == 0x00 && buf[i + 2] == 0x01 {
                    let b = buf[i + 3];
                    let is_hdr = match stream_type {
                        0x01 | 0x02 => b == 0xB3,
                        0x1B => (b & 0x1F) == 7,
                        0x24 => ((b >> 1) & 0x3F) == 33,
                        _ => false,
                    };
                    if is_hdr {
                        return Some(i);
                    }
                }
                i += 1;
            }
            None
        }

        let Some(stream_type) = self.stats_manager.get(pid).map(|s| s.stream_type) else {
            return;
        };
        let is_video_stream = matches!(stream_type, 0x01 | 0x02 | 0x1B | 0x24);

        // R18-P2-08 + R19-P2-11 + R20-P2-16: Scan across the full video PES using a bounded
        // 512-byte start-code-aware tail buffer so SPS / sequence headers following arbitrarily
        // large SEI payloads OR split across TS packet boundaries always refresh dimensions.
        if is_video_stream {
            if es_chunk.is_empty() {
                return;
            }
            let parsed_video = if let Some(stats) = self.stats_manager.get_mut(pid) {
                if !stats.video_pes_sps_parsed {
                    stats.video_es_buf.extend_from_slice(es_chunk);
                }
                if !stats.video_pes_sps_parsed && !stats.video_es_buf.is_empty() {
                    if stats.video_es_buf.len() >= 5
                        && let Some(mut vinfo) =
                            parse_video_codec(stream_type, &stats.video_es_buf)
                    {
                        if vinfo.fps == 0.0
                            && let Some(CodecInfo::Video(ref prev)) = stats.codec
                            && prev.fps > 0.0
                        {
                            vinfo.fps = prev.fps;
                        }
                        stats.video_pes_sps_parsed = true;
                        stats.video_es_buf.clear();
                        Some(vinfo)
                    } else {
                        if stats.video_es_buf.len() > MAX_VIDEO_SPS_WINDOW_BYTES {
                            let excess = stats.video_es_buf.len() - MAX_VIDEO_SPS_WINDOW_BYTES;
                            stats.video_es_buf.drain(..excess);
                        }
                        if let Some(pos) = find_video_header_start(stream_type, &stats.video_es_buf)
                        {
                            if pos > 0 {
                                stats.video_es_buf.drain(..pos);
                            }
                        } else if stats.video_es_buf.len() > 4 {
                            let drain_len = stats.video_es_buf.len() - 4;
                            stats.video_es_buf.drain(..drain_len);
                        }
                        None
                    }
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(vinfo) = parsed_video {
                self.stats_manager.set_codec(pid, CodecInfo::Video(vinfo));
            }
            return;
        }

        // Resolve effective audio parser stream_type (including DVB 0x06 descriptors, R18-P2-09)
        let effective_audio_type = match stream_type {
            0x03 | 0x04 | 0x0F | 0x11 | 0x81 => Some(stream_type),
            0x06 => {
                let tags: Vec<u8> = self
                    .pmt_fresh_map
                    .values()
                    .flat_map(|(_, p)| p.streams.iter())
                    .find(|s| s.elementary_pid == pid)
                    .map(|s| s.descriptor_tags.clone())
                    .unwrap_or_default();
                if tags.contains(&0x6A) {
                    if self.stats_manager.get(pid).is_some_and(|s| s.codec.is_none()) {
                        self.stats_manager.set_codec(
                            pid,
                            CodecInfo::Audio(crate::types::AudioInfo {
                                codec: "AC-3".to_string(),
                                profile: None,
                                sample_rate: None,
                                channels: None,
                            }),
                        );
                    }
                    Some(0x81)
                } else {
                    if self.stats_manager.get(pid).is_some_and(|s| s.codec.is_none()) {
                        if tags.contains(&0x7A) {
                            self.stats_manager.set_codec(
                                pid,
                                CodecInfo::Audio(crate::types::AudioInfo {
                                    codec: "E-AC-3".to_string(),
                                    profile: None,
                                    sample_rate: None,
                                    channels: None,
                                }),
                            );
                        } else if tags.contains(&0x56) && !tags.contains(&0x59) {
                            self.stats_manager.set_codec(
                                pid,
                                CodecInfo::Subtitle(SubtitleInfo {
                                    codec: "DVB Teletext".to_string(),
                                }),
                            );
                        } else {
                            self.stats_manager.set_codec(
                                pid,
                                CodecInfo::Subtitle(SubtitleInfo {
                                    codec: "DVB Subtitle".to_string(),
                                }),
                            );
                        }
                    }
                    None
                }
            }
            _ => None,
        };

        // R20-P2-17 + R21-P2-15 + R22-P2-12 + R22-P2-16 + R22-P2-17 + R23-P2-04:
        // Bounded rolling header-search window (retaining <=16 trailing overlap bytes between
        // TS packets) so exact-boundary, split-packet, AND non-frame-aligned headers at arbitrary
        // PES offsets (e.g. >=32 bytes into the ES) all discover & refresh in O(1) memory.
        if let Some(audio_st) = effective_audio_type {
            if es_chunk.is_empty() {
                return;
            }
            let min_hdr_len = match audio_st {
                0x03 | 0x04 => 4,
                0x11 => 5,
                0x0F => 7,
                0x81 => 8,
                _ => 4,
            };
            let parsed_audio = if let Some(stats) = self.stats_manager.get_mut(pid) {
                if !stats.video_pes_sps_parsed {
                    let effective_chunk = if audio_st == 0x11 && stats.latm_skip_bytes > 0 {
                        let skip = stats.latm_skip_bytes.min(es_chunk.len());
                        stats.latm_skip_bytes -= skip;
                        &es_chunk[skip..]
                    } else {
                        es_chunk
                    };
                    if effective_chunk.is_empty() {
                        None
                    } else {
                        stats.video_es_buf.extend_from_slice(effective_chunk);
                        let mut result = None;
                        let mut latm_advance = LatmAdvance::Unaligned;
                        if stats.video_es_buf.len() >= min_hdr_len {
                            let parsed = if audio_st == 0x11 {
                                let (a, adv) = parse_aac_latm_with_skip(&stats.video_es_buf);
                                latm_advance = adv;
                                a
                            } else {
                                parse_audio_codec(audio_st, &stats.video_es_buf)
                            };
                            if let Some(audio) = parsed {
                                if audio.sample_rate.is_some_and(|sr| sr > 0) {
                                    stats.video_pes_sps_parsed = true;
                                    stats.video_es_buf.clear();
                                    stats.latm_skip_bytes = 0;
                                    result = Some(audio);
                                } else if stats.codec.is_none() {
                                    result = Some(audio);
                                }
                            }
                        }
                        if !stats.video_pes_sps_parsed {
                            match latm_advance {
                                LatmAdvance::SkipBytes(rem) => {
                                    stats.latm_skip_bytes = rem;
                                    stats.video_es_buf.clear();
                                }
                                LatmAdvance::TrimTo(offset) => {
                                    stats.video_es_buf.drain(..offset);
                                }
                                LatmAdvance::Unaligned => {
                                    if stats.video_es_buf.len() > AUDIO_HEADER_TAIL_BYTES {
                                        let drain_len =
                                            stats.video_es_buf.len() - AUDIO_HEADER_TAIL_BYTES;
                                        stats.video_es_buf.drain(..drain_len);
                                    }
                                }
                            }
                        }
                        result
                    }
                } else {
                    None
                }
            } else {
                None
            };
            if let Some(audio) = parsed_audio {
                self.stats_manager.set_codec(pid, CodecInfo::Audio(audio));
            }
        }
    }

    fn calculate_fps_from_pts(&mut self, pid: u16, pes_hdr: &[u8], analysis_mode: Option<AnalysisMode>) {
        // R14-P2-07 + R22-P2-12: Operates on the reassembled PES header (supporting headers
        // split across TS packets) requiring complete 14-byte PTS or 19-byte PTS+DTS fields.
        if pes_hdr.len() < 14 || !pes_hdr.starts_with(&[0x00, 0x00, 0x01]) {
            return;
        }
        // ISO/IEC 13818-1 §2.4.3.7: optional PES header fixed '10' bits
        if (pes_hdr[6] & 0xC0) != 0x80 {
            return;
        }

        let stream_id = pes_hdr[3];
        if stream_id & 0xF0 != 0xE0 { // Not video stream
            return;
        }

        let pts_dts_flags = (pes_hdr[7] & 0xC0) >> 6;
        let pes_hdr_data_len = pes_hdr[8] as usize;
        let (expected_pts_prefix, dts_opt) = match pts_dts_flags {
            0b10 => {
                if pes_hdr_data_len < 5 {
                    return;
                }
                (0x21u8, None)
            }
            0b11 => {
                if pes_hdr_data_len < 10 || pes_hdr.len() < 19 {
                    return;
                }
                let d = &pes_hdr[14..19];
                // ISO/IEC 13818-1 Table 2-17: DTS prefix '0001' + marker bits (R23-P2-03)
                if (d[0] & 0xF1) != 0x11 || (d[2] & 0x01) != 0x01 || (d[4] & 0x01) != 0x01 {
                    return;
                }
                let dts: u64 = ((d[0] as u64 & 0x0E) << 29)
                    | ((d[1] as u64) << 22)
                    | (((d[2] as u64 & 0xFE) >> 1) << 15)
                    | ((d[3] as u64) << 7)
                    | ((d[4] as u64) >> 1);
                (0x31u8, Some(dts))
            }
            _ => return, // 0b00 = no PTS, 0b01 = forbidden per ISO/IEC 13818-1
        };

        let p = &pes_hdr[9..14];
        // ISO/IEC 13818-1 Table 2-17: PTS prefix ('0010' or '0011') + marker bits (R23-P2-03)
        if (p[0] & 0xF1) != expected_pts_prefix || (p[2] & 0x01) != 0x01 || (p[4] & 0x01) != 0x01 {
            return;
        }
        let pts: u64 = ((p[0] as u64 & 0x0E) << 29)
            | ((p[1] as u64) << 22)
            | (((p[2] as u64 & 0xFE) >> 1) << 15)
            | ((p[3] as u64) << 7)
            | ((p[4] as u64) >> 1);

        if let Some(stats) = self.stats_manager.get_mut(pid) {
            // Store PTS sample for FPS calculation
            stats.pts_samples.push(pts);

            // Keep only recent samples (last 10 frames)
            if stats.pts_samples.len() > 10 {
                stats.pts_samples.remove(0);
            }

            if let Some(CodecInfo::Video(ref mut vinfo)) = stats.codec {
                // Calculate FPS from multiple PTS samples if we have enough
                if stats.pts_samples.len() >= 3 {
                    // Calculate deltas efficiently without unnecessary clones
                    let mut deltas: Vec<u64> = {
                        let mut sorted_indices: Vec<usize> = (0..stats.pts_samples.len()).collect();
                        sorted_indices.sort_unstable_by_key(|&i| stats.pts_samples[i]);

                        sorted_indices.windows(2)
                            .filter_map(|window| {
                                let delta = stats.pts_samples[window[1]].saturating_sub(stats.pts_samples[window[0]]);
                                if delta > 0 && delta < MAX_PTS_DELTA_TICKS { // Sanity check: delta should be less than 1 second
                                    Some(delta)
                                } else {
                                    None
                                }
                            })
                            .collect()
                    };

                    if !deltas.is_empty() {
                        // Use median delta to avoid outliers from B-frames
                        deltas.sort_unstable();
                        let median_delta = deltas[deltas.len() / 2];
                        let fps_est = 90000.0 / median_delta as f32;

                        // Only update FPS if:
                        // 1. We don't have FPS from SPS (fps == 0.0), OR
                        // 2. The FPS from SPS seems wrong (too different from PTS calculation)
                        if vinfo.fps == 0.0 || (vinfo.fps - fps_est).abs() > 2.0 {
                            vinfo.fps = round_to_common_fps(fps_est);
                        }
                    }
                }
            }
            // Check for PTS errors (Priority 2)
            if let Some(ref mut tr101) = self.tr101 {
                tr101.check_pts_error(
                    pid,
                    pts,
                    dts_opt,
                    analysis_mode.unwrap_or(AnalysisMode::None),
                );
            }

            stats.last_pts = Some(pts);
        }
    }

    /// Clean up old/inactive streams
    pub fn cleanup_old_streams(&mut self, timeout_secs: u64) {
        self.stats_manager.cleanup_old_streams(std::time::Duration::from_secs(timeout_secs));
    }

    /// Get TR-101 metrics reference
    pub fn get_tr101_metrics(&self) -> Tr101Metrics {
        self.tr101.as_ref().cloned().unwrap_or_default()
    }
}

/// Round estimated FPS to common frame rates for better accuracy
/// Also handles interlaced video detection (field rate -> frame rate)
fn round_to_common_fps(fps_est: f32) -> f32 {
    let frame_rates = [
        23.976, 24.0, 25.0, 29.97, 30.0, 48.0, 50.0, 60.0, 120.0
    ];
    let field_rates = [
        47.952, 48.0, 50.0, 59.94, 60.0, 96.0, 100.0, 120.0, 240.0
    ];

    // First, check if it matches common frame rates directly
    for &rate in &frame_rates {
        if (fps_est - rate).abs() < 0.5 {
            return rate;
        }
    }

    // Check if it matches common field rates (interlaced video)
    // If so, divide by 2 to get frame rate
    for &field_rate in &field_rates {
        if (fps_est - field_rate).abs() < 0.5 {
            let frame_rate = field_rate / 2.0;
            // Verify it's a sensible frame rate
            for &rate in &frame_rates {
                if (frame_rate - rate).abs() < 0.1 {
                    return rate;
                }
            }
            return (frame_rate * 100.0).round() / 100.0;
        }
    }

    // Round to 2 decimal places if no common rate found
    (fps_est * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::psi::section::SectionReader;
    use crate::report::Reporter;
    use crc::{CRC_32_MPEG_2, Crc};

    const CRC_MPEG: Crc<u32> = Crc::<u32>::new(&CRC_32_MPEG_2);

    fn make_pat_section(
        ts_id: u16,
        version: u8,
        sec_num: u8,
        last_sec: u8,
        entries: &[(u16, u16)],
    ) -> Vec<u8> {
        let sec_len = 5 + entries.len() * 4 + 4;
        let mut sec = Vec::with_capacity(3 + sec_len);
        sec.push(0x00);
        sec.push(0xB0 | ((sec_len >> 8) as u8 & 0x0F));
        sec.push((sec_len & 0xFF) as u8);
        sec.extend_from_slice(&ts_id.to_be_bytes());
        sec.push(0xC1 | ((version & 0x1F) << 1));
        sec.push(sec_num);
        sec.push(last_sec);
        for &(prog, pid) in entries {
            sec.extend_from_slice(&prog.to_be_bytes());
            sec.push(0xE0 | ((pid >> 8) as u8 & 0x1F));
            sec.push((pid & 0xFF) as u8);
        }
        let crc = CRC_MPEG.checksum(&sec);
        sec.extend_from_slice(&crc.to_be_bytes());
        sec
    }

    fn make_pmt_section(
        program_number: u16,
        version: u8,
        pcr_pid: u16,
        streams: &[(u8, u16)],
    ) -> Vec<u8> {
        let sec_len = 5 + 4 + streams.len() * 5 + 4;
        let mut sec = Vec::with_capacity(3 + sec_len);
        sec.push(0x02);
        sec.push(0xB0 | ((sec_len >> 8) as u8 & 0x0F));
        sec.push((sec_len & 0xFF) as u8);
        sec.extend_from_slice(&program_number.to_be_bytes());
        sec.push(0xC1 | ((version & 0x1F) << 1));
        sec.push(0x00);
        sec.push(0x00);
        sec.push(0xE0 | ((pcr_pid >> 8) as u8 & 0x1F));
        sec.push((pcr_pid & 0xFF) as u8);
        sec.push(0xF0);
        sec.push(0x00);
        for &(stype, pid) in streams {
            sec.push(stype);
            sec.push(0xE0 | ((pid >> 8) as u8 & 0x1F));
            sec.push((pid & 0xFF) as u8);
            sec.push(0xF0);
            sec.push(0x00);
        }
        let crc = CRC_MPEG.checksum(&sec);
        sec.extend_from_slice(&crc.to_be_bytes());
        sec
    }

    fn wrap_psi_packet(pid: u16, cc: u8, sections: &[&[u8]]) -> [u8; 188] {
        let mut pkt = [0xFFu8; 188];
        pkt[0] = 0x47;
        pkt[1] = 0x40 | ((pid >> 8) as u8 & 0x1F);
        pkt[2] = (pid & 0xFF) as u8;
        pkt[3] = 0x10 | (cc & 0x0F);
        pkt[4] = 0x00; // pointer_field
        let mut off = 5usize;
        for sec in sections {
            pkt[off..off + sec.len()].copy_from_slice(sec);
            off += sec.len();
        }
        pkt
    }

    #[test]
    fn test_ts_coverage_rejects_sync_garbage_remainder_afc0_and_bad_adlen() {
        let mut proc = PacketProcessor::new(true);
        let mode = Some(AnalysisMode::Tr101Priority12);

        // 1. 6 consecutive non-0x47 packets + 50-byte trailing remainder
        let mut garbage = vec![0xAAu8; 188 * 6 + 50];
        proc.process_buffer(&garbage, mode);
        assert_eq!(proc.packets_analyzed, 0);
        assert_eq!(proc.invalid_packets, 7);
        assert!(proc.last_valid_ts_timestamp().is_none());
        let tr = proc.get_tr101_metrics();
        assert_eq!(tr.sync_byte_errors, 7);
        assert!(tr.ts_sync_loss > 0, "6+ consecutive bad sync bytes must trigger ts_sync_loss");

        // 2. Reserved AFC == 0, short AFC == 2, out-of-bounds AFC == 3
        garbage.clear();
        let mut afc0 = [0xFFu8; 188];
        afc0[0] = 0x47;
        afc0[3] = 0x00;
        let mut short_afc2 = [0xFFu8; 188];
        short_afc2[0] = 0x47;
        short_afc2[3] = 0x20;
        short_afc2[4] = 10; // must be 183
        let mut bad_afc3 = [0xFFu8; 188];
        bad_afc3[0] = 0x47;
        bad_afc3[3] = 0x30;
        bad_afc3[4] = 183; // leaves 0 payload bytes (max is 182)
        proc.process_buffer(&afc0, mode);
        proc.process_buffer(&short_afc2, mode);
        proc.process_buffer(&bad_afc3, mode);

        assert_eq!(proc.packets_analyzed, 0);
        assert_eq!(proc.invalid_packets, 10);
        assert_eq!(proc.get_tr101_metrics().transport_error_indicator, 3);
        assert!(proc.last_valid_ts_timestamp().is_none());

        // 3. Valid AFC == 1 and valid AFC == 2 (ad_len == 183)
        let mut ok_afc1 = [0xFFu8; 188];
        ok_afc1[0] = 0x47;
        ok_afc1[1] = 0x1F;
        ok_afc1[2] = 0xFF;
        ok_afc1[3] = 0x10;
        let mut ok_afc2 = [0xFFu8; 188];
        ok_afc2[0] = 0x47;
        ok_afc2[1] = 0x1F;
        ok_afc2[2] = 0xFF;
        ok_afc2[3] = 0x20;
        ok_afc2[4] = 183;
        proc.process_buffer(&ok_afc1, mode);
        proc.process_buffer(&ok_afc2, mode);

        assert_eq!(proc.packets_analyzed, 2);
        assert_eq!(proc.invalid_packets, 10);
        assert!(proc.last_valid_ts_timestamp().is_some());
    }

    #[test]
    fn test_section_and_pmt_bounds_and_tr101_crc_counters() {
        // SectionReader rejects section_syntax_indicator == 0 and sec_len < 9 without panic
        let short_syntax0 = [0x00, 0x00, 0x00, 0x09, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert!(SectionReader::new(&short_syntax0).is_err());

        let sec_len_6 = [0x00, 0x00, 0xB0, 0x06, 0, 1, 0xC1, 0, 0, 0, 0, 0, 0];
        assert!(SectionReader::new(&sec_len_6).is_err());

        // parse_pmt rejects malformed ES descriptor lengths and short bodies without panicking
        let mut short_pmt = vec![0x02, 0xB0, 0x0B, 0x00, 0x01, 0xC1, 0x00, 0x00, 0xE1, 0x00]; // body len 2 < 4
        let crc = CRC_MPEG.checksum(&short_pmt);
        short_pmt.extend_from_slice(&crc.to_be_bytes());
        let mut with_ptr = vec![0x00];
        with_ptr.extend_from_slice(&short_pmt);
        assert!(parse_pmt(&with_ptr).is_err());

        // Corrupt PAT and PMT CRC must actually increment TR-101 CRC counters
        let mut proc = PacketProcessor::new(true);
        let mode = Some(AnalysisMode::Tr101Priority12);

        let pat_ok = make_pat_section(1, 0, 0, 0, &[(1, 0x1000)]);
        let mut pat_bad = pat_ok.clone();
        *pat_bad.last_mut().unwrap() ^= 0xFF;
        proc.process_buffer(&wrap_psi_packet(0x0000, 0, &[&pat_bad]), mode);
        assert_eq!(proc.get_tr101_metrics().pat_crc_errors, 1);

        // Install valid PAT then send corrupt PMT
        proc.process_buffer(&wrap_psi_packet(0x0000, 1, &[&pat_ok]), mode);
        let mut pmt_bad = make_pmt_section(1, 0, 0x0100, &[(0x1B, 0x0100)]);
        *pmt_bad.last_mut().unwrap() ^= 0xFF;
        proc.process_buffer(&wrap_psi_packet(0x1000, 0, &[&pmt_bad]), mode);
        assert_eq!(proc.get_tr101_metrics().pmt_crc_errors, 1);
    }

    #[test]
    fn test_assembler_midstream_join_and_split_header_continuation() {
        let mut asm = SectionAssembler::new();

        // Mid-stream join with pointer > 0 must NOT emit bogus section from orphan tail bytes
        let pat = make_pat_section(1, 0, 0, 0, &[(1, 0x1000)]);
        let mut p1 = vec![0x05, 0x00, 0xB0, 0x02, 0xAA, 0xBB]; // 5 bytes orphan tail
        p1.extend_from_slice(&pat);
        p1.resize(184, 0xFF);
        let out = asm.push(&p1, true);
        assert_eq!(out.len(), 1);
        assert!(parse_pat(&out[0]).is_ok());

        // Split header: section starts in the LAST 2 bytes of a PUSI=1 packet (buf.len() < 3)
        let mut split1 = vec![0x00]; // pointer = 0
        let first_sec = make_pat_section(2, 0, 0, 1, &[(1, 0x1000)]);
        let second_sec = make_pat_section(2, 0, 1, 1, &[(2, 0x0200)]);
        split1.extend_from_slice(&first_sec);
        // Place only first 2 bytes of second_sec at the tail of packet 1
        split1.extend_from_slice(&second_sec[..2]);
        let res1 = asm.push(&split1, true);
        assert_eq!(res1.len(), 1);
        assert_eq!(parse_pat(&res1[0]).unwrap().section_number, 0);

        // Continuation packet carries remaining bytes of second_sec + 0xFF stuffing
        let mut split2 = Vec::from(&second_sec[2..]);
        split2.resize(184, 0xFF);
        let res2 = asm.push(&split2, false);
        assert_eq!(res2.len(), 1);
        let parsed2 = parse_pat(&res2[0]).unwrap();
        assert_eq!(parsed2.section_number, 1);
        assert_eq!(parsed2.programs[0].program_number, 2);
    }

    #[test]
    fn test_packed_pat_wrong_pmt_program_freshness_and_transport_switch() {
        let mut proc = PacketProcessor::new(true);
        let mode = Some(AnalysisMode::Tr101Priority12);
        let t0 = Instant::now();

        let sec0 = make_pat_section(1, 0, 0, 1, &[(0, 0x0010), (1, 0x1000)]);
        let sec1 = make_pat_section(1, 0, 1, 1, &[(2, 0x0200)]);
        let packed_pat = wrap_psi_packet(0x0000, 0, &[&sec0, &sec1]);
        let pmt1 = wrap_psi_packet(0x1000, 0, &[&make_pmt_section(1, 0, 0x0100, &[(0x1B, 0x0100)])]);
        let pmt2_wrong = wrap_psi_packet(0x0200, 0, &[&make_pmt_section(1, 0, 0x0100, &[(0x1B, 0x0100)])]);
        let pmt2_real = wrap_psi_packet(0x0200, 1, &[&make_pmt_section(2, 0, 0x0201, &[(0x1B, 0x0201)])]);

        // 1. Packed 2-section PAT without PMTs -> psi_complete == false
        proc.process_buffer_at(&packed_pat, mode, t0);
        let r0 = Reporter::create_report(&proc, proc.get_tr101_metrics(), mode);
        assert!(r0.programs.is_empty());
        assert!(!r0.psi_complete);

        // 2. Program 1 PMT + WRONG program_number=1 PMT on PID 0x0200 -> rejected!
        proc.process_buffer_at(&pmt1, mode, t0);
        proc.process_buffer_at(&pmt2_wrong, mode, t0);
        let r_wrong = Reporter::create_report(&proc, proc.get_tr101_metrics(), mode);
        assert_eq!(r_wrong.programs.len(), 1);
        assert_eq!(r_wrong.programs[0].program_number, 1);
        assert!(!r_wrong.psi_complete);

        // 3. Valid Program 2 PMT on PID 0x0200 -> complete!
        proc.process_buffer_at(&pmt2_real, mode, t0);
        let r_ok = Reporter::create_report(&proc, proc.get_tr101_metrics(), mode);
        assert!(r_ok.psi_complete);
        let progs: Vec<u16> = r_ok.programs.iter().map(|p| p.program_number).collect();
        assert_eq!(progs, vec![1, 2]);

        // 4. Advance 3s refreshing PAT + PMT 1 only (PMT 2 stops) -> expires!
        let t1 = t0 + Duration::from_secs(3);
        proc.process_buffer_at(&packed_pat, mode, t1);
        proc.process_buffer_at(&pmt1, mode, t1);
        let r_stale_pmt = Reporter::create_report(&proc, proc.get_tr101_metrics(), mode);
        assert!(!r_stale_pmt.psi_complete);
        assert_eq!(r_stale_pmt.programs.len(), 1);
        assert_eq!(r_stale_pmt.programs[0].program_number, 1);

        // 5. Advance 3s refreshing PAT section 0 + BOTH PMTs (PAT section 1 stops) -> expires
        //    BOTH psi_complete AND published programs (R13-P2-03)!
        let pat_sec0_only = wrap_psi_packet(0x0000, 2, &[&sec0]);
        let t2 = t1 + Duration::from_secs(3);
        proc.process_buffer_at(&pat_sec0_only, mode, t2);
        proc.process_buffer_at(&pmt1, mode, t2);
        proc.process_buffer_at(&pmt2_real, mode, t2);
        let r_stale_pat = Reporter::create_report_at(&proc, proc.get_tr101_metrics(), mode, t2);
        assert!(!r_stale_pat.psi_complete);
        let stale_pat_progs: Vec<u16> = r_stale_pat.programs.iter().map(|p| p.program_number).collect();
        assert_eq!(
            stale_pat_progs,
            vec![1],
            "Program 2 from expired PAT section 1 must NOT remain in published programs"
        );

        // 5b. Complete silence (>2s past last packet) must expire ALL published programs too!
        let r_silent = Reporter::create_report_at(
            &proc,
            proc.get_tr101_metrics(),
            mode,
            t2 + Duration::from_secs(3),
        );
        assert!(!r_silent.psi_complete);
        assert!(
            r_silent.programs.is_empty(),
            "Sustained silence must expire published programs"
        );

        // 6. Switch to Transport B (ts_id=8, SAME version=0, last_section=0, only Program 3)
        let pat_b = wrap_psi_packet(0x0000, 3, &[&make_pat_section(8, 0, 0, 0, &[(3, 0x0300)])]);
        let pmt3 = wrap_psi_packet(0x0300, 0, &[&make_pmt_section(3, 0, 0x0100, &[(0x1B, 0x0100)])]);
        let t3 = t2 + Duration::from_secs(3);
        proc.process_buffer_at(&pat_b, mode, t3);
        proc.process_buffer_at(&pmt3, mode, t3);
        let r_b = Reporter::create_report_at(&proc, proc.get_tr101_metrics(), mode, t3);
        assert!(r_b.psi_complete);
        let progs_b: Vec<u16> = r_b.programs.iter().map(|p| p.program_number).collect();
        assert_eq!(progs_b, vec![3], "Phantom programs 1 & 2 must be pruned on transport switch");
        let pids_b: Vec<u16> = r_b.programs[0].streams.iter().map(|s| s.pid).collect();
        assert_eq!(pids_b, vec![0x0100]);

        // 7. Reused PAT & PMT version 0 with changed program/ES contents must reconcile immediately
        let pmt3_v0_updated = wrap_psi_packet(
            0x0300,
            1,
            &[&make_pmt_section(3, 0, 0x0150, &[(0x24, 0x0150)])],
        );
        proc.process_buffer_at(&pmt3_v0_updated, mode, t3);
        let r_b2 = Reporter::create_report_at(&proc, proc.get_tr101_metrics(), mode, t3);
        assert_eq!(r_b2.programs[0].streams.len(), 1);
        assert_eq!(r_b2.programs[0].streams[0].pid, 0x0150);
        assert_eq!(r_b2.programs[0].streams[0].stream_type, 0x24);
    }

    #[test]
    fn test_round13_oversized_pat_missing_pmt_timeout_cc_pts_sdt_other_and_schedule_eit() {
        // R13-P2-04: 254-program PAT (1028 bytes > 1024-byte ISO 13818-1 limit) must be rejected
        let entries_254: Vec<(u16, u16)> = (1..=254u16).map(|p| (p, 0x1000 + p)).collect();
        let big_pat = make_pat_section(1, 0, 0, 0, &entries_254);
        assert_eq!(big_pat.len(), 1028);
        let mut big_with_ptr = Vec::with_capacity(1 + big_pat.len());
        big_with_ptr.push(0x00);
        big_with_ptr.extend_from_slice(&big_pat);
        assert!(
            parse_pat(&big_with_ptr).is_err(),
            "PAT exceeding 1021-byte section_length must be rejected"
        );

        // R13-P2-05 + R14-P2-03: Refresh healthy PMT 1 every 200ms while sending ONLY future
        // (current_next=0) PMT sections for Program 2 -> pmt_timeout MUST be 1 (exclusively from Program 2)!
        let mut proc = PacketProcessor::new(true);
        let mode = Some(AnalysisMode::Tr101);
        let t0 = Instant::now();
        let pat_2_sec = make_pat_section(1, 0, 0, 0, &[(1, 0x1000), (2, 0x0200)]);
        let pmt_1_sec = make_pmt_section(1, 0, 0x0100, &[(0x1B, 0x0100)]);
        let mut pmt_2_future_sec = make_pmt_section(2, 0, 0x0201, &[(0x1B, 0x0201)]);
        pmt_2_future_sec[5] &= !0x01; // current_next_indicator = 0 (future)
        let len_wo_crc = pmt_2_future_sec.len() - 4;
        let new_crc = CRC_MPEG.checksum(&pmt_2_future_sec[..len_wo_crc]);
        pmt_2_future_sec[len_wo_crc..].copy_from_slice(&new_crc.to_be_bytes());

        let mut pat_cc = 0u8;
        let mut pmt1_cc = 0u8;
        let mut pmt2_cc = 0u8;
        for step in 0..=10u64 {
            let t = t0 + Duration::from_millis(step * 200);
            proc.process_buffer_at(&wrap_psi_packet(0x0000, pat_cc, &[&pat_2_sec]), mode, t);
            pat_cc = (pat_cc + 1) & 0x0F;
            proc.process_buffer_at(&wrap_psi_packet(0x1000, pmt1_cc, &[&pmt_1_sec]), mode, t);
            pmt1_cc = (pmt1_cc + 1) & 0x0F;
            proc.process_buffer_at(&wrap_psi_packet(0x0200, pmt2_cc, &[&pmt_2_future_sec]), mode, t);
            pmt2_cc = (pmt2_cc + 1) & 0x0F;
        }
        let t_timeout = t0 + Duration::from_secs(2);
        assert_eq!(
            proc.get_tr101_metrics().pmt_timeout,
            1,
            "Missing/future-only PMT 2 must trigger exactly 1 pmt_timeout while PMT 1 stays fresh"
        );
        assert_eq!(proc.get_tr101_metrics().pmt_crc_errors, 0);

        // R14-P2-04: Switching from MUX -> TR-101 must seed existing PAT indexes so missing PMT 2 times out
        let mut proc_switch = PacketProcessor::new(false);
        proc_switch.process_buffer_at(&wrap_psi_packet(0x0000, 0, &[&pat_2_sec]), Some(AnalysisMode::Mux), t0);
        proc_switch.process_buffer_at(&wrap_psi_packet(0x1000, 0, &[&pmt_1_sec]), Some(AnalysisMode::Mux), t0);
        proc_switch.set_analysis_mode(Some(AnalysisMode::Tr101Priority12));
        let mut sw_pat_cc = 1u8;
        let mut sw_pmt1_cc = 1u8;
        for step in 1..=10u64 {
            let t = t0 + Duration::from_millis(step * 200);
            proc_switch.process_buffer_at(&wrap_psi_packet(0x0000, sw_pat_cc, &[&pat_2_sec]), Some(AnalysisMode::Tr101Priority12), t);
            sw_pat_cc = (sw_pat_cc + 1) & 0x0F;
            proc_switch.process_buffer_at(&wrap_psi_packet(0x1000, sw_pmt1_cc, &[&pmt_1_sec]), Some(AnalysisMode::Tr101Priority12), t);
            sw_pmt1_cc = (sw_pmt1_cc + 1) & 0x0F;
        }
        assert_eq!(
            proc_switch.get_tr101_metrics().pmt_timeout,
            1,
            "Switching MUX -> TR-101 must retain missing PMT 2 timeout tracking"
        );

        // R13-P2-06 + R14-P2-05: Legal discontinuity & single identical duplicate OK;
        // third duplicate, illegal adaptation-only CC increment, and mismatched-PUSI pseudo-duplicate ERROR!
        let mut vid_p1 = [0xAAu8; 188];
        vid_p1[0] = 0x47;
        vid_p1[1] = 0x01;
        vid_p1[2] = 0x00;
        vid_p1[3] = 0x15; // AFC=1, CC=5
        proc.process_buffer_at(&vid_p1, mode, t_timeout);
        proc.process_buffer_at(&vid_p1, mode, t_timeout); // 1st identical duplicate: OK
        assert_eq!(proc.get_tr101_metrics().continuity_counter_errors, 0);

        // Illegal adaptation-only (AFC=2) incrementing CC 5 -> 6 without discontinuity: ERROR!
        let mut bad_afc2_cc = [0xFFu8; 188];
        bad_afc2_cc[0] = 0x47;
        bad_afc2_cc[1] = 0x01;
        bad_afc2_cc[2] = 0x00;
        bad_afc2_cc[3] = 0x26; // AFC=2, CC=6 (illegal increment!)
        bad_afc2_cc[4] = 183;
        bad_afc2_cc[5] = 0x00; // discontinuity = 0
        proc.process_buffer_at(&bad_afc2_cc, mode, t_timeout);
        assert_eq!(proc.get_tr101_metrics().continuity_counter_errors, 1);

        // Legal discontinuity reset (AFC=3, ad_len=1, discontinuity_indicator=1, CC=0)
        let mut vid_disc = [0xBBu8; 188];
        vid_disc[0] = 0x47;
        vid_disc[1] = 0x01;
        vid_disc[2] = 0x00;
        vid_disc[3] = 0x30; // AFC=3, CC=0
        vid_disc[4] = 1;
        vid_disc[5] = 0x80; // discontinuity_indicator = 1
        proc.process_buffer_at(&vid_disc, mode, t_timeout);
        assert_eq!(proc.get_tr101_metrics().continuity_counter_errors, 1);

        // Mismatched PUSI flag with identical payload & CC=1 must NOT be accepted as legal duplicate!
        let mut vid_c1 = [0xCCu8; 188];
        vid_c1[0] = 0x47;
        vid_c1[1] = 0x01; // PUSI=0
        vid_c1[2] = 0x00;
        vid_c1[3] = 0x11; // CC=1
        let mut vid_c1_pusi = vid_c1;
        vid_c1_pusi[1] = 0x41; // PUSI=1 (NOT byte-identical!)
        proc.process_buffer_at(&vid_c1, mode, t_timeout);
        proc.process_buffer_at(&vid_c1_pusi, mode, t_timeout);
        assert_eq!(
            proc.get_tr101_metrics().continuity_counter_errors,
            2,
            "Different PUSI flag must not pass as a legal duplicate packet"
        );

        // R13-P2-07 + R14-P2-06 + R14-P2-07: B-frame PTS reordering produces 0 errors;
        // exact 14-byte PTS-only PES header works; duplicate PTS & unsignaled >2s backward jump error!
        let encode_pts = |pts: u64| -> [u8; 5] {
            [
                0x21 | (((pts >> 29) as u8) & 0x0E),
                ((pts >> 22) & 0xFF) as u8,
                0x01 | (((pts >> 14) as u8) & 0xFE),
                ((pts >> 7) & 0xFF) as u8,
                0x01 | (((pts << 1) as u8) & 0xFE),
            ]
        };
        let make_video_pes_pkt = |cc: u8, pts: u64, exact_14: bool| -> [u8; 188] {
            let mut pkt = [0xFFu8; 188];
            pkt[0] = 0x47;
            pkt[1] = 0x41; // PUSI=1, PID 0x0100
            pkt[2] = 0x00;
            if exact_14 {
                pkt[3] = 0x30 | (cc & 0x0F); // AFC=3
                let ad_len = 188 - 5 - 14; // leaves exactly 14 payload bytes
                pkt[4] = ad_len as u8;
                pkt[5] = 0x00;
                let off = 5 + ad_len;
                pkt[off..off + 9].copy_from_slice(&[0x00, 0x00, 0x01, 0xE0, 0x00, 0x00, 0x80, 0x80, 0x05]);
                pkt[off + 9..off + 14].copy_from_slice(&encode_pts(pts));
            } else {
                pkt[3] = 0x10 | (cc & 0x0F);
                pkt[4..13].copy_from_slice(&[0x00, 0x00, 0x01, 0xE0, 0x00, 0x00, 0x80, 0x80, 0x05]);
                pkt[13..18].copy_from_slice(&encode_pts(pts));
            }
            pkt
        };
        proc.stats_manager.add_stream(0x0100, 0x1B);
        proc.stats_manager.set_codec(
            0x0100,
            CodecInfo::Video(crate::types::VideoInfo {
                codec: "H.264".to_string(),
                width: 1920,
                height: 1080,
                fps: 30.0,
                chroma: "4:2:0".to_string(),
                interlaced: false,
            }),
        );
        // Normal B-frame sequence: 90000 -> 100800 (P) -> 93600 (B, exact 14-byte PES!) -> 97200 (B)
        proc.process_buffer_at(&make_video_pes_pkt(2, 90_000, false), mode, t_timeout);
        proc.process_buffer_at(&make_video_pes_pkt(3, 100_800, false), mode, t_timeout);
        proc.process_buffer_at(&make_video_pes_pkt(4, 93_600, true), mode, t_timeout);
        assert_eq!(
            proc.stats_manager.get(0x0100).unwrap().last_pts,
            Some(93_600),
            "Exact 14-byte PTS-only PES header must be parsed"
        );
        let b_pkt = make_video_pes_pkt(5, 97_200, false);
        proc.process_buffer_at(&b_pkt, mode, t_timeout);
        // R15-P2-11: Legal byte-identical duplicate of the PES-start packet must produce 0 PTS errors!
        proc.process_buffer_at(&b_pkt, mode, t_timeout);
        assert_eq!(
            proc.get_tr101_metrics().pts_errors,
            0,
            "Normal B-frame reordering and legal byte-identical TS duplicate must NOT produce PTS errors"
        );
        // Consecutive duplicate PTS -> 1 error; unsignaled 5s backward jump -> 2nd error
        proc.process_buffer_at(&make_video_pes_pkt(6, 97_200, false), mode, t_timeout);
        assert_eq!(proc.get_tr101_metrics().pts_errors, 1);
        proc.process_buffer_at(&make_video_pes_pkt(7, 600_000, false), mode, t_timeout);
        proc.process_buffer_at(&make_video_pes_pkt(8, 100_000, false), mode, t_timeout);
        assert_eq!(proc.get_tr101_metrics().pts_errors, 2);

        // R14-P2-11: Explicit 500ms PCR gap with discontinuity_indicator=1 must NOT trigger PCR timing errors!
        // (Use a dedicated processor because `proc` above intentionally omitted PCR for 2s, R19-P2-06.)
        let make_pcr_pkt = |cc: u8, pcr_base_90k: u64, disc: bool| -> [u8; 188] {
            let mut pkt = [0xFFu8; 188];
            pkt[0] = 0x47;
            pkt[1] = 0x01; // PID 0x0100 (PCR PID of Program 1)
            pkt[2] = 0x00;
            pkt[3] = 0x20 | (cc & 0x0F); // AFC=2
            pkt[4] = 183;
            pkt[5] = 0x10 | if disc { 0x80 } else { 0x00 }; // PCR_flag | optional discontinuity
            pkt[6] = ((pcr_base_90k >> 25) & 0xFF) as u8;
            pkt[7] = ((pcr_base_90k >> 17) & 0xFF) as u8;
            pkt[8] = ((pcr_base_90k >> 9) & 0xFF) as u8;
            pkt[9] = ((pcr_base_90k >> 1) & 0xFF) as u8;
            pkt[10] = (((pcr_base_90k & 0x01) as u8) << 7) | 0x7E;
            pkt[11] = 0x00;
            pkt
        };
        let mut proc_pcr_disc = PacketProcessor::new(true);
        proc_pcr_disc.process_buffer_at(&wrap_psi_packet(0x0000, 0, &[&pat_2_sec]), mode, t0);
        proc_pcr_disc.process_buffer_at(&wrap_psi_packet(0x1000, 0, &[&pmt_1_sec]), mode, t0);
        proc_pcr_disc.process_buffer_at(&make_pcr_pkt(8, 90_000, false), mode, t0);
        // 500ms jump WITH discontinuity_indicator=1 -> must reset baseline without error!
        proc_pcr_disc.process_buffer_at(
            &make_pcr_pkt(8, 90_000 + 45_000, true),
            mode,
            t0 + Duration::from_millis(500),
        );
        assert_eq!(proc_pcr_disc.get_tr101_metrics().pcr_repetition_errors, 0);
        assert_eq!(proc_pcr_disc.get_tr101_metrics().pcr_accuracy_errors, 0);

        // R13-P2-08 + R14-P2-08 + R14-P2-09 + R14-P2-10: Pre-PAT SDT eviction, multi-section SDT,
        // SDT-other isolation, and BAT-only traffic NOT masking sdt_timeout!
        let make_sdt_sec = |table_id: u8, ts_id: u16, sec_num: u8, last_sec: u8, service_id: u16, name: &str| -> Vec<u8> {
            let mut desc = vec![0x48, (3 + name.len()) as u8, 0x01, 0x00, name.len() as u8];
            desc.extend_from_slice(name.as_bytes());
            let body_len = 3 + 5 + desc.len();
            let sec_len = 5 + body_len + 4;
            let mut sec = vec![
                table_id,
                0xF0 | ((sec_len >> 8) as u8 & 0x0F),
                (sec_len & 0xFF) as u8,
                (ts_id >> 8) as u8,
                (ts_id & 0xFF) as u8,
                0xC1,
                sec_num,
                last_sec,
                0x00,
                0x01,
                0xFF,
                (service_id >> 8) as u8,
                (service_id & 0xFF) as u8,
                0xFC,
                0x80 | ((desc.len() >> 8) as u8 & 0x0F),
                (desc.len() & 0xFF) as u8,
            ];
            sec.extend_from_slice(&desc);
            let crc = CRC_MPEG.checksum(&sec);
            sec.extend_from_slice(&crc.to_be_bytes());
            sec
        };
        let make_generic_sec = |table_id: u8| -> Vec<u8> {
            let sec_len = 5 + 4;
            let mut sec = vec![table_id, 0xF0, sec_len as u8, 0x00, 0x01, 0xC1, 0x00, 0x00];
            let crc = CRC_MPEG.checksum(&sec);
            sec.extend_from_slice(&crc.to_be_bytes());
            sec
        };

        // Pre-PAT SDT for ts_id=99 followed by first PAT for ts_id=1 must evict "Sports"!
        let mut proc_sdt = PacketProcessor::new(true);
        proc_sdt.process_buffer_at(
            &wrap_psi_packet(0x0011, 0, &[&make_sdt_sec(0x42, 99, 0, 0, 1, "Sports")]),
            mode,
            t0,
        );
        proc_sdt.process_buffer_at(&wrap_psi_packet(0x0000, 0, &[&pat_2_sec]), mode, t0);
        assert_eq!(
            proc_sdt.si_cache.get_service_name(1),
            None,
            "First PAT for ts_id=1 must evict pre-PAT SDT from ts_id=99"
        );

        // Multi-section SDT (sec 0 = Prog 1 "News", sec 1 = Prog 2 "Movies") preserves BOTH!
        proc_sdt.process_buffer_at(
            &wrap_psi_packet(0x0011, 1, &[&make_sdt_sec(0x42, 1, 0, 1, 1, "News")]),
            mode,
            t0,
        );
        proc_sdt.process_buffer_at(
            &wrap_psi_packet(0x0011, 2, &[&make_sdt_sec(0x42, 1, 1, 1, 2, "Movies")]),
            mode,
            t0,
        );
        // SDT-other (0x46) must NOT overwrite "News"
        proc_sdt.process_buffer_at(
            &wrap_psi_packet(0x0011, 3, &[&make_sdt_sec(0x46, 99, 0, 0, 1, "Wrong")]),
            mode,
            t0,
        );
        assert_eq!(proc_sdt.si_cache.get_service_name(1), Some("News"));
        assert_eq!(proc_sdt.si_cache.get_service_name(2), Some("Movies"));

        // BAT-only traffic on PID 0x0011 with NO SDT must STILL trigger sdt_timeout after grace+2s!
        let mut proc_bat = PacketProcessor::new(true);
        for step in 0..=10u64 {
            let t = t0 + Duration::from_millis(step * 500);
            proc_bat.process_buffer_at(
                &wrap_psi_packet(0x0011, (step as u8) & 0x0F, &[&make_generic_sec(0x4A)]),
                mode,
                t,
            );
            proc_bat.process_buffer_at(
                &wrap_psi_packet(0x0012, (step as u8) & 0x0F, &[&make_generic_sec(0x50)]),
                mode,
                t,
            );
        }
        assert_eq!(proc_bat.get_tr101_metrics().sdt_crc_errors, 0);
        assert_eq!(proc_bat.get_tr101_metrics().eit_crc_errors, 0);
        assert!(
            proc_bat.get_tr101_metrics().sdt_timeout >= 1,
            "BAT-only traffic on PID 0x0011 must NOT mask missing SDT timeout"
        );

        // R15-P2-08: Two programs sharing the SAME PMT PID 0x1000 — delivering only Program 1's PMT
        // must still trigger pmt_timeout for missing Program 2!
        let mut proc_shared_pmt = PacketProcessor::new(true);
        let shared_pat = make_pat_section(1, 0, 0, 0, &[(1, 0x1000), (2, 0x1000)]);
        for step in 0..=10u64 {
            let t = t0 + Duration::from_millis(step * 200);
            proc_shared_pmt.process_buffer_at(
                &wrap_psi_packet(0x0000, (step as u8) & 0x0F, &[&shared_pat]),
                Some(AnalysisMode::Tr101Priority12),
                t,
            );
            proc_shared_pmt.process_buffer_at(
                &wrap_psi_packet(0x1000, (step as u8) & 0x0F, &[&pmt_1_sec]),
                Some(AnalysisMode::Tr101Priority12),
                t,
            );
        }
        assert_eq!(
            proc_shared_pmt.get_tr101_metrics().pmt_timeout,
            1,
            "Healthy Program 1 PMT on shared PID 0x1000 must NOT mask missing Program 2 PMT"
        );

        // R15-P2-09: TR-101 -> MUX (CC 6) -> TR-101 (CC 7) must rebase without false CC error!
        let mut proc_resume = PacketProcessor::new(true);
        let make_cc_pkt = |cc: u8| -> [u8; 188] {
            let mut p = [0xAAu8; 188];
            p[0] = 0x47;
            p[1] = 0x01;
            p[2] = 0x00;
            p[3] = 0x10 | (cc & 0x0F);
            p
        };
        proc_resume.process_buffer_at(&make_cc_pkt(5), Some(AnalysisMode::Tr101Priority12), t0);
        proc_resume.set_analysis_mode(Some(AnalysisMode::Mux));
        proc_resume.process_buffer_at(
            &make_cc_pkt(6),
            Some(AnalysisMode::Mux),
            t0 + Duration::from_millis(50),
        );
        proc_resume.set_analysis_mode(Some(AnalysisMode::Tr101Priority12));
        proc_resume.process_buffer_at(
            &make_cc_pkt(7),
            Some(AnalysisMode::Tr101Priority12),
            t0 + Duration::from_millis(100),
        );
        assert_eq!(
            proc_resume.get_tr101_metrics().continuity_counter_errors,
            0,
            "Resuming TR-101 after MUX must rebase CC state without false CC errors"
        );

        // R15-P2-10: Two consecutive adaptation-only packets on an unseen PID with CC 5 -> 6 (no disc) -> ERROR!
        let mut afc2_p1 = [0xFFu8; 188];
        afc2_p1[0] = 0x47;
        afc2_p1[1] = 0x02;
        afc2_p1[2] = 0x22;
        afc2_p1[3] = 0x25; // AFC=2, CC=5
        afc2_p1[4] = 183;
        afc2_p1[5] = 0x00;
        let mut afc2_p2 = afc2_p1;
        afc2_p2[3] = 0x26; // AFC=2, CC=6 (illegal!)
        proc_resume.process_buffer_at(
            &afc2_p1,
            Some(AnalysisMode::Tr101Priority12),
            t0 + Duration::from_millis(110),
        );
        proc_resume.process_buffer_at(
            &afc2_p2,
            Some(AnalysisMode::Tr101Priority12),
            t0 + Duration::from_millis(120),
        );
        assert_eq!(
            proc_resume.get_tr101_metrics().continuity_counter_errors,
            1,
            "Adaptation-only CC increment without prior payload must flag a CC error"
        );

        // R15-P2-13: Silence report tick (`tick_timeouts_at`) must record PAT/PMT timeouts during silence!
        let mut proc_silence = PacketProcessor::new(true);
        let pat_1 = make_pat_section(1, 0, 0, 0, &[(1, 0x1000)]);
        proc_silence.process_buffer_at(
            &wrap_psi_packet(0x0000, 0, &[&pat_1]),
            Some(AnalysisMode::Tr101Priority12),
            t0,
        );
        proc_silence.process_buffer_at(
            &wrap_psi_packet(0x1000, 0, &[&pmt_1_sec]),
            Some(AnalysisMode::Tr101Priority12),
            t0,
        );
        proc_silence.tick_timeouts_at(
            Some(AnalysisMode::Tr101Priority12),
            t0 + Duration::from_secs(3),
        );
        assert_eq!(proc_silence.get_tr101_metrics().pat_timeout, 1);
        assert_eq!(proc_silence.get_tr101_metrics().pmt_timeout, 1);
        // Repeated silence tick in the same episode must NOT double-increment!
        proc_silence.tick_timeouts_at(
            Some(AnalysisMode::Tr101Priority12),
            t0 + Duration::from_secs(4),
        );
        assert_eq!(proc_silence.get_tr101_metrics().pat_timeout, 1);
        assert_eq!(proc_silence.get_tr101_metrics().pmt_timeout, 1);

        // R16-P2-05: Resuming TR-101 after Stop (>2s gap) must rebase timers to resume time,
        // NOT to the frozen pre-Stop `last_valid_ts_instant`.
        let mut proc_stop = PacketProcessor::new(true);
        proc_stop.process_buffer_at(
            &wrap_psi_packet(0x0000, 0, &[&pat_1]),
            Some(AnalysisMode::Tr101Priority12),
            t0,
        );
        proc_stop.process_buffer_at(
            &wrap_psi_packet(0x1000, 0, &[&pmt_1_sec]),
            Some(AnalysisMode::Tr101Priority12),
            t0,
        );
        proc_stop.set_analysis_mode_at(None, t0 + Duration::from_secs(1));
        let t_resume = t0 + Duration::from_secs(10);
        proc_stop.set_analysis_mode_at(Some(AnalysisMode::Tr101Priority12), t_resume);
        proc_stop.process_buffer_at(
            &wrap_psi_packet(0x0000, 1, &[&pat_1]),
            Some(AnalysisMode::Tr101Priority12),
            t_resume,
        );
        proc_stop.process_buffer_at(
            &wrap_psi_packet(0x1000, 1, &[&pmt_1_sec]),
            Some(AnalysisMode::Tr101Priority12),
            t_resume,
        );
        assert_eq!(proc_stop.get_tr101_metrics().pat_timeout, 0);
        assert_eq!(proc_stop.get_tr101_metrics().pmt_timeout, 0);

        // R16-P2-06: Legal duplicate TS packet with restamped PCR (AFC=3, PCR_flag=1) must
        // produce 0 CC errors and 0 PTS errors.
        let make_pcr_pes_pkt = |cc: u8, pcr_base: u64, pts: u64| -> [u8; 188] {
            let mut pkt = [0xFFu8; 188];
            pkt[0] = 0x47;
            pkt[1] = 0x41; // PUSI=1, PID 0x0100
            pkt[2] = 0x00;
            pkt[3] = 0x30 | (cc & 0x0F); // AFC=3
            pkt[4] = 7;
            pkt[5] = 0x10; // PCR_flag
            pkt[6] = ((pcr_base >> 25) & 0xFF) as u8;
            pkt[7] = ((pcr_base >> 17) & 0xFF) as u8;
            pkt[8] = ((pcr_base >> 9) & 0xFF) as u8;
            pkt[9] = ((pcr_base >> 1) & 0xFF) as u8;
            pkt[10] = (((pcr_base & 0x01) as u8) << 7) | 0x7E;
            pkt[11] = 0x00;
            pkt[12..21].copy_from_slice(&[0x00, 0x00, 0x01, 0xE0, 0x00, 0x00, 0x80, 0x80, 0x05]);
            pkt[21..26].copy_from_slice(&encode_pts(pts));
            pkt
        };
        let mut proc_pcr_dup = PacketProcessor::new(true);
        proc_pcr_dup.stats_manager.add_stream(0x0100, 0x1B);
        proc_pcr_dup.process_buffer_at(&make_pcr_pes_pkt(3, 90_000, 90_000), mode, t0);
        proc_pcr_dup.process_buffer_at(
            &make_pcr_pes_pkt(3, 90_090, 90_000),
            mode,
            t0 + Duration::from_millis(1),
        );
        assert_eq!(proc_pcr_dup.get_tr101_metrics().continuity_counter_errors, 0);
        assert_eq!(proc_pcr_dup.get_tr101_metrics().pts_errors, 0);

        // R16-P2-07: 3-packet PAT (100 programs = 412 bytes) with duplicate continuation TS packet
        // mid-section (CC 0 -> 1 -> dup 1 restamped PCR -> 2) must produce 0 pat_crc_errors and
        // discover all 100 programs in BOTH TR-101 and MUX modes.
        let entries_100: Vec<(u16, u16)> = (1..=100u16).map(|p| (p, 0x1000 + p)).collect();
        let long_pat = make_pat_section(7, 1, 0, 0, &entries_100);
        assert_eq!(long_pat.len(), 412);
        let mut lp0 = [0xFFu8; 188];
        lp0[0] = 0x47;
        lp0[1] = 0x40;
        lp0[2] = 0x00;
        lp0[3] = 0x10;
        lp0[4] = 0x00;
        lp0[5..188].copy_from_slice(&long_pat[..183]);
        let mut lp1 = [0xFFu8; 188];
        lp1[0] = 0x47;
        lp1[1] = 0x00;
        lp1[2] = 0x00;
        lp1[3] = 0x31; // AFC=3 + 6-byte PCR (176 payload bytes), CC=1
        lp1[4] = 7;
        lp1[5] = 0x10;
        lp1[6..12].copy_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x7E, 0x00]);
        lp1[12..188].copy_from_slice(&long_pat[183..359]);
        let mut lp1_dup = lp1;
        lp1_dup[9] = 0x09; // restamped PCR on legal duplicate mid-section!
        let tail = &long_pat[359..];
        let mut lp2 = [0xFFu8; 188];
        lp2[0] = 0x47;
        lp2[1] = 0x00;
        lp2[2] = 0x00;
        lp2[3] = 0x12; // CC=2
        lp2[4..4 + tail.len()].copy_from_slice(tail);
        let mut lp_buf = Vec::with_capacity(4 * 188);
        lp_buf.extend_from_slice(&lp0);
        lp_buf.extend_from_slice(&lp1);
        lp_buf.extend_from_slice(&lp1_dup);
        lp_buf.extend_from_slice(&lp2);
        for test_mode in [Some(AnalysisMode::Tr101), Some(AnalysisMode::Mux)] {
            let mut proc_psi_dup = PacketProcessor::new(true);
            proc_psi_dup.process_buffer_at(&lp_buf, test_mode, t0);
            assert_eq!(proc_psi_dup.get_tr101_metrics().pat_crc_errors, 0);
            assert_eq!(
                proc_psi_dup.si_cache.pat.as_ref().map(|p| p.programs.len()),
                Some(100),
                "Duplicate continuation TS packet must not corrupt PSI assembly in {:?}",
                test_mode
            );
        }

        // R16-P2-08: Sub-report-interval PAT/PMT silence (800ms gap > 500ms threshold) must
        // record BOTH pat_timeout == 1 and pmt_timeout == 1 when recovery packets arrive!
        let mut proc_gap = PacketProcessor::new(true);
        for step in 0..=10u64 {
            let t = t0 + Duration::from_millis(step * 210);
            proc_gap.process_buffer_at(
                &wrap_psi_packet(0x0000, (step as u8) & 0x0F, &[&pat_1]),
                Some(AnalysisMode::Tr101Priority12),
                t,
            );
            proc_gap.process_buffer_at(
                &wrap_psi_packet(0x1000, (step as u8) & 0x0F, &[&pmt_1_sec]),
                Some(AnalysisMode::Tr101Priority12),
                t,
            );
        }
        assert_eq!(proc_gap.get_tr101_metrics().pat_timeout, 0);
        assert_eq!(proc_gap.get_tr101_metrics().pmt_timeout, 0);
        // 800ms silence -> PAT arrives at 2900ms, PMT at 2901ms (both >500ms late!)
        proc_gap.process_buffer_at(
            &wrap_psi_packet(0x0000, 11, &[&pat_1]),
            Some(AnalysisMode::Tr101Priority12),
            t0 + Duration::from_millis(2900),
        );
        proc_gap.process_buffer_at(
            &wrap_psi_packet(0x1000, 11, &[&pmt_1_sec]),
            Some(AnalysisMode::Tr101Priority12),
            t0 + Duration::from_millis(2901),
        );
        assert_eq!(
            proc_gap.get_tr101_metrics().pat_timeout,
            1,
            "800ms PAT outage followed by recovery PAT must record pat_timeout == 1"
        );
        assert_eq!(
            proc_gap.get_tr101_metrics().pmt_timeout,
            1,
            "800ms PMT outage followed by recovery PMT must record pmt_timeout == 1"
        );

        // R17-P2-04: 800ms outage followed by a REPLACEMENT 2-section PAT whose section 0 omits
        // Program 1 (reconciling `pmt_tracking`) before section 1 reintroduces Program 1 must
        // STILL record BOTH pat_timeout == 1 and pmt_timeout == 1!
        let mut proc_rep_gap = PacketProcessor::new(true);
        for step in 0..=10u64 {
            let t = t0 + Duration::from_millis(step * 210);
            proc_rep_gap.process_buffer_at(
                &wrap_psi_packet(0x0000, (step as u8) & 0x0F, &[&pat_1]),
                Some(AnalysisMode::Tr101Priority12),
                t,
            );
            proc_rep_gap.process_buffer_at(
                &wrap_psi_packet(0x1000, (step as u8) & 0x0F, &[&pmt_1_sec]),
                Some(AnalysisMode::Tr101Priority12),
                t,
            );
        }
        let rep_sec0 = make_pat_section(1, 1, 0, 1, &[(2, 0x0200)]);
        let rep_sec1 = make_pat_section(1, 1, 1, 1, &[(1, 0x1000)]);
        proc_rep_gap.process_buffer_at(
            &wrap_psi_packet(0x0000, 11, &[&rep_sec0]),
            Some(AnalysisMode::Tr101Priority12),
            t0 + Duration::from_millis(2900),
        );
        proc_rep_gap.process_buffer_at(
            &wrap_psi_packet(0x0000, 12, &[&rep_sec1]),
            Some(AnalysisMode::Tr101Priority12),
            t0 + Duration::from_millis(2901),
        );
        proc_rep_gap.process_buffer_at(
            &wrap_psi_packet(0x1000, 11, &[&pmt_1_sec]),
            Some(AnalysisMode::Tr101Priority12),
            t0 + Duration::from_millis(2902),
        );
        assert_eq!(proc_rep_gap.get_tr101_metrics().pat_timeout, 1);
        assert_eq!(
            proc_rep_gap.get_tr101_metrics().pmt_timeout,
            1,
            "PAT replacement reconciliation must not erase expired PMT timeout deadline"
        );

        // R17-P2-06: 6-second PCR outage (>=5000ms) without discontinuity must still increment pcr_repetition_errors!
        let mut proc_pcr6 = PacketProcessor::new(true);
        proc_pcr6.process_buffer_at(
            &wrap_psi_packet(0x0000, 0, &[&pat_1]),
            Some(AnalysisMode::Tr101Priority12),
            t0,
        );
        proc_pcr6.process_buffer_at(
            &wrap_psi_packet(0x1000, 0, &[&pmt_1_sec]),
            Some(AnalysisMode::Tr101Priority12),
            t0,
        );
        proc_pcr6.process_buffer_at(
            &make_pcr_pkt(0, 90_000, false),
            Some(AnalysisMode::Tr101Priority12),
            t0,
        );
        proc_pcr6.process_buffer_at(
            &make_pcr_pkt(0, 90_000 + 540_000, false), // 6,000 ms gap without discontinuity!
            Some(AnalysisMode::Tr101Priority12),
            t0 + Duration::from_secs(6),
        );
        assert_eq!(
            proc_pcr6.get_tr101_metrics().pcr_repetition_errors,
            1,
            "6-second PCR outage without discontinuity must be reported"
        );

        // R17-P2-07: Switching TR-101 Priority 1+2 -> Priority 1 -> Priority 1+2 must rebase PCR
        // history so valid returning PCR produces 0 false repetition errors!
        let mut proc_prio = PacketProcessor::new(true);
        proc_prio.set_analysis_mode_at(Some(AnalysisMode::Tr101Priority12), t0);
        proc_prio.process_buffer_at(
            &wrap_psi_packet(0x0000, 0, &[&pat_1]),
            Some(AnalysisMode::Tr101Priority12),
            t0,
        );
        proc_prio.process_buffer_at(
            &wrap_psi_packet(0x1000, 0, &[&pmt_1_sec]),
            Some(AnalysisMode::Tr101Priority12),
            t0,
        );
        proc_prio.process_buffer_at(
            &make_pcr_pkt(0, 90_000, false),
            Some(AnalysisMode::Tr101Priority12),
            t0,
        );
        proc_prio.set_analysis_mode_at(
            Some(AnalysisMode::Tr101Priority1),
            t0 + Duration::from_millis(1),
        );
        for step in 1..=25u64 {
            proc_prio.process_buffer_at(
                &make_pcr_pkt(0, 90_000 + step * 1800, false),
                Some(AnalysisMode::Tr101Priority1),
                t0 + Duration::from_millis(step * 20),
            );
        }
        proc_prio.set_analysis_mode_at(
            Some(AnalysisMode::Tr101Priority12),
            t0 + Duration::from_millis(519),
        );
        proc_prio.process_buffer_at(
            &make_pcr_pkt(0, 90_000 + 26 * 1800, false),
            Some(AnalysisMode::Tr101Priority12),
            t0 + Duration::from_millis(520),
        );
        assert_eq!(
            proc_prio.get_tr101_metrics().pcr_repetition_errors,
            0,
            "Priority 1 -> Priority 1+2 transition must rebase PCR history"
        );

        // R17-P2-08: Sync-loss streak must reset on TR-101 resume after MUX suspension!
        let mut proc_sync = PacketProcessor::new(true);
        let bad_sync = [0x00u8; 188];
        for _ in 0..4 {
            proc_sync.process_buffer_at(&bad_sync, Some(AnalysisMode::Tr101Priority12), t0);
        }
        proc_sync.set_analysis_mode_at(Some(AnalysisMode::Mux), t0 + Duration::from_millis(10));
        proc_sync.process_buffer_at(
            &wrap_psi_packet(0x0000, 0, &[&pat_1]),
            Some(AnalysisMode::Mux),
            t0 + Duration::from_millis(20),
        );
        proc_sync.set_analysis_mode_at(
            Some(AnalysisMode::Tr101Priority12),
            t0 + Duration::from_millis(30),
        );
        proc_sync.process_buffer_at(
            &bad_sync,
            Some(AnalysisMode::Tr101Priority12),
            t0 + Duration::from_millis(40),
        );
        assert_eq!(
            proc_sync.get_tr101_metrics().ts_sync_loss,
            0,
            "Pre-suspension sync-loss streak must not carry across MUX pause"
        );

        // R17-P2-09: Future-only CAT (`current_next=0`) must NOT mask missing current CAT!
        let make_cat_sec = |current_next: bool| -> Vec<u8> {
            let mut sec = vec![
                0x01,
                0xB0,
                9,
                0xFF,
                0xFF,
                0xC0 | if current_next { 0x01 } else { 0x00 },
                0x00,
                0x00,
            ];
            let crc = CRC_MPEG.checksum(&sec);
            sec.extend_from_slice(&crc.to_be_bytes());
            sec
        };
        let mut proc_cat = PacketProcessor::new(true);
        proc_cat.process_buffer_at(
            &wrap_psi_packet(0x0001, 0, &[&make_cat_sec(true)]),
            Some(AnalysisMode::Tr101Priority12),
            t0,
        );
        let future_cat = make_cat_sec(false);
        for step in 1..=10u64 {
            let t = t0 + Duration::from_millis(step * 500);
            proc_cat.process_buffer_at(
                &wrap_psi_packet(0x0001, (step as u8) & 0x0F, &[&future_cat]),
                Some(AnalysisMode::Tr101Priority12),
                t,
            );
        }
        assert_eq!(proc_cat.get_tr101_metrics().cat_crc_errors, 0);
        assert!(
            proc_cat.get_tr101_metrics().cat_timeout >= 1,
            "Future-only CAT sections must NOT mask missing current CAT timeout"
        );

        // R18-P2-04: Replacement 2-section PAT arriving BEFORE the 500ms PMT deadline (at 2.500s,
        // 400ms after 2.100s PMT) must preserve Program 1's original last_seen so 2.902s PMT
        // (802ms gap) records pmt_timeout == 1!
        let mut proc_pre_rep = PacketProcessor::new(true);
        for step in 0..=10u64 {
            let t = t0 + Duration::from_millis(step * 210);
            proc_pre_rep.process_buffer_at(
                &wrap_psi_packet(0x0000, (step as u8) & 0x0F, &[&pat_1]),
                Some(AnalysisMode::Tr101Priority12),
                t,
            );
            proc_pre_rep.process_buffer_at(
                &wrap_psi_packet(0x1000, (step as u8) & 0x0F, &[&pmt_1_sec]),
                Some(AnalysisMode::Tr101Priority12),
                t,
            );
        }
        proc_pre_rep.process_buffer_at(
            &wrap_psi_packet(0x0000, 11, &[&rep_sec0]),
            Some(AnalysisMode::Tr101Priority12),
            t0 + Duration::from_millis(2500),
        );
        proc_pre_rep.process_buffer_at(
            &wrap_psi_packet(0x0000, 12, &[&rep_sec1]),
            Some(AnalysisMode::Tr101Priority12),
            t0 + Duration::from_millis(2501),
        );
        proc_pre_rep.process_buffer_at(
            &wrap_psi_packet(0x1000, 11, &[&pmt_1_sec]),
            Some(AnalysisMode::Tr101Priority12),
            t0 + Duration::from_millis(2902),
        );
        assert_eq!(
            proc_pre_rep.get_tr101_metrics().pmt_timeout,
            1,
            "Same-TSID multi-section PAT replacement before deadline must not erase PMT outage"
        );

        // R18-P2-05: Upgrading Tr101Priority1 -> Tr101Priority12 must preserve P1 sync_loss_counter!
        let mut proc_up = PacketProcessor::new(true);
        proc_up.set_analysis_mode_at(Some(AnalysisMode::Tr101Priority1), t0);
        for _ in 0..4 {
            proc_up.process_buffer_at(&bad_sync, Some(AnalysisMode::Tr101Priority1), t0);
        }
        proc_up.set_analysis_mode_at(
            Some(AnalysisMode::Tr101Priority12),
            t0 + Duration::from_millis(5),
        );
        proc_up.process_buffer_at(
            &bad_sync,
            Some(AnalysisMode::Tr101Priority12),
            t0 + Duration::from_millis(10),
        );
        assert_eq!(
            proc_up.get_tr101_metrics().ts_sync_loss,
            1,
            "Direct P1 -> P1+2 upgrade must preserve ongoing P1 sync-loss streak"
        );

        // R18-P2-06: Ongoing PCR absence (30s with healthy PAT/PMT/ES and NO returning PCR)
        // must immediately report pcr_repetition_errors == 1!
        let mut proc_no_pcr = PacketProcessor::new(true);
        proc_no_pcr.process_buffer_at(
            &wrap_psi_packet(0x0000, 0, &[&pat_1]),
            Some(AnalysisMode::Tr101Priority12),
            t0,
        );
        proc_no_pcr.process_buffer_at(
            &wrap_psi_packet(0x1000, 0, &[&pmt_1_sec]),
            Some(AnalysisMode::Tr101Priority12),
            t0,
        );
        proc_no_pcr.process_buffer_at(
            &make_pcr_pkt(0, 90_000, false),
            Some(AnalysisMode::Tr101Priority12),
            t0,
        );
        for step in 1..=30u64 {
            let t = t0 + Duration::from_millis(step * 100);
            proc_no_pcr.process_buffer_at(
                &wrap_psi_packet(0x0000, (step as u8) & 0x0F, &[&pat_1]),
                Some(AnalysisMode::Tr101Priority12),
                t,
            );
            proc_no_pcr.process_buffer_at(
                &wrap_psi_packet(0x1000, (step as u8) & 0x0F, &[&pmt_1_sec]),
                Some(AnalysisMode::Tr101Priority12),
                t,
            );
        }
        assert_eq!(
            proc_no_pcr.get_tr101_metrics().pcr_repetition_errors,
            1,
            "Ongoing PCR loss must increment pcr_repetition_errors without waiting for PCR return"
        );

        // R18-P2-07: Ordinary same-TSID PAT version change adding Program 2 must NOT clear
        // Program 1's PCR mapping or create a false PCR repetition alarm!
        let mut proc_pat_pcr = PacketProcessor::new(true);
        proc_pat_pcr.process_buffer_at(
            &wrap_psi_packet(0x0000, 0, &[&pat_1]),
            Some(AnalysisMode::Tr101Priority12),
            t0,
        );
        proc_pat_pcr.process_buffer_at(
            &wrap_psi_packet(0x1000, 0, &[&pmt_1_sec]),
            Some(AnalysisMode::Tr101Priority12),
            t0,
        );
        proc_pat_pcr.process_buffer_at(
            &make_pcr_pkt(0, 90_000, false),
            Some(AnalysisMode::Tr101Priority12),
            t0,
        );
        let pat_v1_added = make_pat_section(1, 1, 0, 0, &[(1, 0x1000), (2, 0x0200)]);
        proc_pat_pcr.process_buffer_at(
            &wrap_psi_packet(0x0000, 1, &[&pat_v1_added]),
            Some(AnalysisMode::Tr101Priority12),
            t0 + Duration::from_millis(1),
        );
        for step in 1..=7u64 {
            proc_pat_pcr.process_buffer_at(
                &make_pcr_pkt(0, 90_000 + step * 1800, false),
                Some(AnalysisMode::Tr101Priority12),
                t0 + Duration::from_millis(step * 20),
            );
        }
        proc_pat_pcr.process_buffer_at(
            &wrap_psi_packet(0x1000, 1, &[&pmt_1_sec]),
            Some(AnalysisMode::Tr101Priority12),
            t0 + Duration::from_millis(151),
        );
        proc_pat_pcr.process_buffer_at(
            &make_pcr_pkt(0, 90_000 + 8 * 1800, false),
            Some(AnalysisMode::Tr101Priority12),
            t0 + Duration::from_millis(160),
        );
        assert_eq!(
            proc_pat_pcr.get_tr101_metrics().pcr_repetition_errors,
            0,
            "PAT version update adding unrelated service must not cause false PCR repetition error"
        );

        // R18-P2-08: Video resolution change (1920x1080 -> 1280x720) on unchanged PID must update codec!
        let make_avc_sps_pes = |mb_w_m1: u32, mb_h_m1: u32, crop_b: u32, cc: u8| -> [u8; 188] {
            use bitstream_io::{BigEndian, BitWrite, BitWriter};
            let mut rbsp = Vec::new();
            {
                let mut bw = BitWriter::endian(&mut rbsp, BigEndian);
                let write_ue = |bw: &mut BitWriter<&mut Vec<u8>, BigEndian>, val: u32| {
                    let code = val + 1;
                    let bits = 32 - code.leading_zeros();
                    for _ in 0..(bits - 1) {
                        bw.write_bit(false).unwrap();
                    }
                    bw.write_var(bits, code).unwrap();
                };
                bw.write::<8, u8>(66).unwrap();
                bw.write::<16, u16>(0).unwrap();
                write_ue(&mut bw, 0);
                write_ue(&mut bw, 0);
                write_ue(&mut bw, 0);
                write_ue(&mut bw, 0);
                write_ue(&mut bw, 1);
                bw.write_bit(false).unwrap();
                write_ue(&mut bw, mb_w_m1);
                write_ue(&mut bw, mb_h_m1);
                bw.write_bit(true).unwrap();
                bw.write_bit(false).unwrap();
                if crop_b > 0 {
                    bw.write_bit(true).unwrap();
                    write_ue(&mut bw, 0);
                    write_ue(&mut bw, 0);
                    write_ue(&mut bw, 0);
                    write_ue(&mut bw, crop_b);
                } else {
                    bw.write_bit(false).unwrap();
                }
                bw.write_bit(false).unwrap();
                bw.byte_align().unwrap();
            }
            let mut pkt = [0xFFu8; 188];
            pkt[0] = 0x47;
            pkt[1] = 0x41; // PUSI=1, PID 0x0100
            pkt[2] = 0x00;
            pkt[3] = 0x10 | (cc & 0x0F);
            let pes_hdr = [0x00, 0x00, 0x01, 0xE0, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x67];
            pkt[4..4 + pes_hdr.len()].copy_from_slice(&pes_hdr);
            pkt[4 + pes_hdr.len()..4 + pes_hdr.len() + rbsp.len()].copy_from_slice(&rbsp);
            pkt
        };
        let mut proc_res = PacketProcessor::new(false);
        proc_res.process_buffer_at(&wrap_psi_packet(0x0000, 0, &[&pat_1]), Some(AnalysisMode::Mux), t0);
        proc_res.process_buffer_at(&wrap_psi_packet(0x1000, 0, &[&pmt_1_sec]), Some(AnalysisMode::Mux), t0);
        proc_res.process_buffer_at(&make_avc_sps_pes(119, 67, 4, 0), Some(AnalysisMode::Mux), t0); // 1920x1080
        match &proc_res.stats_manager.get(0x0100).unwrap().codec {
            Some(CodecInfo::Video(v)) => assert_eq!((v.width, v.height), (1920, 1080)),
            other => panic!("expected 1920x1080 video, got {:?}", other),
        }
        proc_res.process_buffer_at(
            &make_avc_sps_pes(79, 44, 0, 1), // 1280x720 on SAME PID!
            Some(AnalysisMode::Mux),
            t0 + Duration::from_millis(40),
        );
        match &proc_res.stats_manager.get(0x0100).unwrap().codec {
            Some(CodecInfo::Video(v)) => assert_eq!(
                (v.width, v.height),
                (1280, 720),
                "Mid-stream resolution change on unchanged PID must update cached VideoInfo"
            ),
            other => panic!("expected 1280x720 video, got {:?}", other),
        }

        // R18-P2-09: DVB private PES (stream_type=0x06) with AC-3 descriptor (tag 0x6A) must
        // be classified as AC-3 Audio, NOT DVB Subtitle!
        let mut pmt_ac3_sec = vec![
            0x02, 0xB0, 20, // sec_len = 9 + (5 + 2) + 4 = 20
            0x00, 0x01, 0xC1, 0x00, 0x00,
            0xE1, 0x10, 0xF0, 0x00,
            0x06, 0xE1, 0x10, 0xF0, 0x02, // stream_type=0x06, PID=0x0110, es_info_len=2
            0x6A, 0x00, // DVB AC-3 descriptor (tag 0x6A, len 0)
        ];
        let ac3_crc = CRC_MPEG.checksum(&pmt_ac3_sec);
        pmt_ac3_sec.extend_from_slice(&ac3_crc.to_be_bytes());
        let mut ac3_pes_pkt = [0xFFu8; 188];
        ac3_pes_pkt[0] = 0x47;
        ac3_pes_pkt[1] = 0x41; // PUSI=1, PID 0x0110
        ac3_pes_pkt[2] = 0x10;
        ac3_pes_pkt[3] = 0x10;
        // Private stream 1 PES header + AC-3 syncframe (0x0B 0x77, fscod=0 48kHz, bsid=8, acmod=7 5.1)
        let ac3_bytes = [0x00, 0x00, 0x01, 0xBD, 0x00, 0x00, 0x80, 0x00, 0x00, 0x0B, 0x77, 0x00, 0x00, 0x00, 0x40, 0xE0];
        ac3_pes_pkt[4..4 + ac3_bytes.len()].copy_from_slice(&ac3_bytes);
        let mut proc_ac3 = PacketProcessor::new(false);
        proc_ac3.process_buffer_at(&wrap_psi_packet(0x0000, 0, &[&pat_1]), Some(AnalysisMode::Mux), t0);
        proc_ac3.process_buffer_at(&wrap_psi_packet(0x1000, 0, &[&pmt_ac3_sec]), Some(AnalysisMode::Mux), t0);
        proc_ac3.process_buffer_at(&ac3_pes_pkt, Some(AnalysisMode::Mux), t0);
        match &proc_ac3.stats_manager.get(0x0110).unwrap().codec {
            Some(CodecInfo::Audio(a)) => assert_eq!(a.codec, "AC-3"),
            other => panic!("DVB 0x06 + 0x6A AC-3 descriptor must report Audio AC-3, got {:?}", other),
        }

        // R19-P2-06: PMT declaring PCR PID 0x0100 that NEVER emits a PCR must report pcr_repetition_errors >= 1!
        let mut proc_never_pcr = PacketProcessor::new(true);
        for step in 0..=20u64 {
            let t = t0 + Duration::from_millis(step * 100);
            proc_never_pcr.process_buffer_at(
                &wrap_psi_packet(0x0000, (step as u8) & 0x0F, &[&pat_1]),
                Some(AnalysisMode::Tr101Priority12),
                t,
            );
            proc_never_pcr.process_buffer_at(
                &wrap_psi_packet(0x1000, (step as u8) & 0x0F, &[&pmt_1_sec]),
                Some(AnalysisMode::Tr101Priority12),
                t,
            );
        }
        assert_eq!(
            proc_never_pcr.get_tr101_metrics().pcr_repetition_errors,
            1,
            "Declared PCR PID that never emits a PCR must trigger pcr_repetition_errors (R19-P2-06)"
        );

        // R19-P2-07: PMT-only PCR PID migration (0x0100 -> 0x0101) must retire old carrier cleanly!
        let make_pcr_pid_pkt = |pid: u16, pcr_base_90k: u64| -> [u8; 188] {
            let mut pkt = [0xFFu8; 188];
            pkt[0] = 0x47;
            pkt[1] = (pid >> 8) as u8 & 0x1F;
            pkt[2] = (pid & 0xFF) as u8;
            pkt[3] = 0x20;
            pkt[4] = 183;
            pkt[5] = 0x10;
            pkt[6] = ((pcr_base_90k >> 25) & 0xFF) as u8;
            pkt[7] = ((pcr_base_90k >> 17) & 0xFF) as u8;
            pkt[8] = ((pcr_base_90k >> 9) & 0xFF) as u8;
            pkt[9] = ((pcr_base_90k >> 1) & 0xFF) as u8;
            pkt[10] = (((pcr_base_90k & 0x01) as u8) << 7) | 0x7E;
            pkt[11] = 0x00;
            pkt
        };
        let mut proc_mig = PacketProcessor::new(true);
        proc_mig.process_buffer_at(&wrap_psi_packet(0x0000, 0, &[&pat_1]), Some(AnalysisMode::Tr101Priority12), t0);
        proc_mig.process_buffer_at(&wrap_psi_packet(0x1000, 0, &[&pmt_1_sec]), Some(AnalysisMode::Tr101Priority12), t0);
        proc_mig.process_buffer_at(&make_pcr_pid_pkt(0x0100, 90_000), Some(AnalysisMode::Tr101Priority12), t0);
        let pmt_1_pcr101 = make_pmt_section(1, 1, 0x0101, &[(0x1B, 0x0100), (0x0F, 0x0101)]);
        proc_mig.process_buffer_at(
            &wrap_psi_packet(0x1000, 1, &[&pmt_1_pcr101]),
            Some(AnalysisMode::Tr101Priority12),
            t0 + Duration::from_millis(10),
        );
        for step in 1..=8u64 {
            proc_mig.process_buffer_at(
                &make_pcr_pid_pkt(0x0101, 90_000 + step * 1800),
                Some(AnalysisMode::Tr101Priority12),
                t0 + Duration::from_millis(step * 20),
            );
        }
        assert_eq!(
            proc_mig.get_tr101_metrics().pcr_repetition_errors,
            0,
            "PMT-only PCR migration 0x0100 -> 0x0101 must not trigger false error on retired 0x0100 (R19-P2-07)"
        );

        // R19-P2-08: Incomplete same-TSID PAT replacement must preserve dispatchability of a
        // previously advertised service whose first PMT has not yet arrived!
        let mut proc_first_pmt = PacketProcessor::new(true);
        proc_first_pmt.set_analysis_mode_at(Some(AnalysisMode::Tr101Priority12), t0);
        // Prime past startup grace with PAT only (no Program 1 PMT yet) until 2.100s
        for step in 0..=10u64 {
            let t = t0 + Duration::from_millis(step * 210);
            proc_first_pmt.process_buffer_at(
                &wrap_psi_packet(0x0000, (step as u8) & 0x0F, &[&make_pat_section(1, 0, 0, 0, &[(2, 0x0200)])]),
                Some(AnalysisMode::Tr101Priority12),
                t,
            );
            proc_first_pmt.process_buffer_at(
                &wrap_psi_packet(0x0200, (step as u8) & 0x0F, &[&make_pmt_section(2, 0, 0x0201, &[(0x1B, 0x0201)])]),
                Some(AnalysisMode::Tr101Priority12),
                t,
            );
        }
        // At 2.100s PAT v1 advertises Program 1 -> 0x1000 (first time, NO PMT yet!)
        let pat_add_p1 = make_pat_section(1, 1, 0, 0, &[(1, 0x1000), (2, 0x0200)]);
        proc_first_pmt.process_buffer_at(
            &wrap_psi_packet(0x0000, 11, &[&pat_add_p1]),
            Some(AnalysisMode::Tr101Priority12),
            t0 + Duration::from_millis(2100),
        );
        // At 2.300s PAT v2 sec 0/1 arrives (Program 2 only); at 2.320s Program 1's FIRST PMT arrives!
        let pat_v2_s0 = make_pat_section(1, 2, 0, 1, &[(2, 0x0200)]);
        let pat_v2_s1 = make_pat_section(1, 2, 1, 1, &[(1, 0x1000)]);
        proc_first_pmt.process_buffer_at(
            &wrap_psi_packet(0x0000, 12, &[&pat_v2_s0]),
            Some(AnalysisMode::Tr101Priority12),
            t0 + Duration::from_millis(2300),
        );
        proc_first_pmt.process_buffer_at(
            &wrap_psi_packet(0x1000, 0, &[&pmt_1_sec]),
            Some(AnalysisMode::Tr101Priority12),
            t0 + Duration::from_millis(2320),
        );
        proc_first_pmt.process_buffer_at(
            &wrap_psi_packet(0x0200, 11, &[&make_pmt_section(2, 0, 0x0201, &[(0x1B, 0x0201)])]),
            Some(AnalysisMode::Tr101Priority12),
            t0 + Duration::from_millis(2320),
        );
        proc_first_pmt.process_buffer_at(
            &wrap_psi_packet(0x0000, 13, &[&pat_v2_s1]),
            Some(AnalysisMode::Tr101Priority12),
            t0 + Duration::from_millis(2340),
        );
        proc_first_pmt.process_buffer_at(
            &wrap_psi_packet(0x0200, 12, &[&make_pmt_section(2, 0, 0x0201, &[(0x1B, 0x0201)])]),
            Some(AnalysisMode::Tr101Priority12),
            t0 + Duration::from_millis(2610),
        );
        assert_eq!(
            proc_first_pmt.get_tr101_metrics().pmt_timeout,
            0,
            "First valid PMT arriving during incomplete same-TSID PAT replacement must be dispatched (R19-P2-08)"
        );

        // R19-P2-09: Genuine TSID switch (1 -> 2) with identical (Program 1, 0x1000) must start
        // a fresh PMT deadline rather than inheriting TSID 1's 400ms-old timestamp!
        let mut proc_ts_sw = PacketProcessor::new(true);
        for step in 0..=10u64 {
            let t = t0 + Duration::from_millis(step * 210);
            proc_ts_sw.process_buffer_at(&wrap_psi_packet(0x0000, (step as u8) & 0x0F, &[&pat_1]), Some(AnalysisMode::Tr101Priority12), t);
            proc_ts_sw.process_buffer_at(&wrap_psi_packet(0x1000, (step as u8) & 0x0F, &[&pmt_1_sec]), Some(AnalysisMode::Tr101Priority12), t);
        }
        let pat_ts2 = make_pat_section(2, 0, 0, 0, &[(1, 0x1000)]);
        proc_ts_sw.process_buffer_at(
            &wrap_psi_packet(0x0000, 11, &[&pat_ts2]),
            Some(AnalysisMode::Tr101Priority12),
            t0 + Duration::from_millis(2500),
        );
        proc_ts_sw.process_buffer_at(
            &wrap_psi_packet(0x1000, 11, &[&pmt_1_sec]),
            Some(AnalysisMode::Tr101Priority12),
            t0 + Duration::from_millis(2650),
        );
        assert_eq!(
            proc_ts_sw.get_tr101_metrics().pmt_timeout,
            0,
            "Genuine TSID switch must not inherit previous transport's PMT deadline (R19-P2-09)"
        );

        // R19-P2-10: PMT descriptor change on PID 0x0110 (0x06 subtitle 0x59 -> AC-3 0x6A) must
        // invalidate cached DVB Subtitle and reclassify as AC-3 Audio!
        let mut pmt_sub_sec = vec![
            0x02, 0xB0, 20,
            0x00, 0x01, 0xC1, 0x00, 0x00,
            0xE1, 0x10, 0xF0, 0x00,
            0x06, 0xE1, 0x10, 0xF0, 0x02,
            0x59, 0x00, // DVB Subtitling descriptor
        ];
        let sub_crc = CRC_MPEG.checksum(&pmt_sub_sec);
        pmt_sub_sec.extend_from_slice(&sub_crc.to_be_bytes());
        let mut pmt_ac3_v1 = vec![
            0x02, 0xB0, 20,
            0x00, 0x01, 0xC3, 0x00, 0x00, // version=1
            0xE1, 0x10, 0xF0, 0x00,
            0x06, 0xE1, 0x10, 0xF0, 0x02,
            0x6A, 0x00, // AC-3 descriptor!
        ];
        let ac3_v1_crc = CRC_MPEG.checksum(&pmt_ac3_v1);
        pmt_ac3_v1.extend_from_slice(&ac3_v1_crc.to_be_bytes());
        let mut proc_desc_sw = PacketProcessor::new(false);
        proc_desc_sw.process_buffer_at(&wrap_psi_packet(0x0000, 0, &[&pat_1]), Some(AnalysisMode::Mux), t0);
        proc_desc_sw.process_buffer_at(&wrap_psi_packet(0x1000, 0, &[&pmt_sub_sec]), Some(AnalysisMode::Mux), t0);
        proc_desc_sw.process_buffer_at(&ac3_pes_pkt, Some(AnalysisMode::Mux), t0);
        assert!(matches!(proc_desc_sw.stats_manager.get(0x0110).unwrap().codec, Some(CodecInfo::Subtitle(_))));
        proc_desc_sw.process_buffer_at(&wrap_psi_packet(0x1000, 1, &[&pmt_ac3_v1]), Some(AnalysisMode::Mux), t0);
        proc_desc_sw.process_buffer_at(&ac3_pes_pkt, Some(AnalysisMode::Mux), t0);
        match &proc_desc_sw.stats_manager.get(0x0110).unwrap().codec {
            Some(CodecInfo::Audio(a)) => assert_eq!(a.codec, "AC-3"),
            other => panic!("PMT descriptor change 0x59->0x6A must reclassify to AC-3 Audio (R19-P2-10), got {:?}", other),
        }

        // R19-P2-11: Video resolution change when replacement 1280x720 SPS starts in a PUSI=0
        // continuation TS packet (after AUD/SEI in Packet A) must still update cached dimensions!
        let sps_720_full = make_avc_sps_pes(79, 44, 0, 2);
        let sps_nalu_bytes = &sps_720_full[13..40]; // `00 00 00 01 67 ...`
        let mut pkt_a = [0x00u8; 188]; // PUSI=1: PES header + AUD only (NO SPS!)
        pkt_a[0] = 0x47;
        pkt_a[1] = 0x41;
        pkt_a[2] = 0x00;
        pkt_a[3] = 0x12;
        pkt_a[4..19].copy_from_slice(&[0x00, 0x00, 0x01, 0xE0, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x09, 0xF0]);
        let mut pkt_b = [0xFFu8; 188]; // PUSI=0 continuation carrying the replacement 1280x720 SPS!
        pkt_b[0] = 0x47;
        pkt_b[1] = 0x01; // PUSI=0, PID 0x0100
        pkt_b[2] = 0x00;
        pkt_b[3] = 0x13;
        pkt_b[4..4 + sps_nalu_bytes.len()].copy_from_slice(sps_nalu_bytes);
        // Reset proc_res back to 1920x1080 first, then send Packet A (PUSI=1) + Packet B (PUSI=0)
        proc_res.process_buffer_at(&make_avc_sps_pes(119, 67, 4, 2), Some(AnalysisMode::Mux), t0 + Duration::from_millis(80));
        proc_res.process_buffer_at(&pkt_a, Some(AnalysisMode::Mux), t0 + Duration::from_millis(120));
        proc_res.process_buffer_at(&pkt_b, Some(AnalysisMode::Mux), t0 + Duration::from_millis(120));
        match &proc_res.stats_manager.get(0x0100).unwrap().codec {
            Some(CodecInfo::Video(v)) => assert_eq!(
                (v.width, v.height),
                (1280, 720),
                "Replacement SPS in PUSI=0 continuation packet must refresh resolution (R19-P2-11)"
            ),
            other => panic!("expected 1280x720 video from continuation packet, got {:?}", other),
        }

        // --- Round 20 targeted regressions (R20-P2-09..20) ---

        // R20-P2-09: `reset_for_session_at` clears obsolete SDT service name (`Alpha`) so a
        // replacement publisher using the same TSID/Program 1 without SDT never inherits `Alpha`.
        let mut sdt_sec = vec![
            0x42, 0xF0, 0x00, // table_id=0x42 (SDT actual)
            0x00, 0x01, // ts_id=1
            0xC1, 0x00, 0x00,
            0x00, 0x01, 0xFF, // original_network_id=1, reserved
            0x00, 0x01, 0xFC, // service_id=1
            0x80, 0x0A, // running=4, descriptors_loop_length=10
            0x48, 0x08, 0x01, 0x00, 0x05, b'A', b'l', b'p', b'h', b'a',
        ];
        // Fix exact section_length = total_after_len_field + 4 CRC
        let sdt_len = (sdt_sec.len() - 3 + 4) as u16;
        sdt_sec[1] = 0xF0 | ((sdt_len >> 8) as u8 & 0x0F);
        sdt_sec[2] = (sdt_len & 0xFF) as u8;
        sdt_sec.extend_from_slice(&CRC_MPEG.checksum(&sdt_sec).to_be_bytes());
        let mut proc_sdt = PacketProcessor::with_analysis_mode(Some(AnalysisMode::Mux));
        proc_sdt.process_buffer_at(&wrap_psi_packet(0x0000, 0, &[&pat_1]), Some(AnalysisMode::Mux), t0);
        proc_sdt.process_buffer_at(&wrap_psi_packet(0x1000, 0, &[&pmt_1_sec]), Some(AnalysisMode::Mux), t0);
        proc_sdt.process_buffer_at(&wrap_psi_packet(0x0011, 0, &[&sdt_sec]), Some(AnalysisMode::Mux), t0);
        assert_eq!(proc_sdt.si_cache.get_service_name(1).as_deref(), Some("Alpha"));
        proc_sdt.reset_for_session_at(t0 + Duration::from_millis(100));
        proc_sdt.process_buffer_at(&wrap_psi_packet(0x0000, 0, &[&pat_1]), Some(AnalysisMode::Mux), t0 + Duration::from_millis(110));
        proc_sdt.process_buffer_at(&wrap_psi_packet(0x1000, 0, &[&pmt_1_sec]), Some(AnalysisMode::Mux), t0 + Duration::from_millis(110));
        assert_eq!(
            proc_sdt.si_cache.get_service_name(1),
            None,
            "Replacement publisher without SDT must not inherit prior publisher's SDT name (R20-P2-09)"
        );

        // R20-P2-10 + R20-P2-15: Explicit PMT PID reassignment (0x1000 -> 0x1001) during an
        // incomplete multi-section PAT v2 immediately retires old (1, 0x1000) timeout tracking
        // AND invalidates old 0x06 DVB Subtitle classification when PMT 0x1001 declares AC-3 0x6A!
        let mut proc_reassign = PacketProcessor::with_analysis_mode(Some(AnalysisMode::Tr101Priority12));
        for step in 0..=10u64 {
            let t = t0 + Duration::from_millis(step * 210);
            proc_reassign.process_buffer_at(&wrap_psi_packet(0x0000, (step as u8) & 0x0F, &[&pat_1]), Some(AnalysisMode::Tr101Priority12), t);
            proc_reassign.process_buffer_at(&wrap_psi_packet(0x1000, (step as u8) & 0x0F, &[&pmt_sub_sec]), Some(AnalysisMode::Tr101Priority12), t);
            proc_reassign.process_buffer_at(&make_pcr_pid_pkt(0x0110, 90_000 + step * 18_900), Some(AnalysisMode::Tr101Priority12), t);
        }
        proc_reassign.process_buffer_at(&ac3_pes_pkt, Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(2100));
        assert!(matches!(proc_reassign.stats_manager.get(0x0110).unwrap().codec, Some(CodecInfo::Subtitle(_))));
        // At 2.500s PAT v2 sec 0/1 moves Program 1 to PMT 0x1001 (sec 1/1 not yet arrived!)
        let pat_move_s0 = make_pat_section(1, 2, 0, 1, &[(1, 0x1001)]);
        let pat_move_s1 = make_pat_section(1, 2, 1, 1, &[(2, 0x2000)]);
        proc_reassign.process_buffer_at(&wrap_psi_packet(0x0000, 11, &[&pat_move_s0]), Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(2500));
        proc_reassign.process_buffer_at(&wrap_psi_packet(0x1001, 0, &[&pmt_ac3_v1]), Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(2510));
        proc_reassign.process_buffer_at(&make_pcr_pid_pkt(0x0110, 320_000), Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(2510));
        proc_reassign.process_buffer_at(&make_pcr_pid_pkt(0x0110, 325_000), Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(2610));
        proc_reassign.process_buffer_at(&wrap_psi_packet(0x0000, 12, &[&pat_move_s1]), Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(2650));
        proc_reassign.process_buffer_at(&ac3_pes_pkt, Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(2660));
        assert_eq!(
            proc_reassign.get_tr101_metrics().pmt_timeout,
            0,
            "Explicit PMT PID reassignment 0x1000->0x1001 during incomplete PAT must retire old deadline (R20-P2-10)"
        );
        match &proc_reassign.stats_manager.get(0x0110).unwrap().codec {
            Some(CodecInfo::Audio(a)) => assert_eq!(a.codec, "AC-3"),
            other => panic!("PMT PID migration 0x59->0x6A must reclassify to AC-3 (R20-P2-15), got {:?}", other),
        }

        // R20-P2-11: 150ms PCR outage whose first returning packet is a PMT migrating PCR
        // 0x0100 -> 0x0101 MUST still record the expired PCR repetition error!
        let mut proc_outage_pmt = PacketProcessor::with_analysis_mode(Some(AnalysisMode::Tr101Priority12));
        proc_outage_pmt.process_buffer_at(&wrap_psi_packet(0x0000, 0, &[&pat_1]), Some(AnalysisMode::Tr101Priority12), t0);
        proc_outage_pmt.process_buffer_at(&wrap_psi_packet(0x1000, 0, &[&pmt_1_sec]), Some(AnalysisMode::Tr101Priority12), t0);
        proc_outage_pmt.process_buffer_at(&make_pcr_pid_pkt(0x0100, 90_000), Some(AnalysisMode::Tr101Priority12), t0);
        // 150ms silence, then PMT moves PCR to 0x0101
        proc_outage_pmt.process_buffer_at(
            &wrap_psi_packet(0x1000, 1, &[&pmt_1_pcr101]),
            Some(AnalysisMode::Tr101Priority12),
            t0 + Duration::from_millis(150),
        );
        assert_eq!(
            proc_outage_pmt.get_tr101_metrics().pcr_repetition_errors,
            1,
            "150ms PCR outage must be counted before PMT retires old PCR PID (R20-P2-11)"
        );

        // R20-P2-12: Starting with `with_analysis_mode(Tr101Priority1)` and upgrading to
        // `Tr101Priority12` after 2s MUST rebase PCR deadlines with ZERO false PCR alarms!
        let mut proc_p1_up = PacketProcessor::with_analysis_mode(Some(AnalysisMode::Tr101Priority1));
        for step in 0..=10u64 {
            let t = t0 + Duration::from_millis(step * 200);
            proc_p1_up.process_buffer_at(&wrap_psi_packet(0x0000, (step as u8) & 0x0F, &[&pat_1]), Some(AnalysisMode::Tr101Priority1), t);
            proc_p1_up.process_buffer_at(&wrap_psi_packet(0x1000, (step as u8) & 0x0F, &[&pmt_1_sec]), Some(AnalysisMode::Tr101Priority1), t);
            proc_p1_up.process_buffer_at(&make_pcr_pid_pkt(0x0100, 90_000 + step * 18_000), Some(AnalysisMode::Tr101Priority1), t);
        }
        proc_p1_up.set_analysis_mode_at(Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(2050));
        proc_p1_up.process_buffer_at(&make_pcr_pid_pkt(0x0100, 300_000), Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(2060));
        assert_eq!(
            proc_p1_up.get_tr101_metrics().pcr_repetition_errors,
            0,
            "Upgrade from initial Tr101Priority1 to Tr101Priority12 must rebase PCR baseline (R20-P2-12)"
        );

        // R20-P2-13: Repeated `discontinuity_indicator = 1` packets WITHOUT PCR every 40ms
        // MUST NOT conceal total PCR absence!
        let mut disc_no_pcr = [0xFFu8; 188];
        disc_no_pcr[0] = 0x47;
        disc_no_pcr[1] = 0x01;
        disc_no_pcr[2] = 0x00;
        disc_no_pcr[3] = 0x20;
        disc_no_pcr[4] = 183;
        disc_no_pcr[5] = 0x80; // discontinuity_indicator=1, PCR_flag=0!
        let mut proc_disc_nopcr = PacketProcessor::with_analysis_mode(Some(AnalysisMode::Tr101Priority12));
        for step in 0..=40u64 {
            let t = t0 + Duration::from_millis(step * 40);
            if step % 5 == 0 {
                proc_disc_nopcr.process_buffer_at(&wrap_psi_packet(0x0000, ((step / 5) as u8) & 0x0F, &[&pat_1]), Some(AnalysisMode::Tr101Priority12), t);
                proc_disc_nopcr.process_buffer_at(&wrap_psi_packet(0x1000, ((step / 5) as u8) & 0x0F, &[&pmt_1_sec]), Some(AnalysisMode::Tr101Priority12), t);
            }
            proc_disc_nopcr.process_buffer_at(&disc_no_pcr, Some(AnalysisMode::Tr101Priority12), t);
        }
        assert!(
            proc_disc_nopcr.get_tr101_metrics().pcr_repetition_errors >= 1,
            "Repeated non-PCR discontinuity flags must NOT conceal PCR absence (R20-P2-13)"
        );

        // R20-P2-14: Genuine TSID 1 -> TSID 2 switch reusing video PID 0x0100 (PTS 10s -> 1s)
        // MUST clear obsolete PTS history so zero false `pts_errors` occur!
        let make_pts_pes_pkt = |pid: u16, cc: u8, pts_90k: u64| -> [u8; 188] {
            let mut pkt = [0xFFu8; 188];
            pkt[0] = 0x47;
            pkt[1] = 0x40 | ((pid >> 8) as u8 & 0x1F);
            pkt[2] = (pid & 0xFF) as u8;
            pkt[3] = 0x10 | (cc & 0x0F);
            pkt[4..13].copy_from_slice(&[0x00, 0x00, 0x01, 0xE0, 0x00, 0x00, 0x80, 0x80, 0x05]);
            pkt[13] = 0x21 | (((pts_90k >> 29) as u8) & 0x0E);
            pkt[14] = ((pts_90k >> 22) & 0xFF) as u8;
            pkt[15] = 0x01 | (((pts_90k >> 14) as u8) & 0xFE);
            pkt[16] = ((pts_90k >> 7) & 0xFF) as u8;
            pkt[17] = 0x01 | (((pts_90k << 1) as u8) & 0xFE);
            pkt
        };
        let mut proc_pts_ts = PacketProcessor::with_analysis_mode(Some(AnalysisMode::Tr101Priority12));
        proc_pts_ts.process_buffer_at(&wrap_psi_packet(0x0000, 0, &[&pat_1]), Some(AnalysisMode::Tr101Priority12), t0);
        proc_pts_ts.process_buffer_at(&wrap_psi_packet(0x1000, 0, &[&pmt_1_sec]), Some(AnalysisMode::Tr101Priority12), t0);
        proc_pts_ts.process_buffer_at(&make_pts_pes_pkt(0x0100, 0, 900_000), Some(AnalysisMode::Tr101Priority12), t0); // 10s
        proc_pts_ts.process_buffer_at(&wrap_psi_packet(0x0000, 1, &[&pat_ts2]), Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(20));
        proc_pts_ts.process_buffer_at(&wrap_psi_packet(0x1000, 1, &[&pmt_1_sec]), Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(20));
        proc_pts_ts.process_buffer_at(&make_pts_pes_pkt(0x0100, 1, 90_000), Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(30)); // 1s
        assert_eq!(
            proc_pts_ts.get_tr101_metrics().pts_errors,
            0,
            "Genuine TSID change must clear obsolete PTS history (R20-P2-14)"
        );

        // R20-P2-16: Replacement 1280x720 SPS appearing AFTER a 600-byte SEI (>512 bytes into PES)
        // MUST still refresh video resolution from 1920x1080 -> 1280x720!
        proc_res.process_buffer_at(&make_avc_sps_pes(119, 67, 4, 2), Some(AnalysisMode::Mux), t0 + Duration::from_millis(200));
        let mut long_es = Vec::new();
        long_es.extend_from_slice(&[0x00, 0x00, 0x01, 0xE0, 0x00, 0x00, 0x80, 0x00, 0x00]); // 9B PES hdr
        long_es.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x09, 0xF0]); // AUD
        long_es.extend_from_slice(&[0x00, 0x00, 0x00, 0x01, 0x06, 0x05]); // SEI header
        long_es.extend(std::iter::repeat_n(0x42u8, 600)); // 600-byte user-data SEI!
        long_es.extend_from_slice(sps_nalu_bytes); // 1280x720 SPS past byte 615!
        for (idx, chunk) in long_es.chunks(184).enumerate() {
            let mut p = [0xFFu8; 188];
            p[0] = 0x47;
            p[1] = if idx == 0 { 0x41 } else { 0x01 };
            p[2] = 0x00;
            p[3] = 0x10 | ((idx as u8) & 0x0F);
            p[4..4 + chunk.len()].copy_from_slice(chunk);
            proc_res.process_buffer_at(&p, Some(AnalysisMode::Mux), t0 + Duration::from_millis(240));
        }
        match &proc_res.stats_manager.get(0x0100).unwrap().codec {
            Some(CodecInfo::Video(v)) => assert_eq!(
                (v.width, v.height),
                (1280, 720),
                "SPS beyond 512-byte SEI prefix must still refresh resolution (R20-P2-16)"
            ),
            other => panic!("expected 1280x720 after 600B SEI, got {:?}", other),
        }

        // R20-P2-17 + R20-P2-19: AAC ADTS mid-stream config switch (44.1kHz stereo -> 48kHz mono,
        // and 7350 Hz / 8ch cfg=7) updates cached AudioInfo accurately!
        let make_adts_pes_pkt = |pid: u16, cc: u8, sr_idx: u8, ch_cfg: u8| -> [u8; 188] {
            let mut p = [0xFFu8; 188];
            p[0] = 0x47;
            p[1] = 0x40 | ((pid >> 8) as u8 & 0x1F);
            p[2] = (pid & 0xFF) as u8;
            p[3] = 0x10 | (cc & 0x0F);
            p[4..13].copy_from_slice(&[0x00, 0x00, 0x01, 0xC0, 0x00, 0x00, 0x80, 0x00, 0x00]);
            // 7-byte ADTS header (profile=1 LC, sr_idx, ch_cfg) + 4 payload bytes
            p[13] = 0xFF;
            p[14] = 0xF1;
            p[15] = (1 << 6) | ((sr_idx & 0x0F) << 2) | ((ch_cfg >> 2) & 0x01);
            p[16] = (ch_cfg & 0x03) << 6;
            p[17..24].copy_from_slice(&[0x01, 0x7F, 0xFC, 0x11, 0x22, 0x33, 0x44]);
            p
        };
        let pmt_aac = make_pmt_section(1, 0, 0x0101, &[(0x0F, 0x0101)]);
        let mut proc_aac = PacketProcessor::with_analysis_mode(Some(AnalysisMode::Mux));
        proc_aac.process_buffer_at(&wrap_psi_packet(0x0000, 0, &[&pat_1]), Some(AnalysisMode::Mux), t0);
        proc_aac.process_buffer_at(&wrap_psi_packet(0x1000, 0, &[&pmt_aac]), Some(AnalysisMode::Mux), t0);
        proc_aac.process_buffer_at(&make_adts_pes_pkt(0x0101, 0, 4, 2), Some(AnalysisMode::Mux), t0); // 44100 Hz, 2ch
        match &proc_aac.stats_manager.get(0x0101).unwrap().codec {
            Some(CodecInfo::Audio(a)) => assert_eq!((a.sample_rate, a.channels), (Some(44100), Some(2))),
            other => panic!("expected 44.1kHz stereo, got {:?}", other),
        }
        proc_aac.process_buffer_at(&make_adts_pes_pkt(0x0101, 1, 3, 1), Some(AnalysisMode::Mux), t0); // 48000 Hz, 1ch
        match &proc_aac.stats_manager.get(0x0101).unwrap().codec {
            Some(CodecInfo::Audio(a)) => assert_eq!(
                (a.sample_rate, a.channels),
                (Some(48000), Some(1)),
                "AAC mid-stream config change must update AudioInfo (R20-P2-17)"
            ),
            other => panic!("expected 48kHz mono, got {:?}", other),
        }
        proc_aac.process_buffer_at(&make_adts_pes_pkt(0x0101, 2, 12, 7), Some(AnalysisMode::Mux), t0); // 7350 Hz, 8ch
        match &proc_aac.stats_manager.get(0x0101).unwrap().codec {
            Some(CodecInfo::Audio(a)) => assert_eq!(
                (a.sample_rate, a.channels),
                (Some(7350), Some(8)),
                "ADTS sr_index=12 -> 7350 Hz and channel_cfg=7 -> 8 channels (R20-P2-19)"
            ),
            other => panic!("expected 7350 Hz 8ch, got {:?}", other),
        }

        // R20-P2-18: DVB AC-3 header with `acmod=010 (2/0 stereo), dsurmod=10, lfeon=0` (`0x50`)
        // MUST report 2 channels, NOT 3!
        let ac3_stereo_dsur = [0x0Bu8, 0x77, 0x00, 0x00, 0x00, 0x40, 0x50, 0x00, 0x00];
        let parsed_ac3 = crate::parsers::parse_ac3(&ac3_stereo_dsur).expect("valid AC-3");
        assert_eq!(parsed_ac3.sample_rate, Some(48000));
        assert_eq!(
            parsed_ac3.channels,
            Some(2),
            "AC-3 stereo with dsurmod=10 and lfeon=0 must report 2 channels (R20-P2-18)"
        );

        // R20-P2-20: First PCR sample MUST be included in 1-second null-rate denominator
        // (200 null / 1000 total including 1st PCR = exactly 20.000% -> 0 null_packet_rate_errors!).
        let mut proc_null = PacketProcessor::with_analysis_mode(Some(AnalysisMode::Tr101Priority12));
        proc_null.process_buffer_at(&wrap_psi_packet(0x0000, 0, &[&pat_1]), Some(AnalysisMode::Tr101Priority12), t0);
        proc_null.process_buffer_at(&wrap_psi_packet(0x1000, 0, &[&pmt_1_sec]), Some(AnalysisMode::Tr101Priority12), t0);
        // 1st PCR (packet 3 of 1000)
        proc_null.process_buffer_at(&make_pcr_pid_pkt(0x0100, 90_000), Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(10));
        let mut null_pkt = [0xFFu8; 188];
        null_pkt[0] = 0x47;
        null_pkt[1] = 0x1F;
        null_pkt[2] = 0xFF;
        null_pkt[3] = 0x10;
        for _ in 0..200 {
            proc_null.process_buffer_at(&null_pkt, Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(20));
        }
        for i in 0..797u64 {
            let mut data_pkt = [0x00u8; 188];
            data_pkt[0] = 0x47;
            data_pkt[1] = 0x01;
            data_pkt[2] = 0x00;
            data_pkt[3] = 0x10 | ((i as u8) & 0x0F);
            let ts = if i == 796 {
                t0 + Duration::from_millis(1000)
            } else {
                t0 + Duration::from_millis(30)
            };
            proc_null.process_buffer_at(&data_pkt, Some(AnalysisMode::Tr101Priority12), ts);
        }
        assert_eq!(
            proc_null.get_tr101_metrics().null_packet_rate_errors,
            0,
            "200/1000 = 20.000% including 1st PCR must NOT trigger >20% null_packet_rate_errors (R20-P2-20)"
        );

        // --- Round 21 targeted regressions (R21-P2-09..16, R21-P2-18) ---

        // R21-P2-09: Replacement PMT with `discontinuity_indicator=1` on PMT PID 0x1000 after
        // 150ms PCR outage on 0x0100 MUST still count the expired PCR repetition error!
        let mut proc_pmt_disc = PacketProcessor::with_analysis_mode(Some(AnalysisMode::Tr101Priority12));
        proc_pmt_disc.process_buffer_at(&wrap_psi_packet(0x0000, 0, &[&pat_1]), Some(AnalysisMode::Tr101Priority12), t0);
        proc_pmt_disc.process_buffer_at(&wrap_psi_packet(0x1000, 0, &[&pmt_1_sec]), Some(AnalysisMode::Tr101Priority12), t0);
        proc_pmt_disc.process_buffer_at(&make_pcr_pid_pkt(0x0100, 90_000), Some(AnalysisMode::Tr101Priority12), t0);
        let mut pmt_disc_pkt = [0xFFu8; 188];
        pmt_disc_pkt[0..7].copy_from_slice(&[0x47, 0x50, 0x00, 0x31, 1, 0x80, 0x00]); // AFC=3, ad_len=1, disc=1, ptr=0
        pmt_disc_pkt[7..7 + pmt_1_pcr101.len()].copy_from_slice(&pmt_1_pcr101);
        proc_pmt_disc.process_buffer_at(&pmt_disc_pkt, Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(150));
        assert_eq!(
            proc_pmt_disc.get_tr101_metrics().pcr_repetition_errors,
            1,
            "Discontinuity flag on PMT PID must NOT conceal expired PCR outage on 0x0100 (R21-P2-09)"
        );

        // R21-P2-10: Repeated `discontinuity=1, PCR_flag=1, PCR_extension=511 (>299)` packets
        // every 40ms MUST NOT postpone PCR absence detection!
        let mut bad_ext_pcr = make_pcr_pid_pkt(0x0100, 90_000);
        bad_ext_pcr[5] = 0x90; // disc=1 + PCR_flag=1
        bad_ext_pcr[10] |= 0x01; // ext bit 8 = 1
        bad_ext_pcr[11] = 0xFF;  // ext = 511 (> 299!)
        let mut proc_bad_ext = PacketProcessor::with_analysis_mode(Some(AnalysisMode::Tr101Priority12));
        for step in 0..=40u64 {
            let t = t0 + Duration::from_millis(step * 40);
            if step % 5 == 0 {
                proc_bad_ext.process_buffer_at(&wrap_psi_packet(0x0000, ((step / 5) as u8) & 0x0F, &[&pat_1]), Some(AnalysisMode::Tr101Priority12), t);
                proc_bad_ext.process_buffer_at(&wrap_psi_packet(0x1000, ((step / 5) as u8) & 0x0F, &[&pmt_1_sec]), Some(AnalysisMode::Tr101Priority12), t);
            }
            proc_bad_ext.process_buffer_at(&bad_ext_pcr, Some(AnalysisMode::Tr101Priority12), t);
        }
        assert!(
            proc_bad_ext.get_tr101_metrics().pcr_repetition_errors >= 1,
            "Invalid PCR extension >299 with discontinuity=1 must NOT suppress missing-PCR detection (R21-P2-10)"
        );

        // R21-P2-11: Fractional 100.5ms PCR repetition gap (2,713,500 ticks) delivered within
        // 50ms wall-clock MUST be flagged (no integer truncation to 100ms)!
        let mut proc_frac_pcr = PacketProcessor::with_analysis_mode(Some(AnalysisMode::Tr101Priority12));
        proc_frac_pcr.process_buffer_at(&wrap_psi_packet(0x0000, 0, &[&pat_1]), Some(AnalysisMode::Tr101Priority12), t0);
        proc_frac_pcr.process_buffer_at(&wrap_psi_packet(0x1000, 0, &[&pmt_1_sec]), Some(AnalysisMode::Tr101Priority12), t0);
        proc_frac_pcr.process_buffer_at(&make_pcr_pid_pkt(0x0100, 90_000), Some(AnalysisMode::Tr101Priority12), t0);
        // +9045 base ticks = 9045 * 300 = 2,713,500 ticks = 100.5 ms!
        proc_frac_pcr.process_buffer_at(&make_pcr_pid_pkt(0x0100, 99_045), Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(50));
        assert_eq!(
            proc_frac_pcr.get_tr101_metrics().pcr_repetition_errors,
            1,
            "100.5ms PCR stream-clock delta must trigger pcr_repetition_errors (R21-P2-11)"
        );

        // R21-P2-12: Valid clock discontinuity on separate PCR PID 0x0101 MUST rebase PTS history
        // for the program's video PID 0x0100 (10s -> 1s = 0 pts_errors)!
        let mut proc_sep_pcr_disc = PacketProcessor::with_analysis_mode(Some(AnalysisMode::Tr101Priority12));
        proc_sep_pcr_disc.process_buffer_at(&wrap_psi_packet(0x0000, 0, &[&pat_1]), Some(AnalysisMode::Tr101Priority12), t0);
        proc_sep_pcr_disc.process_buffer_at(&wrap_psi_packet(0x1000, 0, &[&pmt_1_pcr101]), Some(AnalysisMode::Tr101Priority12), t0);
        proc_sep_pcr_disc.process_buffer_at(&make_pcr_pid_pkt(0x0101, 900_000), Some(AnalysisMode::Tr101Priority12), t0);
        proc_sep_pcr_disc.process_buffer_at(&make_pts_pes_pkt(0x0100, 0, 900_000), Some(AnalysisMode::Tr101Priority12), t0);
        let mut pcr101_disc = make_pcr_pid_pkt(0x0101, 90_000);
        pcr101_disc[5] = 0x90; // disc=1 + PCR_flag=1
        proc_sep_pcr_disc.process_buffer_at(&pcr101_disc, Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(20));
        proc_sep_pcr_disc.process_buffer_at(&make_pts_pes_pkt(0x0100, 1, 90_000), Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(25));
        assert_eq!(
            proc_sep_pcr_disc.get_tr101_metrics().pts_errors,
            0,
            "Separate PCR PID discontinuity must rebase associated program video PTS (R21-P2-12)"
        );

        // R21-P2-13: Genuine TSID 1 -> TSID 2 switch to a clear multiplex without CAT MUST clear
        // `last_cat_seen` so zero false `cat_timeout` occurs!
        let mut cat_sec = vec![0x01, 0xB0, 0x09, 0xFF, 0xFF, 0xC1, 0x00, 0x00];
        cat_sec.extend_from_slice(&CRC_MPEG.checksum(&cat_sec).to_be_bytes());
        let mut proc_cat_ts = PacketProcessor::with_analysis_mode(Some(AnalysisMode::Tr101Priority12));
        proc_cat_ts.process_buffer_at(&wrap_psi_packet(0x0000, 0, &[&pat_1]), Some(AnalysisMode::Tr101Priority12), t0);
        proc_cat_ts.process_buffer_at(&wrap_psi_packet(0x1000, 0, &[&pmt_1_sec]), Some(AnalysisMode::Tr101Priority12), t0);
        proc_cat_ts.process_buffer_at(&wrap_psi_packet(0x0001, 0, &[&cat_sec]), Some(AnalysisMode::Tr101Priority12), t0);
        // Switch immediately to clear TSID 2 (no CAT) and run past 2.5s
        for step in 1..=12u64 {
            let t = t0 + Duration::from_millis(step * 210);
            proc_cat_ts.process_buffer_at(&wrap_psi_packet(0x0000, (step as u8) & 0x0F, &[&pat_ts2]), Some(AnalysisMode::Tr101Priority12), t);
            proc_cat_ts.process_buffer_at(&wrap_psi_packet(0x1000, (step as u8) & 0x0F, &[&pmt_1_sec]), Some(AnalysisMode::Tr101Priority12), t);
        }
        assert_eq!(
            proc_cat_ts.get_tr101_metrics().cat_timeout,
            0,
            "Genuine TSID switch to clear multiplex must clear prior CAT deadline (R21-P2-13)"
        );

        // R21-P2-15: Exact-7-byte ADTS header in PES-start packet AND 4+3 split ADTS header across
        // two TS packets MUST both refresh AAC metadata (44.1kHz stereo -> 48kHz mono -> 32kHz 2ch)!
        // Case A: Exact 7 bytes of ADTS header in Packet 1 (AFC=3 stuffing leaves 9B PES + 7B ADTS = 16B)
        let mut p_adts_exact7 = [0xFFu8; 188];
        p_adts_exact7[0..6].copy_from_slice(&[0x47, 0x41, 0x01, 0x33, 188 - 5 - 16, 0x00]);
        let off7 = 188 - 16;
        p_adts_exact7[off7..off7 + 9].copy_from_slice(&[0x00, 0x00, 0x01, 0xC0, 0x00, 0x00, 0x80, 0x00, 0x00]);
        // 48kHz (sr_idx=3) mono (ch=1) 7-byte ADTS header at exact end of packet
        p_adts_exact7[off7 + 9..off7 + 16].copy_from_slice(&[0xFF, 0xF1, (1 << 6) | (3 << 2), 1 << 6, 0x01, 0x7F, 0xFC]);
        proc_aac.process_buffer_at(&make_adts_pes_pkt(0x0101, 2, 4, 2), Some(AnalysisMode::Mux), t0);
        proc_aac.process_buffer_at(&p_adts_exact7, Some(AnalysisMode::Mux), t0);
        match &proc_aac.stats_manager.get(0x0101).unwrap().codec {
            Some(CodecInfo::Audio(a)) => assert_eq!((a.sample_rate, a.channels), (Some(48000), Some(1)), "Exact 7-byte ADTS header at TS packet end must refresh AAC (R21-P2-15)"),
            other => panic!("expected 48kHz mono from exact-7B ADTS, got {:?}", other),
        }
        // Case B: Split ADTS header (first 4 bytes in Packet 1, remaining 3 bytes in Packet 2) -> 32kHz (sr_idx=5), 2ch!
        let mut p_adts_sp1 = [0xFFu8; 188];
        p_adts_sp1[0..6].copy_from_slice(&[0x47, 0x41, 0x01, 0x34, 188 - 5 - 13, 0x00]);
        let off_sp = 188 - 13;
        p_adts_sp1[off_sp..off_sp + 9].copy_from_slice(&[0x00, 0x00, 0x01, 0xC0, 0x00, 0x00, 0x80, 0x00, 0x00]);
        p_adts_sp1[off_sp + 9..off_sp + 13].copy_from_slice(&[0xFF, 0xF1, (1 << 6) | (5 << 2), 2 << 6]);
        let mut p_adts_sp2 = [0xFFu8; 188];
        p_adts_sp2[0..4].copy_from_slice(&[0x47, 0x01, 0x01, 0x15]);
        p_adts_sp2[4..11].copy_from_slice(&[0x01, 0x7F, 0xFC, 0x11, 0x22, 0x33, 0x44]);
        proc_aac.process_buffer_at(&p_adts_sp1, Some(AnalysisMode::Mux), t0);
        proc_aac.process_buffer_at(&p_adts_sp2, Some(AnalysisMode::Mux), t0);
        match &proc_aac.stats_manager.get(0x0101).unwrap().codec {
            Some(CodecInfo::Audio(a)) => assert_eq!((a.sample_rate, a.channels), (Some(32000), Some(2)), "Split-packet ADTS header must refresh AAC (R21-P2-15)"),
            other => panic!("expected 32kHz stereo from split ADTS, got {:?}", other),
        }

        // R21-P2-16: LOAS-framed AAC-LATM (`56 E0 64` = sync 0x2B7 + 13-bit length 100) followed
        // by AudioMuxElement (`useSameStreamMux=0, audioMuxVersion=0, allStreamsSameTime=1,
        // numSubFrames=0, numProgram=0, numLayer=0, AOT=2 LC, sr_idx=3 48kHz, ch=2`) MUST parse!
        // Bits after byte 3 (24 bits):
        //   0 (useSame=0) | 0 (ver=0) | 1 (sameTime=1) | 000000 (sub=0) | 0000 (prog=0) | 000 (layer=0)
        //   | 00010 (AOT=2) | 0011 (sr=3 -> 48kHz) | 0010 (ch=2) = 29 bits -> 4 bytes:
        //   byte3 = 0b0010_0000 = 0x20, byte4 = 0b0000_0000 = 0x00,
        //   byte5 = 0b0001_0001 = 0x11, byte6 = 0b1001_0000 = 0x90
        let loas_latm = [0x56u8, 0xE0, 0x64, 0x20, 0x00, 0x11, 0x90, 0x00];
        let parsed_latm = parse_audio_codec(0x11, &loas_latm).expect("LOAS LATM with length=100 must parse (R21-P2-16)");
        assert_eq!(parsed_latm.codec, "AAC");
        assert_eq!(parsed_latm.sample_rate, Some(48000));
        assert_eq!(parsed_latm.channels, Some(2));

        // --- Round 22 targeted regressions (R22-P2-11..17, R22-P2-19) ---

        // R22-P2-11: TEI=1 packet carrying `discontinuity_indicator=1` MUST NOT clear valid PTS history!
        let mut proc_tei_disc = PacketProcessor::with_analysis_mode(Some(AnalysisMode::Tr101Priority12));
        proc_tei_disc.process_buffer_at(&wrap_psi_packet(0x0000, 0, &[&pat_1]), Some(AnalysisMode::Tr101Priority12), t0);
        proc_tei_disc.process_buffer_at(&wrap_psi_packet(0x1000, 0, &[&pmt_1_sec]), Some(AnalysisMode::Tr101Priority12), t0);
        proc_tei_disc.process_buffer_at(&make_pts_pes_pkt(0x0100, 0, 900_000), Some(AnalysisMode::Tr101Priority12), t0);
        let mut tei_disc_pkt = [0xFFu8; 188];
        tei_disc_pkt[0..6].copy_from_slice(&[0x47, 0x81, 0x00, 0x20, 183, 0x80]); // TEI=1 + disc=1!
        proc_tei_disc.process_buffer_at(&tei_disc_pkt, Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(10));
        proc_tei_disc.process_buffer_at(&make_pts_pes_pkt(0x0100, 1, 90_000), Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(20));
        assert_eq!(
            proc_tei_disc.get_tr101_metrics().pts_errors,
            1,
            "TEI-corrupted discontinuity flag must NOT erase prior PTS history (R22-P2-11)"
        );

        // R22-P2-12: Split 13+1 video PTS PES header AND split AAC PES header with 20 stuffing
        // bytes across two TS packets MUST still evaluate PTS errors and refresh AAC metadata!
        let mut split_pts_1 = [0xFFu8; 188];
        split_pts_1[0..6].copy_from_slice(&[0x47, 0x41, 0x00, 0x32, 188 - 5 - 13, 0x00]); // leaves exact 13 bytes!
        let off13 = 188 - 13;
        let pts_1s = 90_000u64;
        split_pts_1[off13..off13 + 9].copy_from_slice(&[0x00, 0x00, 0x01, 0xE0, 0x00, 0x00, 0x80, 0x80, 0x05]);
        split_pts_1[off13 + 9] = 0x21 | (((pts_1s >> 29) as u8) & 0x0E);
        split_pts_1[off13 + 10] = ((pts_1s >> 22) & 0xFF) as u8;
        split_pts_1[off13 + 11] = 0x01 | (((pts_1s >> 14) as u8) & 0xFE);
        split_pts_1[off13 + 12] = ((pts_1s >> 7) & 0xFF) as u8;
        let mut split_pts_2 = [0xFFu8; 188];
        split_pts_2[0..4].copy_from_slice(&[0x47, 0x01, 0x00, 0x13]);
        split_pts_2[4] = 0x01 | (((pts_1s << 1) as u8) & 0xFE); // 14th byte of PTS header!
        let mut proc_split_pts = PacketProcessor::with_analysis_mode(Some(AnalysisMode::Tr101Priority12));
        proc_split_pts.process_buffer_at(&wrap_psi_packet(0x0000, 0, &[&pat_1]), Some(AnalysisMode::Tr101Priority12), t0);
        proc_split_pts.process_buffer_at(&wrap_psi_packet(0x1000, 0, &[&pmt_1_sec]), Some(AnalysisMode::Tr101Priority12), t0);
        proc_split_pts.process_buffer_at(&make_pts_pes_pkt(0x0100, 0, 900_000), Some(AnalysisMode::Tr101Priority12), t0);
        proc_split_pts.process_buffer_at(&split_pts_1, Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(20));
        proc_split_pts.process_buffer_at(&split_pts_2, Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(20));
        assert_eq!(
            proc_split_pts.get_tr101_metrics().pts_errors,
            1,
            "Split 13+1 video PTS PES header must still detect backward PTS error (R22-P2-12)"
        );
        // Split AAC PES header with 20 stuffing bytes spilling into Packet 2 before 44.1kHz mono ADTS
        let mut aac_stuff_1 = [0xFFu8; 188];
        aac_stuff_1[0..6].copy_from_slice(&[0x47, 0x41, 0x01, 0x36, 188 - 5 - 11, 0x00]); // 9B hdr + 2B of 20B stuffing
        let offs = 188 - 11;
        aac_stuff_1[offs..offs + 9].copy_from_slice(&[0x00, 0x00, 0x01, 0xC0, 0x00, 0x00, 0x80, 0x00, 20]);
        let mut aac_stuff_2 = [0xFFu8; 188];
        aac_stuff_2[0..4].copy_from_slice(&[0x47, 0x01, 0x01, 0x17]);
        // 18 remaining PES stuffing bytes at [4..22], then 44.1kHz (sr=4) mono (ch=1) ADTS at [22..29]
        aac_stuff_2[22..29].copy_from_slice(&[0xFF, 0xF1, (1 << 6) | (4 << 2), 1 << 6, 0x01, 0x7F, 0xFC]);
        proc_aac.process_buffer_at(&aac_stuff_1, Some(AnalysisMode::Mux), t0);
        proc_aac.process_buffer_at(&aac_stuff_2, Some(AnalysisMode::Mux), t0);
        match &proc_aac.stats_manager.get(0x0101).unwrap().codec {
            Some(CodecInfo::Audio(a)) => assert_eq!((a.sample_rate, a.channels), (Some(44100), Some(1)), "AAC ADTS after 18 continuation PES stuffing bytes must refresh (R22-P2-12)"),
            other => panic!("expected 44.1kHz mono after split PES stuffing, got {:?}", other),
        }

        // R22-P2-13: Retiring video PID 0x0100 from Program 1 then reassigning 0x0100 to Program 2
        // MUST prune old PTS history so Program 2 starting at PTS=1s has 0 `pts_errors`!
        let pat_p1_p2 = make_pat_section(1, 0, 0, 0, &[(1, 0x1000), (2, 0x2000)]);
        let pmt_p1_rm100 = make_pmt_section(1, 1, 0x0102, &[(0x1B, 0x0102)]);
        let pmt_p2_add100 = make_pmt_section(2, 0, 0x0100, &[(0x1B, 0x0100)]);
        let mut proc_pid_re = PacketProcessor::with_analysis_mode(Some(AnalysisMode::Tr101Priority12));
        proc_pid_re.process_buffer_at(&wrap_psi_packet(0x0000, 0, &[&pat_p1_p2]), Some(AnalysisMode::Tr101Priority12), t0);
        proc_pid_re.process_buffer_at(&wrap_psi_packet(0x1000, 0, &[&pmt_1_sec]), Some(AnalysisMode::Tr101Priority12), t0);
        proc_pid_re.process_buffer_at(&make_pts_pes_pkt(0x0100, 0, 900_000), Some(AnalysisMode::Tr101Priority12), t0);
        // Retire 0x0100 from Program 1, then declare 0x0100 in Program 2 with PTS=1s
        proc_pid_re.process_buffer_at(&wrap_psi_packet(0x1000, 1, &[&pmt_p1_rm100]), Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(20));
        proc_pid_re.process_buffer_at(&wrap_psi_packet(0x2000, 0, &[&pmt_p2_add100]), Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(25));
        proc_pid_re.process_buffer_at(&make_pts_pes_pkt(0x0100, 1, 90_000), Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(30));
        assert_eq!(
            proc_pid_re.get_tr101_metrics().pts_errors,
            0,
            "Retired ES PID reassigned to another program must not inherit prior PTS history (R22-P2-13)"
        );

        // R22-P2-14: Interleaved splice_countdown on two independent PIDs (0x0100: 5->4, 0x0200: 20->19)
        // MUST produce 0 `splice_count_errors`!
        let make_splice_pkt = |pid: u16, cc: u8, countdown: i8| -> [u8; 188] {
            let mut p = [0xFFu8; 188];
            p[0] = 0x47;
            p[1] = (pid >> 8) as u8 & 0x1F;
            p[2] = (pid & 0xFF) as u8;
            p[3] = 0x20 | (cc & 0x0F);
            p[4] = 183;
            p[5] = 0x04; // splicing_point_flag = 1
            p[6] = countdown as u8;
            p
        };
        let mut proc_splice = PacketProcessor::with_analysis_mode(Some(AnalysisMode::Tr101));
        proc_splice.process_buffer_at(&make_splice_pkt(0x0100, 0, 5), Some(AnalysisMode::Tr101), t0);
        proc_splice.process_buffer_at(&make_splice_pkt(0x0200, 0, 20), Some(AnalysisMode::Tr101), t0);
        proc_splice.process_buffer_at(&make_splice_pkt(0x0100, 0, 4), Some(AnalysisMode::Tr101), t0);
        proc_splice.process_buffer_at(&make_splice_pkt(0x0200, 0, 19), Some(AnalysisMode::Tr101), t0);
        assert_eq!(
            proc_splice.get_tr101_metrics().splice_count_errors,
            0,
            "Independent PID splice countdowns must not contaminate each other (R22-P2-14)"
        );

        // R22-P2-15: Standard ISO 13818-1 TSDT PID `0x0002` MUST produce 0 `pid_errors`!
        let mut tsdt_pkt = [0xFFu8; 188];
        tsdt_pkt[0..4].copy_from_slice(&[0x47, 0x40, 0x02, 0x10]);
        proc_splice.process_buffer_at(&tsdt_pkt, Some(AnalysisMode::Tr101Priority1), t0);
        assert_eq!(
            proc_splice.get_tr101_metrics().pid_errors,
            0,
            "Valid TSDT PID 0x0002 must not trigger reserved-PID errors (R22-P2-15)"
        );

        // R22-P2-16 + R22-P2-17: Split LOAS LATM (3B LOAS hdr in Pkt1, AudioMuxElement in Pkt2)
        // AND exact-4B MP2 / exact-8B AC-3 headers MUST refresh cached audio metadata!
        let pmt_latm = make_pmt_section(1, 0, 0x0102, &[(0x11, 0x0102)]);
        let mut proc_latm = PacketProcessor::with_analysis_mode(Some(AnalysisMode::Mux));
        proc_latm.process_buffer_at(&wrap_psi_packet(0x0000, 0, &[&pat_1]), Some(AnalysisMode::Mux), t0);
        proc_latm.process_buffer_at(&wrap_psi_packet(0x1000, 0, &[&pmt_latm]), Some(AnalysisMode::Mux), t0);
        // Initial 44.1kHz stereo LATM (sr_idx=4 -> byte5=0x12, byte6=0x10)
        let mut latm_44 = [0xFFu8; 188];
        latm_44[0..4].copy_from_slice(&[0x47, 0x41, 0x02, 0x10]);
        latm_44[4..13].copy_from_slice(&[0x00, 0x00, 0x01, 0xC0, 0x00, 0x00, 0x80, 0x00, 0x00]);
        latm_44[13..21].copy_from_slice(&[0x56, 0xE0, 0x64, 0x20, 0x00, 0x12, 0x10, 0x00]);
        proc_latm.process_buffer_at(&latm_44, Some(AnalysisMode::Mux), t0);
        // Split 48kHz stereo LATM: 3-byte LOAS header at exact end of Pkt1, AudioMuxElement in Pkt2!
        let mut latm_sp1 = [0xFFu8; 188];
        latm_sp1[0..6].copy_from_slice(&[0x47, 0x41, 0x02, 0x31, 188 - 5 - 12, 0x00]);
        let off_l = 188 - 12;
        latm_sp1[off_l..off_l + 9].copy_from_slice(&[0x00, 0x00, 0x01, 0xC0, 0x00, 0x00, 0x80, 0x00, 0x00]);
        latm_sp1[off_l + 9..off_l + 12].copy_from_slice(&[0x56, 0xE0, 0x64]);
        let mut latm_sp2 = [0xFFu8; 188];
        latm_sp2[0..4].copy_from_slice(&[0x47, 0x01, 0x02, 0x12]);
        latm_sp2[4..9].copy_from_slice(&[0x20, 0x00, 0x11, 0x90, 0x00]);
        proc_latm.process_buffer_at(&latm_sp1, Some(AnalysisMode::Mux), t0);
        proc_latm.process_buffer_at(&latm_sp2, Some(AnalysisMode::Mux), t0);
        match &proc_latm.stats_manager.get(0x0102).unwrap().codec {
            Some(CodecInfo::Audio(a)) => assert_eq!(a.sample_rate, Some(48000), "Split LOAS LATM must refresh sample_rate (R22-P2-16)"),
            other => panic!("expected 48kHz LATM after split LOAS, got {:?}", other),
        }
        // Exact 4-byte MP2 header (48kHz MPEG-1 Layer II stereo = FF FC 84 00) & exact 8-byte AC-3 (48kHz stereo)
        assert_eq!(parse_audio_codec(0x03, &[0xFF, 0xFC, 0x84, 0x00]).unwrap().sample_rate, Some(48000));
        assert_eq!(parse_audio_codec(0x81, &[0x0B, 0x77, 0x00, 0x00, 0x00, 0x40, 0x50, 0x00]).unwrap().sample_rate, Some(48000));

        // R22-P2-19: DVB 3-byte character-table selector `10 00 01 43 61 66 E9` MUST decode `"Café"`!
        let mut sdt_cafe = vec![
            0x42, 0xF0, 0x00, 0x00, 0x01, 0xC1, 0x00, 0x00,
            0x00, 0x01, 0xFF, 0x00, 0x01, 0xFC, 0x80, 0x0C,
            0x48, 0x0A, 0x01, 0x00, 0x07, 0x10, 0x00, 0x01, 0x43, 0x61, 0x66, 0xE9,
        ];
        let cl = (sdt_cafe.len() - 3 + 4) as u16;
        sdt_cafe[1] = 0xF0 | ((cl >> 8) as u8 & 0x0F);
        sdt_cafe[2] = (cl & 0xFF) as u8;
        sdt_cafe.extend_from_slice(&CRC_MPEG.checksum(&sdt_cafe).to_be_bytes());
        let mut proc_cafe = PacketProcessor::with_analysis_mode(Some(AnalysisMode::Mux));
        proc_cafe.process_buffer_at(&wrap_psi_packet(0x0000, 0, &[&pat_1]), Some(AnalysisMode::Mux), t0);
        proc_cafe.process_buffer_at(&wrap_psi_packet(0x0011, 0, &[&sdt_cafe]), Some(AnalysisMode::Mux), t0);
        assert_eq!(
            proc_cafe.si_cache.get_service_name(1).as_deref(),
            Some("Café"),
            "DVB 3-byte charset selector 10 00 01 must decode 'Café' without control chars (R22-P2-19)"
        );

        // --- Round 23 targeted regressions (R23-P2-03, R23-P2-04) ---

        // R23-P2-03: TEI-marked continuation OR dropped continuation (CC break) during a split
        // 9-byte PES header MUST invalidate incomplete PES assembly instead of fabricating PTS=0
        // from unrelated ES bytes `21 00 01 00 01`, then cleanly resynchronize at the next PUSI!
        let mut pes9_start = [0xFFu8; 188];
        pes9_start[0..6].copy_from_slice(&[0x47, 0x41, 0x00, 0x31, 188 - 5 - 9, 0x00]); // CC=1, exact 9B PES hdr
        pes9_start[188 - 9..188].copy_from_slice(&[0x00, 0x00, 0x01, 0xE0, 0x00, 0x00, 0x80, 0x80, 0x05]);
        let mut tei_cont = [0xFFu8; 188];
        tei_cont[0..4].copy_from_slice(&[0x47, 0x81, 0x00, 0x12]); // TEI=1, CC=2
        let mut es_looks_like_pts0 = [0xFFu8; 188];
        es_looks_like_pts0[0..4].copy_from_slice(&[0x47, 0x01, 0x00, 0x13]); // PUSI=0, CC=3
        es_looks_like_pts0[4..9].copy_from_slice(&[0x21, 0x00, 0x01, 0x00, 0x01]); // decodes as PTS=0 if misparsed!

        // Case A: TEI continuation
        let mut proc_pes_tei = PacketProcessor::with_analysis_mode(Some(AnalysisMode::Tr101Priority12));
        proc_pes_tei.process_buffer_at(&wrap_psi_packet(0x0000, 0, &[&pat_1]), Some(AnalysisMode::Tr101Priority12), t0);
        proc_pes_tei.process_buffer_at(&wrap_psi_packet(0x1000, 0, &[&pmt_1_sec]), Some(AnalysisMode::Tr101Priority12), t0);
        proc_pes_tei.process_buffer_at(&make_pts_pes_pkt(0x0100, 0, 900_000), Some(AnalysisMode::Tr101Priority12), t0);
        proc_pes_tei.process_buffer_at(&pes9_start, Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(20));
        proc_pes_tei.process_buffer_at(&tei_cont, Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(20));
        proc_pes_tei.process_buffer_at(&es_looks_like_pts0, Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(20));
        assert_eq!(
            proc_pes_tei.get_tr101_metrics().pts_errors,
            0,
            "TEI continuation during split PES header must NOT fabricate PTS=0 from ES bytes (R23-P2-03)"
        );
        // Resynchronize on next PUSI with genuine backward jump -> MUST detect 1 PTS error
        proc_pes_tei.process_buffer_at(&make_pts_pes_pkt(0x0100, 4, 90_000), Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(40));
        assert_eq!(proc_pes_tei.get_tr101_metrics().pts_errors, 1, "Next PUSI must resynchronize PTS checking (R23-P2-03)");

        // Case B: Dropped continuation (CC jumps 1 -> 3 without TEI)
        let mut proc_pes_drop = PacketProcessor::with_analysis_mode(Some(AnalysisMode::Tr101Priority12));
        proc_pes_drop.process_buffer_at(&wrap_psi_packet(0x0000, 0, &[&pat_1]), Some(AnalysisMode::Tr101Priority12), t0);
        proc_pes_drop.process_buffer_at(&wrap_psi_packet(0x1000, 0, &[&pmt_1_sec]), Some(AnalysisMode::Tr101Priority12), t0);
        proc_pes_drop.process_buffer_at(&make_pts_pes_pkt(0x0100, 0, 900_000), Some(AnalysisMode::Tr101Priority12), t0);
        proc_pes_drop.process_buffer_at(&pes9_start, Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(20));
        proc_pes_drop.process_buffer_at(&es_looks_like_pts0, Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(20));
        assert_eq!(
            proc_pes_drop.get_tr101_metrics().pts_errors,
            0,
            "Dropped continuation (CC gap) during split PES header must NOT fabricate PTS=0 (R23-P2-03)"
        );

        // R23-P2-04: Non-frame-aligned MP2 PES starting with >=32 bytes of preceding frame (and
        // cross-packet rolling window past offset 175) MUST refresh cached 44.1kHz -> 48kHz -> 32kHz!
        let pmt_mp2 = make_pmt_section(1, 0, 0x0103, &[(0x03, 0x0103)]);
        let mut proc_mp2 = PacketProcessor::with_analysis_mode(Some(AnalysisMode::Mux));
        proc_mp2.process_buffer_at(&wrap_psi_packet(0x0000, 0, &[&pat_1]), Some(AnalysisMode::Mux), t0);
        proc_mp2.process_buffer_at(&wrap_psi_packet(0x1000, 0, &[&pmt_mp2]), Some(AnalysisMode::Mux), t0);
        // Initial 44.1kHz stereo MP2 (FF FC 80 00)
        let mut mp2_44 = [0x00u8; 188];
        mp2_44[0..4].copy_from_slice(&[0x47, 0x41, 0x03, 0x10]);
        mp2_44[4..13].copy_from_slice(&[0x00, 0x00, 0x01, 0xC0, 0x00, 0x00, 0x80, 0x00, 0x00]);
        mp2_44[13..17].copy_from_slice(&[0xFF, 0xFC, 0x80, 0x00]);
        proc_mp2.process_buffer_at(&mp2_44, Some(AnalysisMode::Mux), t0);
        assert_eq!(
            match &proc_mp2.stats_manager.get(0x0103).unwrap().codec {
                Some(CodecInfo::Audio(a)) => a.sample_rate,
                _ => None,
            },
            Some(44100)
        );
        // Non-frame-aligned 48kHz MP2 header at ES offset 32 (past old 24-byte prefix limit!)
        let mut mp2_48_off32 = [0x00u8; 188];
        mp2_48_off32[0..4].copy_from_slice(&[0x47, 0x41, 0x03, 0x11]);
        mp2_48_off32[4..13].copy_from_slice(&[0x00, 0x00, 0x01, 0xC0, 0x00, 0x00, 0x80, 0x00, 0x00]);
        mp2_48_off32[13 + 32..13 + 36].copy_from_slice(&[0xFF, 0xFC, 0x84, 0x00]); // 48kHz MP2 at offset 32
        proc_mp2.process_buffer_at(&mp2_48_off32, Some(AnalysisMode::Mux), t0);
        match &proc_mp2.stats_manager.get(0x0103).unwrap().codec {
            Some(CodecInfo::Audio(a)) => assert_eq!(a.sample_rate, Some(48000), "Non-frame-aligned MP2 header at ES offset 32 must refresh (R23-P2-04)"),
            other => panic!("expected 48kHz MP2 from offset 32, got {:?}", other),
        }
        // Cross-packet rolling window: 173 bytes of 0x00 + first 2 bytes of 32kHz MP2 at end of Pkt1,
        // remaining 2 bytes at start of Pkt2 -> MUST refresh to 32kHz with bounded tail buffer!
        let mut mp2_roll1 = [0x00u8; 188];
        mp2_roll1[0..4].copy_from_slice(&[0x47, 0x41, 0x03, 0x12]);
        mp2_roll1[4..13].copy_from_slice(&[0x00, 0x00, 0x01, 0xC0, 0x00, 0x00, 0x80, 0x00, 0x00]);
        mp2_roll1[186..188].copy_from_slice(&[0xFF, 0xFC]); // split across TS boundary at ES offset 173!
        let mut mp2_roll2 = [0x00u8; 188];
        mp2_roll2[0..4].copy_from_slice(&[0x47, 0x01, 0x03, 0x13]);
        mp2_roll2[4..6].copy_from_slice(&[0x88, 0x00]); // 32kHz stereo MP2 completion
        proc_mp2.process_buffer_at(&mp2_roll1, Some(AnalysisMode::Mux), t0);
        assert!(
            proc_mp2.stats_manager.get(0x0103).unwrap().video_es_buf.len() <= 16,
            "Rolling audio header tail buffer must stay bounded (<=16 bytes) between TS packets (R23-P2-04)"
        );
        proc_mp2.process_buffer_at(&mp2_roll2, Some(AnalysisMode::Mux), t0);
        match &proc_mp2.stats_manager.get(0x0103).unwrap().codec {
            Some(CodecInfo::Audio(a)) => assert_eq!(a.sample_rate, Some(32000), "Split MP2 header across rolling-window packet boundary must refresh to 32kHz (R23-P2-04)"),
            other => panic!("expected 32kHz MP2 from rolling window, got {:?}", other),
        }

        // --- Round 24 targeted regressions (R23-P2-03 AFC=0, R24-P2-02..05) ---

        // R23-P2-03 (Round 24): Structurally malformed TEI packet (reserved AFC=0) followed by
        // wrapped CC=2 clean continuation MUST NOT fabricate PTS=0!
        let mut malformed_tei = [0xFFu8; 188];
        malformed_tei[0..4].copy_from_slice(&[0x47, 0x81, 0x00, 0x02]); // TEI=1, AFC=0 (reserved), CC=2
        let mut wrapped_cont_cc2 = es_looks_like_pts0;
        wrapped_cont_cc2[3] = 0x12; // CC=2 (looks continuous against CC=1 if AFC=0 wasn't invalidated!)
        let mut proc_pes_afc0 = PacketProcessor::with_analysis_mode(Some(AnalysisMode::Tr101Priority12));
        proc_pes_afc0.process_buffer_at(&wrap_psi_packet(0x0000, 0, &[&pat_1]), Some(AnalysisMode::Tr101Priority12), t0);
        proc_pes_afc0.process_buffer_at(&wrap_psi_packet(0x1000, 0, &[&pmt_1_sec]), Some(AnalysisMode::Tr101Priority12), t0);
        proc_pes_afc0.process_buffer_at(&make_pts_pes_pkt(0x0100, 0, 900_000), Some(AnalysisMode::Tr101Priority12), t0);
        proc_pes_afc0.process_buffer_at(&pes9_start, Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(20));
        proc_pes_afc0.process_buffer_at(&malformed_tei, Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(20));
        proc_pes_afc0.process_buffer_at(&wrapped_cont_cc2, Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(20));
        assert_eq!(
            proc_pes_afc0.get_tr101_metrics().pts_errors,
            0,
            "Structurally invalid AFC=0 packet must invalidate split PES assembly (R23-P2-03)"
        );

        // R24-P2-02: Legal single duplicate TS packet during split PES assembly in MUX mode MUST
        // be skipped (not invalidate the split PES header)!
        let mut proc_mux_dup = PacketProcessor::with_analysis_mode(Some(AnalysisMode::Mux));
        proc_mux_dup.process_buffer_at(&wrap_psi_packet(0x0000, 0, &[&pat_1]), Some(AnalysisMode::Mux), t0);
        proc_mux_dup.process_buffer_at(&wrap_psi_packet(0x1000, 0, &[&pmt_mp2]), Some(AnalysisMode::Mux), t0);
        let mut dup_p0 = [0xFFu8; 188];
        dup_p0[0..6].copy_from_slice(&[0x47, 0x41, 0x03, 0x30, 188 - 5 - 9, 0x00]); // PUSI=1, CC=0, 9B PES hdr declaring 2 stuffing bytes
        dup_p0[188 - 9..188].copy_from_slice(&[0x00, 0x00, 0x01, 0xC0, 0x00, 0x00, 0x80, 0x00, 0x02]);
        let mut dup_p1 = [0xFFu8; 188];
        dup_p1[0..6].copy_from_slice(&[0x47, 0x01, 0x03, 0x31, 188 - 5 - 1, 0x00]); // PUSI=0, CC=1, 1 stuffing byte
        let mut dup_p2 = [0x00u8; 188];
        dup_p2[0..4].copy_from_slice(&[0x47, 0x01, 0x03, 0x12]); // PUSI=0, CC=2
        dup_p2[4] = 0xFF; // 2nd stuffing byte
        dup_p2[5..9].copy_from_slice(&[0xFF, 0xFD, 0x84, 0x00]); // 48kHz MP2 header
        proc_mux_dup.process_buffer_at(&dup_p0, Some(AnalysisMode::Mux), t0);
        proc_mux_dup.process_buffer_at(&dup_p1, Some(AnalysisMode::Mux), t0);
        proc_mux_dup.process_buffer_at(&dup_p1, Some(AnalysisMode::Mux), t0); // legal single duplicate!
        proc_mux_dup.process_buffer_at(&dup_p2, Some(AnalysisMode::Mux), t0);
        match &proc_mux_dup.stats_manager.get(0x0103).unwrap().codec {
            Some(CodecInfo::Audio(a)) => assert_eq!(a.sample_rate, Some(48000), "Legal TS duplicate in MUX mode must not discard split PES header (R24-P2-02)"),
            other => panic!("expected 48kHz MP2 across legal duplicate in MUX mode, got {:?}", other),
        }

        // R24-P2-03: TEI-marked PUSI of a new PES after a complete PES without audio sync MUST
        // set pes_hdr_complete=false so continuation private-data bytes `FF FD 88 00` cannot report 32kHz!
        let mut proc_priv = PacketProcessor::with_analysis_mode(Some(AnalysisMode::Mux));
        proc_priv.process_buffer_at(&wrap_psi_packet(0x0000, 0, &[&pat_1]), Some(AnalysisMode::Mux), t0);
        proc_priv.process_buffer_at(&wrap_psi_packet(0x1000, 0, &[&pmt_mp2]), Some(AnalysisMode::Mux), t0);
        let mut mp2_no_sync = [0x00u8; 188];
        mp2_no_sync[0..4].copy_from_slice(&[0x47, 0x41, 0x03, 0x10]);
        mp2_no_sync[4..13].copy_from_slice(&[0x00, 0x00, 0x01, 0xC0, 0x00, 0x00, 0x80, 0x00, 0x00]);
        proc_priv.process_buffer_at(&mp2_no_sync, Some(AnalysisMode::Mux), t0);
        let mut tei_pusi = [0x00u8; 188];
        tei_pusi[0..4].copy_from_slice(&[0x47, 0xC1, 0x03, 0x11]); // TEI=1, PUSI=1
        proc_priv.process_buffer_at(&tei_pusi, Some(AnalysisMode::Mux), t0);
        let mut priv_cont = [0x00u8; 188];
        priv_cont[0..4].copy_from_slice(&[0x47, 0x01, 0x03, 0x12]); // PUSI=0 continuation
        priv_cont[4..8].copy_from_slice(&[0xFF, 0xFD, 0x88, 0x00]); // fake 32kHz inside PES private data!
        priv_cont[20..24].copy_from_slice(&[0xFF, 0xFD, 0x84, 0x00]); // real 48kHz later
        proc_priv.process_buffer_at(&priv_cont, Some(AnalysisMode::Mux), t0);
        assert!(
            proc_priv.stats_manager.get(0x0103).unwrap().codec.is_none(),
            "TEI on new PES start must invalidate pes_hdr_complete so private data is never parsed as audio (R24-P2-03)"
        );

        // R24-P2-04: Rolling MP2 scan MUST reject forbidden bitrate_index=0xF (`FF FD F8 00` at
        // offset 32) and discover the genuine 48kHz MP2 header (`FF FD 84 00`) at offset 64!
        let mut mp2_forbid = [0x00u8; 188];
        mp2_forbid[0..4].copy_from_slice(&[0x47, 0x41, 0x03, 0x14]);
        mp2_forbid[4..13].copy_from_slice(&[0x00, 0x00, 0x01, 0xC0, 0x00, 0x00, 0x80, 0x00, 0x00]);
        mp2_forbid[13 + 32..13 + 36].copy_from_slice(&[0xFF, 0xFD, 0xF8, 0x00]); // forbidden bitrate 0xF (32kHz)
        mp2_forbid[13 + 64..13 + 68].copy_from_slice(&[0xFF, 0xFD, 0x84, 0x00]); // valid 48kHz MP2
        proc_mp2.process_buffer_at(&mp2_forbid, Some(AnalysisMode::Mux), t0);
        match &proc_mp2.stats_manager.get(0x0103).unwrap().codec {
            Some(CodecInfo::Audio(a)) => assert_eq!(a.sample_rate, Some(48000), "MP2 scanner must skip forbidden bitrate_index=0xF and parse valid 48kHz header (R24-P2-04)"),
            other => panic!("expected 48kHz MP2 after skipping forbidden bitrate_index=0xF, got {:?}", other),
        }

        // R24-P2-05: LATM PES containing `useSameStreamMux=1` LOAS frame followed by explicit
        // 48kHz StreamMuxConfig in the same packet MUST refresh cached 44.1kHz -> 48kHz!
        proc_latm.process_buffer_at(&latm_44, Some(AnalysisMode::Mux), t0);
        let mut latm_same_then_cfg = [0x00u8; 188];
        latm_same_then_cfg[0..4].copy_from_slice(&[0x47, 0x41, 0x02, 0x13]);
        latm_same_then_cfg[4..13].copy_from_slice(&[0x00, 0x00, 0x01, 0xC0, 0x00, 0x00, 0x80, 0x00, 0x00]);
        latm_same_then_cfg[13..17].copy_from_slice(&[0x56, 0xE0, 0x40, 0x80]); // useSameStreamMux=1
        latm_same_then_cfg[13 + 67..13 + 75].copy_from_slice(&[0x56, 0xE0, 0x64, 0x20, 0x00, 0x11, 0x90, 0x00]); // 48kHz config outside last 16B!
        proc_latm.process_buffer_at(&latm_same_then_cfg, Some(AnalysisMode::Mux), t0);
        match &proc_latm.stats_manager.get(0x0102).unwrap().codec {
            Some(CodecInfo::Audio(a)) => assert_eq!(a.sample_rate, Some(48000), "LATM useSameStreamMux=1 must not hide subsequent StreamMuxConfig in same buffer (R24-P2-05)"),
            other => panic!("expected 48kHz LATM after useSameStreamMux=1 + config, got {:?}", other),
        }

        // --- Round 25 targeted regressions (R23-P2-03, R24-P2-02, R24-P2-04, R24-P2-05, R25-P2-03) ---

        // R23-P2-03 (Round 25): Truncated PCR adaptation field (ad_len=1 with PCR_flag=1) during
        // split 9-byte PES header MUST be rejected as structurally invalid instead of fabricating PTS=63!
        let mut trunc_pcr_cont = [0xFFu8; 188];
        trunc_pcr_cont[0..18].copy_from_slice(&[
            0x47, 0x01, 0x00, 0x32, 0x01, 0x10, // AFC=3, CC=2, ad_len=1, PCR_flag=1 (impossible!)
            0x21, 0x00, 0x01, 0x00, 0x7F, 0x00, // PCR bytes that would decode as PTS=63 if read as payload!
            0xFF, 0xFF,
            0x21, 0x00, 0x37, 0x93,
        ]);
        let mut proc_trunc_af = PacketProcessor::with_analysis_mode(Some(AnalysisMode::Tr101Priority12));
        proc_trunc_af.process_buffer_at(&wrap_psi_packet(0x0000, 0, &[&pat_1]), Some(AnalysisMode::Tr101Priority12), t0);
        proc_trunc_af.process_buffer_at(&wrap_psi_packet(0x1000, 0, &[&pmt_1_sec]), Some(AnalysisMode::Tr101Priority12), t0);
        proc_trunc_af.process_buffer_at(&make_pts_pes_pkt(0x0100, 0, 900_000), Some(AnalysisMode::Tr101Priority12), t0);
        proc_trunc_af.process_buffer_at(&pes9_start, Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(20));
        proc_trunc_af.process_buffer_at(&trunc_pcr_cont, Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(20));
        assert_eq!(
            proc_trunc_af.get_tr101_metrics().pts_errors,
            0,
            "Truncated PCR adaptation field must be rejected structurally and never fabricate PTS (R23-P2-03)"
        );
        assert_eq!(proc_trunc_af.invalid_packets, 1);

        // R24-P2-02 (Round 25): Intervening PMT descriptor update (adding ISO-639 language tag)
        // between a continuation packet and its legal duplicate in MUX mode MUST NOT erase
        // duplicate detection or discard the in-flight split PES header!
        let mut pmt_mp2_iso = vec![
            0x02, 0xB0, 24,
            0x00, 0x01, 0xC3, 0x00, 0x00, // version=1, current=1
            0xE1, 0x03, 0xF0, 0x00,
            0x03, 0xE1, 0x03, 0xF0, 0x06, // ES info len = 6
            0x0A, 0x04, 0x65, 0x6E, 0x67, 0x00, // ISO-639 "eng"
        ];
        let iso_crc = CRC_MPEG.checksum(&pmt_mp2_iso);
        pmt_mp2_iso.extend_from_slice(&iso_crc.to_be_bytes());
        let mut proc_mux_desc_dup = PacketProcessor::with_analysis_mode(Some(AnalysisMode::Mux));
        proc_mux_desc_dup.process_buffer_at(&wrap_psi_packet(0x0000, 0, &[&pat_1]), Some(AnalysisMode::Mux), t0);
        proc_mux_desc_dup.process_buffer_at(&wrap_psi_packet(0x1000, 0, &[&pmt_mp2]), Some(AnalysisMode::Mux), t0);
        proc_mux_desc_dup.process_buffer_at(&dup_p0, Some(AnalysisMode::Mux), t0);
        proc_mux_desc_dup.process_buffer_at(&dup_p1, Some(AnalysisMode::Mux), t0);
        proc_mux_desc_dup.process_buffer_at(&wrap_psi_packet(0x1000, 1, &[&pmt_mp2_iso]), Some(AnalysisMode::Mux), t0);
        proc_mux_desc_dup.process_buffer_at(&dup_p1, Some(AnalysisMode::Mux), t0); // legal duplicate after PMT descriptor update!
        proc_mux_desc_dup.process_buffer_at(&dup_p2, Some(AnalysisMode::Mux), t0);
        match &proc_mux_desc_dup.stats_manager.get(0x0103).unwrap().codec {
            Some(CodecInfo::Audio(a)) => assert_eq!(a.sample_rate, Some(48000), "PMT descriptor update must not defeat MUX duplicate detection (R24-P2-02)"),
            other => panic!("expected 48kHz MP2 across PMT descriptor update + duplicate, got {:?}", other),
        }

        // R24-P2-04 (Round 25): Forbidden MPEG-1 Layer II bitrate/channel pair (`FF FD E8 C0` =
        // 384 kbps mono) at offset 32 MUST be skipped so genuine 48kHz stereo at offset 64 wins!
        let mut mp2_forbid_pair = [0x00u8; 188];
        mp2_forbid_pair[0..4].copy_from_slice(&[0x47, 0x41, 0x03, 0x15]);
        mp2_forbid_pair[4..13].copy_from_slice(&[0x00, 0x00, 0x01, 0xC0, 0x00, 0x00, 0x80, 0x00, 0x00]);
        mp2_forbid_pair[13 + 32..13 + 36].copy_from_slice(&[0xFF, 0xFD, 0xE8, 0xC0]); // forbidden 384k mono (32kHz)
        mp2_forbid_pair[13 + 64..13 + 68].copy_from_slice(&[0xFF, 0xFD, 0x84, 0x00]); // valid 48kHz stereo
        proc_mp2.process_buffer_at(&mp2_forbid_pair, Some(AnalysisMode::Mux), t0);
        match &proc_mp2.stats_manager.get(0x0103).unwrap().codec {
            Some(CodecInfo::Audio(a)) => assert_eq!((a.sample_rate, a.channels), (Some(48000), Some(2)), "Forbidden MPEG-1 Layer II bitrate/mode must be skipped (R24-P2-04)"),
            other => panic!("expected 48kHz stereo MP2 after skipping forbidden 384k mono, got {:?}", other),
        }

        // R24-P2-05 (Round 25): Embedded LOAS sync bytes inside a `useSameStreamMux=1` frame
        // (both zero-length `56 E0 00` AND plausible-length `56 E0 20` at offset 24) MUST be
        // skipped by following `audioMuxLengthBytes` to the real 48kHz config at offset 67!
        proc_latm.process_buffer_at(&latm_44, Some(AnalysisMode::Mux), t0);
        let mut latm_embedded_sync = [0x00u8; 188];
        latm_embedded_sync[0..4].copy_from_slice(&[0x47, 0x41, 0x02, 0x14]);
        latm_embedded_sync[4..13].copy_from_slice(&[0x00, 0x00, 0x01, 0xC0, 0x00, 0x00, 0x80, 0x00, 0x00]);
        latm_embedded_sync[13..17].copy_from_slice(&[0x56, 0xE0, 0x40, 0x80]); // 64B AudioMuxElement (next frame at 13+67)
        latm_embedded_sync[13 + 24..13 + 31].copy_from_slice(&[0x56, 0xE0, 0x00, 0x20, 0x00, 0x12, 0x90]); // embedded false 32kHz!
        latm_embedded_sync[13 + 67..13 + 75].copy_from_slice(&[0x56, 0xE0, 0x64, 0x20, 0x00, 0x11, 0x90, 0x00]); // real 48kHz!
        proc_latm.process_buffer_at(&latm_embedded_sync, Some(AnalysisMode::Mux), t0);
        match &proc_latm.stats_manager.get(0x0102).unwrap().codec {
            Some(CodecInfo::Audio(a)) => assert_eq!(a.sample_rate, Some(48000), "Embedded LOAS sync inside preceding frame must not hide real 48kHz config (R24-P2-05)"),
            other => panic!("expected 48kHz LATM skipping embedded sync, got {:?}", other),
        }

        // R25-P2-03: Stop/Start resume MUST clear stale ES duplicate history so a byte-identical
        // replay of a pre-Stop CC=0 PTS=10s packet establishes the post-resume PTS baseline and
        // detects the subsequent backward jump to PTS=1s (`pts_errors == 1`)!
        let mut proc_stop_resume = PacketProcessor::with_analysis_mode(Some(AnalysisMode::Tr101Priority12));
        proc_stop_resume.process_buffer_at(&wrap_psi_packet(0x0000, 0, &[&pat_1]), Some(AnalysisMode::Tr101Priority12), t0);
        proc_stop_resume.process_buffer_at(&wrap_psi_packet(0x1000, 0, &[&pmt_1_sec]), Some(AnalysisMode::Tr101Priority12), t0);
        let p_pts10 = make_pts_pes_pkt(0x0100, 0, 900_000);
        proc_stop_resume.process_buffer_at(&p_pts10, Some(AnalysisMode::Tr101Priority12), t0);
        // Stop analysis while packets pass unprocessed, then resume
        proc_stop_resume.set_analysis_mode_at(None, t0 + Duration::from_millis(100));
        proc_stop_resume.set_analysis_mode_at(Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(200));
        // Byte-identical replay of CC=0 PTS=10s followed by CC=1 PTS=1s
        proc_stop_resume.process_buffer_at(&p_pts10, Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(210));
        proc_stop_resume.process_buffer_at(&make_pts_pes_pkt(0x0100, 1, 90_000), Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(230));
        assert_eq!(
            proc_stop_resume.get_tr101_metrics().pts_errors,
            1,
            "Stop/Start resume must not suppress fresh PTS baseline via stale pre-Stop duplicate hash (R25-P2-03)"
        );

        // --- Round 26 targeted regressions (R23-P2-03 ad_len=0, R24-P2-05 multi-packet LOAS, R26-P2-01) ---

        // R23-P2-03 (Round 26): Adaptation length corrupted `0x08 -> 0x00` shifting PCR bytes
        // `10 00 06 DD D0` into the PTS slot MUST be rejected by ISO 13818-1 PTS prefix/marker validation!
        let mut zero_af_cont = [0xFFu8; 188];
        zero_af_cont[0..18].copy_from_slice(&[
            0x47, 0x01, 0x00, 0x32, 0x00, // AFC=3, CC=2, ad_len=0 (corrupted from 0x08!)
            0x10, 0x00, 0x06, 0xDD, 0xD0, 0x7E, 0x00, 0xFF, // original flags+PCR+stuffing
            0x21, 0x00, 0x37, 0x93, 0x61,
        ]);
        let mut proc_zero_af = PacketProcessor::with_analysis_mode(Some(AnalysisMode::Tr101Priority12));
        proc_zero_af.process_buffer_at(&wrap_psi_packet(0x0000, 0, &[&pat_1]), Some(AnalysisMode::Tr101Priority12), t0);
        proc_zero_af.process_buffer_at(&wrap_psi_packet(0x1000, 0, &[&pmt_1_sec]), Some(AnalysisMode::Tr101Priority12), t0);
        proc_zero_af.process_buffer_at(&make_pts_pes_pkt(0x0100, 0, 900_000), Some(AnalysisMode::Tr101Priority12), t0);
        proc_zero_af.process_buffer_at(&pes9_start, Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(20));
        proc_zero_af.process_buffer_at(&zero_af_cont, Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(20));
        assert_eq!(
            proc_zero_af.get_tr101_metrics().pts_errors,
            0,
            "Invalid PTS prefix/marker bits from zero-length adaptation corruption must not fabricate PTS error (R23-P2-03)"
        );

        // R24-P2-05 (Round 26): Multi-packet 192-byte `useSameStreamMux=1` LOAS frame spanning
        // two TS packets containing plausible-length embedded `56 E0 20 20 00 12 90` (fake 32kHz)
        // at offset 24 and real 48kHz config at offset 195 (Packet 2 offset 20) MUST report 48kHz!
        proc_latm.process_buffer_at(&latm_44, Some(AnalysisMode::Mux), t0);
        let mut latm_span1 = [0x00u8; 188];
        latm_span1[0..4].copy_from_slice(&[0x47, 0x41, 0x02, 0x15]); // PUSI=1, CC=5 (175 ES bytes)
        latm_span1[4..13].copy_from_slice(&[0x00, 0x00, 0x01, 0xC0, 0x00, 0x00, 0x80, 0x00, 0x00]);
        latm_span1[13..17].copy_from_slice(&[0x56, 0xE0, 0xC0, 0x80]); // 192B AudioMuxElement (ends at ES offset 195 -> 20B into Pkt2!)
        latm_span1[13 + 24..13 + 31].copy_from_slice(&[0x56, 0xE0, 0x20, 0x20, 0x00, 0x12, 0x90]); // plausible-length fake 32kHz inside frame!
        let mut latm_span2 = [0x00u8; 188];
        latm_span2[0..4].copy_from_slice(&[0x47, 0x01, 0x02, 0x16]); // PUSI=0, CC=6
        latm_span2[4 + 20..4 + 28].copy_from_slice(&[0x56, 0xE0, 0x64, 0x20, 0x00, 0x11, 0x90, 0x00]); // real 48kHz config at ES offset 195!
        proc_latm.process_buffer_at(&latm_span1, Some(AnalysisMode::Mux), t0);
        proc_latm.process_buffer_at(&latm_span2, Some(AnalysisMode::Mux), t0);
        match &proc_latm.stats_manager.get(0x0102).unwrap().codec {
            Some(CodecInfo::Audio(a)) => assert_eq!(a.sample_rate, Some(48000), "Multi-packet LOAS frame must skip remaining opaque bytes to real 48kHz config (R24-P2-05)"),
            other => panic!("expected 48kHz LATM across multi-packet LOAS skip, got {:?}", other),
        }

        // R26-P2-01: Live promotion MUX -> Tr101Priority12 mid-split-PES across a legal duplicate
        // MUST preserve split PES assembly and detect 48kHz MP2!
        let mut proc_promo = PacketProcessor::with_analysis_mode(Some(AnalysisMode::Mux));
        proc_promo.process_buffer_at(&wrap_psi_packet(0x0000, 0, &[&pat_1]), Some(AnalysisMode::Mux), t0);
        proc_promo.process_buffer_at(&wrap_psi_packet(0x1000, 0, &[&pmt_mp2]), Some(AnalysisMode::Mux), t0);
        proc_promo.process_buffer_at(&dup_p0, Some(AnalysisMode::Mux), t0);
        proc_promo.process_buffer_at(&dup_p1, Some(AnalysisMode::Mux), t0);
        proc_promo.set_analysis_mode_at(Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(10));
        proc_promo.process_buffer_at(&dup_p1, Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(15));
        proc_promo.process_buffer_at(&dup_p2, Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(20));
        match &proc_promo.stats_manager.get(0x0103).unwrap().codec {
            Some(CodecInfo::Audio(a)) => assert_eq!(a.sample_rate, Some(48000), "Live MUX->TR-101 promotion must skip legal duplicate and preserve split PES (R26-P2-01)"),
            other => panic!("expected 48kHz MP2 after live MUX->TR-101 promotion + dup, got {:?}", other),
        }

        // --- Round 27 targeted regressions (R24-P2-05 split subsequent LOAS header, R26-P2-01 2nd dup) ---

        // R24-P2-05 (Round 27): Consecutive LOAS frames where Frame 1 (172B useSameStreamMux=1)
        // is followed by Frame 2's 3-byte `56 E0 C0` header at end of Packet 1 (straddling TS
        // boundary into Packet 2 with embedded 32kHz sync at frame offset 24) and real 48kHz
        // config at Packet 3 offset 8 MUST preserve alignment and report 48kHz!
        proc_latm.process_buffer_at(&latm_44, Some(AnalysisMode::Mux), t0);
        let mut latm_strad1 = [0x00u8; 188];
        latm_strad1[0..4].copy_from_slice(&[0x47, 0x41, 0x02, 0x17]); // PUSI=1, CC=7 (175 ES bytes)
        latm_strad1[4..13].copy_from_slice(&[0x00, 0x00, 0x01, 0xC0, 0x00, 0x00, 0x80, 0x00, 0x00]);
        latm_strad1[13..17].copy_from_slice(&[0x56, 0xE0, 169, 0x80]); // 3 + 169 = 172B useSameStreamMux=1 frame
        latm_strad1[13 + 172..13 + 175].copy_from_slice(&[0x56, 0xE0, 0xC0]); // 3B header of 192B Frame 2!
        let mut latm_strad2 = [0x00u8; 188];
        latm_strad2[0..4].copy_from_slice(&[0x47, 0x01, 0x02, 0x18]); // PUSI=0, CC=8
        latm_strad2[4] = 0x80; // useSameStreamMux=1 of Frame 2 (total 195B -> 3B in Pkt1 + 184B in Pkt2 + 8B in Pkt3)
        latm_strad2[4 + 21..4 + 28].copy_from_slice(&[0x56, 0xE0, 0x20, 0x20, 0x00, 0x12, 0x90]); // embedded fake 32kHz at Frame 2 offset 24!
        let mut latm_strad3 = [0x00u8; 188];
        latm_strad3[0..4].copy_from_slice(&[0x47, 0x01, 0x02, 0x19]); // PUSI=0, CC=9
        latm_strad3[4 + 8..4 + 16].copy_from_slice(&[0x56, 0xE0, 0x64, 0x20, 0x00, 0x11, 0x90, 0x00]); // real 48kHz config!
        proc_latm.process_buffer_at(&latm_strad1, Some(AnalysisMode::Mux), t0);
        proc_latm.process_buffer_at(&latm_strad2, Some(AnalysisMode::Mux), t0);
        proc_latm.process_buffer_at(&latm_strad3, Some(AnalysisMode::Mux), t0);
        match &proc_latm.stats_manager.get(0x0102).unwrap().codec {
            Some(CodecInfo::Audio(a)) => assert_eq!(a.sample_rate, Some(48000), "Split subsequent LOAS header straddling TS boundary must keep alignment and report 48kHz (R24-P2-05)"),
            other => panic!("expected 48kHz LATM across straddling LOAS header, got {:?}", other),
        }

        // R26-P2-01 (Round 27): Illegal 2nd duplicate immediately after live MUX -> TR-101
        // promotion MUST increment continuity_counter_errors AND invalidate split PES assembly!
        let mut proc_promo2 = PacketProcessor::with_analysis_mode(Some(AnalysisMode::Mux));
        proc_promo2.process_buffer_at(&wrap_psi_packet(0x0000, 0, &[&pat_1]), Some(AnalysisMode::Mux), t0);
        proc_promo2.process_buffer_at(&wrap_psi_packet(0x1000, 0, &[&pmt_mp2]), Some(AnalysisMode::Mux), t0);
        proc_promo2.process_buffer_at(&dup_p0, Some(AnalysisMode::Mux), t0);
        proc_promo2.process_buffer_at(&dup_p1, Some(AnalysisMode::Mux), t0);
        proc_promo2.set_analysis_mode_at(Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(10));
        proc_promo2.process_buffer_at(&dup_p1, Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(15)); // 1st replay (legal)
        proc_promo2.process_buffer_at(&dup_p1, Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(18)); // 2nd replay (ILLEGAL!)
        proc_promo2.process_buffer_at(&dup_p2, Some(AnalysisMode::Tr101Priority12), t0 + Duration::from_millis(20));
        assert_eq!(
            proc_promo2.get_tr101_metrics().continuity_counter_errors,
            1,
            "Illegal 2nd duplicate after live MUX->TR-101 promotion must trigger CC error (R26-P2-01)"
        );
        assert!(
            proc_promo2.stats_manager.get(0x0103).unwrap().codec.is_none(),
            "Illegal 2nd duplicate after live MUX->TR-101 promotion must invalidate partial PES (R26-P2-01)"
        );
    }
}