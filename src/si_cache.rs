use std::collections::{HashMap, HashSet};
use crate::psi::{nit::NitSection, pat::PatSection, pmt::PmtSection, sdt::SdtSection};

#[derive(Default)]
pub struct SiCache {
    pub pat: Option<PatSection>,
    pub pmts: HashMap<u16, PmtSection>, // pmt_pid → PMT
    pub sdt_ts_id: Option<u16>,
    pub sdt_version: Option<u8>,
    pub sdt_last_section: u8,
    /// Multi-section actual-transport SDT directory keyed by `section_number` (R14-P2-08 + R14-P2-09)
    pub sdt_sections: HashMap<u8, SdtSection>,
    pub nit: Option<NitSection>,
}

impl SiCache {
    /* called when we receive (and CRC-validate) a table */
    pub fn update_pat(&mut self, pat: PatSection) {
        self.pat = Some(pat);
    }
    pub fn update_pmt(&mut self, pid: u16, pmt: PmtSection) {
        self.pmts.insert(pid, pmt);
    }
    pub fn update_sdt(&mut self, sdt: SdtSection) {
        let identity_changed = self.sdt_ts_id != Some(sdt.transport_stream_id)
            || self.sdt_version != Some(sdt.version)
            || self.sdt_last_section != sdt.last_section_number;
        if identity_changed {
            self.sdt_ts_id = Some(sdt.transport_stream_id);
            self.sdt_version = Some(sdt.version);
            self.sdt_last_section = sdt.last_section_number;
            self.sdt_sections.clear();
        }
        self.sdt_sections.insert(sdt.section_number, sdt);
    }
    pub fn clear_sdt(&mut self) {
        self.sdt_ts_id = None;
        self.sdt_version = None;
        self.sdt_last_section = 0;
        self.sdt_sections.clear();
    }
    /// Evict any cached SDT (including one received before the first PAT) whose transport_stream_id
    /// does not match the active PAT transport_stream_id (R14-P2-08).
    pub fn reconcile_sdt_for_ts(&mut self, ts_id: u16) {
        if self.sdt_ts_id.is_some_and(|cached_ts| cached_ts != ts_id) {
            self.clear_sdt();
        }
    }
    pub fn update_nit(&mut self, nit: NitSection) {
        self.nit = Some(nit);
    }

    /// Look up service name across all cached SDT sections for the active transport.
    pub fn get_service_name(&self, program_number: u16) -> Option<&str> {
        let mut sec_nums: Vec<u8> = self.sdt_sections.keys().copied().collect();
        sec_nums.sort_unstable();
        for sec_num in sec_nums {
            if let Some(sdt) = self.sdt_sections.get(&sec_num)
                && let Some(name) = sdt
                    .services
                    .iter()
                    .find(|s| s.service_id == program_number)
                    .and_then(|s| s.service_name.as_deref())
            {
                return Some(name);
            }
        }
        None
    }

    /// 3.2-d Service_ID mismatch between complete SDT directory and PAT program list
    pub fn check_service_id_mismatch(&self) -> bool {
        if self.sdt_sections.is_empty() {
            return false;
        }
        let all_sdt_sections_present =
            (0..=self.sdt_last_section).all(|s| self.sdt_sections.contains_key(&s));
        if !all_sdt_sections_present {
            return false;
        }
        let Some(pat) = &self.pat else {
            return false;
        };

        let mut sdt_services = HashSet::new();
        for sdt in self.sdt_sections.values() {
            for svc in &sdt.services {
                sdt_services.insert(svc.service_id);
            }
        }

        for prg in &pat.programs {
            if prg.program_number == 0 {
                continue;
            }
            if !sdt_services.contains(&prg.program_number) {
                return true;
            }
        }
        false
    }
}