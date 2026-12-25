use crate::psi::section::SectionReader;

/// ─────────── PAT ───────────
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PatSection {
    pub transport_stream_id: u16,
    pub version: u8,
    pub current_next: bool,
    pub section_number: u8,
    pub last_section_number: u8,
    pub programs: Vec<PatEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PatEntry {
    pub program_number: u16,
    pub pmt_pid: u16,
}

pub fn parse_pat(payload: &[u8]) -> anyhow::Result<PatSection> {
    let sec = SectionReader::new(payload)?;
    if sec.table_id != 0x00 {
        anyhow::bail!("not PAT");
    }
    // ISO/IEC 13818-1 §2.4.4.3: PAT section_length shall not exceed 1021 (1024-byte max section)
    if sec.section_length > 1021 {
        anyhow::bail!("PAT section_length {} exceeds 1021-byte limit", sec.section_length);
    }
    if sec.section_number > sec.last_section {
        anyhow::bail!("PAT section_number exceeds last_section_number");
    }
    if !sec.body.len().is_multiple_of(4) {
        anyhow::bail!("PAT body length is not a multiple of 4");
    }

    let mut programs = Vec::with_capacity(sec.body.len() / 4);
    for entry in sec.body.chunks_exact(4) {
        let pn = u16::from_be_bytes([entry[0], entry[1]]);
        let pid = (((entry[2] & 0x1F) as u16) << 8) | (entry[3] as u16);
        if pn != 0 && pid != 0 {
            programs.push(PatEntry {
                program_number: pn,
                pmt_pid: pid,
            });
        }
    }

    Ok(PatSection {
        transport_stream_id: sec.program_number,
        version: sec.version,
        current_next: sec.current_next,
        section_number: sec.section_number,
        last_section_number: sec.last_section,
        programs,
    })
}