use crate::psi::section::SectionReader;

/// ─────────── PMT ───────────
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PmtSection {
    pub version: u8,
    pub current_next: bool,
    pub program_number: u16,
    pub pcr_pid: u16,
    pub streams: Vec<StreamInfo>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StreamInfo {
    pub stream_type: u8,
    pub elementary_pid: u16,
    /// Elementary stream descriptor tags from the PMT ES loop (e.g. `0x6A` AC-3, `0x7A` E-AC-3,
    /// `0x59` DVB Subtitling, `0x56` Teletext) used to classify private `0x06` streams (R18-P2-09).
    pub descriptor_tags: Vec<u8>,
}

pub fn parse_pmt(payload: &[u8]) -> anyhow::Result<PmtSection> {
    let sec = SectionReader::new(payload)?;
    if sec.table_id != 0x02 {
        anyhow::bail!("not PMT");
    }
    // ISO/IEC 13818-1 §2.4.4.8: PMT section_length shall not exceed 1021 (1024-byte max section)
    if sec.section_length > 1021 {
        anyhow::bail!("PMT section_length {} exceeds 1021-byte limit", sec.section_length);
    }
    let b = sec.body;
    if b.len() < 4 {
        anyhow::bail!("PMT body too short");
    }

    /* ── cabecera fija dentro del cuerpo ── */
    let pcr_pid = (((b[0] & 0x1F) as u16) << 8) | (b[1] as u16);
    let prog_info_len = (((b[2] & 0x0F) as usize) << 8) | (b[3] as usize);
    let mut idx = 4 + prog_info_len;
    if idx > b.len() {
        anyhow::bail!("PMT program_info_length out of bounds");
    }

    /* ── bucle de ES ── */
    let mut streams = Vec::new();
    while idx + 5 <= b.len() {
        let stype = b[idx];
        let pid = (((b[idx + 1] & 0x1F) as u16) << 8) | (b[idx + 2] as u16);
        let eslen = (((b[idx + 3] & 0x0F) as usize) << 8) | (b[idx + 4] as usize);
        if idx + 5 + eslen > b.len() {
            anyhow::bail!("PMT elementary stream descriptor length out of bounds");
        }
        let desc_bytes = &b[idx + 5..idx + 5 + eslen];
        let mut descriptor_tags = Vec::new();
        let mut dpos = 0usize;
        while dpos + 2 <= desc_bytes.len() {
            let tag = desc_bytes[dpos];
            let dlen = desc_bytes[dpos + 1] as usize;
            if dpos + 2 + dlen > desc_bytes.len() {
                break;
            }
            descriptor_tags.push(tag);
            dpos += 2 + dlen;
        }
        streams.push(StreamInfo {
            stream_type: stype,
            elementary_pid: pid,
            descriptor_tags,
        });
        idx += 5 + eslen;
    }
    if idx != b.len() {
        anyhow::bail!("PMT trailing bytes after elementary stream loop");
    }

    Ok(PmtSection {
        version: sec.version,
        current_next: sec.current_next,
        program_number: sec.program_number,
        pcr_pid,
        streams,
    })
}