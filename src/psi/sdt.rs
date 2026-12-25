// psi/sdt.rs
use super::section::SectionReader;
pub struct SdtSection {
    pub version: u8,
    pub transport_stream_id: u16,
    pub current_next: bool,
    pub section_number: u8,
    pub last_section_number: u8,
    pub services: Vec<Service>,
}
pub struct Service {
    pub service_id: u16,
    pub service_name: Option<String>,
}

/// SDT (table_id 0x42 actual / 0x46 other-TS) – minimal fields + CRC check.
pub fn parse_sdt(payload: &[u8]) -> anyhow::Result<(u8, SdtSection)> {
    let sec = SectionReader::new(payload)?;
    if sec.table_id != 0x42 && sec.table_id != 0x46 {
        anyhow::bail!("not SDT");
    }
    if sec.section_number > sec.last_section {
        anyhow::bail!("SDT section_number exceeds last_section_number");
    }

    let b = sec.body;
    if b.len() < 3 {
        anyhow::bail!("SDT body too short");
    }

    // SDT body after common section header (8 bytes consumed by SectionReader):
    //   original_network_id (2 bytes)  → b[0..2]
    //   reserved_future_use (1 byte)   → b[2]
    //   service loop                   → b[3+]
    let _original_net_id = u16::from_be_bytes([b[0], b[1]]);

    let mut idx = 3;                              // start of service loop
    let mut services = Vec::new();

    while idx + 5 <= b.len() {
        let service_id = u16::from_be_bytes([b[idx], b[idx + 1]]);
        let desc_len   = (((b[idx + 3] & 0x0F) as usize) << 8) | b[idx + 4] as usize;
        let desc_start = idx + 5;
        let desc_end   = desc_start + desc_len;
        if desc_end > b.len() { break; }

        // Parse descriptors to find service_descriptor (tag 0x48)
        let service_name = parse_service_name(&b[desc_start..desc_end]);

        idx = desc_end;
        services.push(Service { service_id, service_name });
    }

    Ok((
        sec.table_id,
        SdtSection {
            version: sec.version,
            transport_stream_id: sec.program_number,
            current_next: sec.current_next,
            section_number: sec.section_number,
            last_section_number: sec.last_section,
            services,
        },
    ))
}

/// Walk the descriptor loop looking for tag 0x48 (service_descriptor).
/// Returns the service_name if found.
fn parse_service_name(descriptors: &[u8]) -> Option<String> {
    let mut pos = 0;
    while pos + 2 <= descriptors.len() {
        let tag = descriptors[pos];
        let len = descriptors[pos + 1] as usize;
        let desc_end = pos + 2 + len;
        if desc_end > descriptors.len() {
            break;
        }

        if tag == 0x48 && len >= 2 {
            // service_descriptor: service_type (1) + provider_name_length (1) + provider_name + service_name_length (1) + service_name
            let body = &descriptors[pos + 2..desc_end];
            // body[0] = service_type
            let provider_len = body[1] as usize;
            let sn_offset = 2 + provider_len;
            if sn_offset < body.len() {
                let sn_len = body[sn_offset] as usize;
                let sn_start = sn_offset + 1;
                if sn_start + sn_len <= body.len() {
                    let raw = &body[sn_start..sn_start + sn_len];
                    return Some(decode_dvb_text(raw));
                }
            }
        }
        pos = desc_end;
    }
    None
}

/// Decode DVB text per ETSI EN 300 468 Annex A (handling 1-byte, 2-byte `0x1F`,
/// and 3-byte `0x10 xx yy` character-table selectors, R22-P2-19).
fn decode_dvb_text(raw: &[u8]) -> String {
    if raw.is_empty() {
        return String::new();
    }

    let (bytes, is_utf8) = if raw[0] < 0x20 {
        match raw[0] {
            0x15 => (&raw[1..], true),
            0x10 if raw.len() >= 3 => (&raw[3..], false),
            0x1F if raw.len() >= 2 => (&raw[2..], false),
            _ => (&raw[1..], false),
        }
    } else {
        (raw, false)
    };

    if is_utf8 {
        String::from_utf8_lossy(bytes).into_owned()
    } else {
        // Latin-1 (ISO 8859-1) decoding
        bytes.iter().map(|&b| b as char).collect()
    }
}
