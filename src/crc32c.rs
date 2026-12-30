//! Castagnoli CRC-32C (RFC 3720 / iSCSI) and RocksDB wire masking.
//!
//! Over GF(2), the Castagnoli polynomial `0x1EDC6F41` (reflected `0x82F63B78`)
//! provides HD >= 4 up to 2,147,483,615 data bits. In WAL framing, physical and
//! logical recovery checks detect all single-bit flips of type, payload, CRC,
//! and trailer bytes, and other corruptions except with probability ~2^-32;
//! block-exceeding lengths never masquerade as `TORN_PAYLOAD_EOF`.

pub const K_MASK_DELTA: u32 = 0xA282_EAD8;

const CASTAGNOLI_POLY: u32 = 0x82F6_3B78;

#[cfg(feature = "mutants")]
const IEEE_POLY: u32 = 0xEDB8_8320;

const fn build_table(poly: u32) -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ poly;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32C_TABLE: [u32; 256] = build_table(CASTAGNOLI_POLY);

#[cfg(feature = "mutants")]
const IEEE_CRC32_TABLE: [u32; 256] = build_table(IEEE_POLY);

fn active_table() -> &'static [u32; 256] {
    #[cfg(feature = "mutants")]
    {
        if crate::mutant::is_active(crate::mutant::Mutant::IeeeCrc32Poly) {
            return &IEEE_CRC32_TABLE;
        }
    }
    &CRC32C_TABLE
}

pub fn crc32c(data: &[u8]) -> u32 {
    let table = active_table();
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
        crc = (crc >> 8) ^ table[idx];
    }
    crc ^ 0xFFFF_FFFF
}

pub fn crc32c_with_type(record_type: u8, payload: &[u8]) -> u32 {
    let table = active_table();
    let mut crc: u32 = 0xFFFF_FFFF;
    let first_idx = ((crc ^ u32::from(record_type)) & 0xFF) as usize;
    crc = (crc >> 8) ^ table[first_idx];
    for &b in payload {
        let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
        crc = (crc >> 8) ^ table[idx];
    }
    crc ^ 0xFFFF_FFFF
}

pub fn mask_crc(crc: u32) -> u32 {
    #[cfg(feature = "mutants")]
    {
        if crate::mutant::is_active(crate::mutant::Mutant::UnmaskedCrc) {
            return crc;
        }
    }
    crc.rotate_right(15).wrapping_add(K_MASK_DELTA)
}

pub fn unmask_crc(masked: u32) -> u32 {
    masked.wrapping_sub(K_MASK_DELTA).rotate_left(15)
}
