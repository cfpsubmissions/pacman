//! Helpers for displaying Fr, G1, G2 and byte strings (e.g. in examples).
//! Values are shown in hex; long values are truncated as "first_n...last_n".

use blst::{blst_fr, blst_p1, blst_p2};

use crate::helper::unsafe_helpers::blst_fr_to_bytes;

/// Format bytes as hex: first `first_n` hex chars, then "...", then last `last_n` hex chars.
/// If the byte slice is short enough, the full hex is shown.
pub fn hex_truncated(bytes: &[u8], first_n: usize, last_n: usize) -> String {
    let full: String = bytes.iter().map(|b| format!("{:02x}", b)).collect();
    if full.len() <= first_n + last_n {
        full
    } else {
        format!("{}...{}", &full[..first_n], &full[full.len() - last_n..])
    }
}

/// Fr (scalar) as truncated hex string (first 4 + "..." + last 4 hex chars).
pub fn fr_hex(fr: &blst_fr) -> String {
    let bytes = blst_fr_to_bytes(fr);
    hex_truncated(&bytes, 4, 4)
}

/// G1 point as truncated hex (compressed 48 bytes: first 4 + "..." + last 4 hex chars).
pub fn g1_hex(p: &blst_p1) -> String {
    let mut out = [0u8; 48];
    unsafe {
        blst::blst_p1_compress(out.as_mut_ptr(), p);
    }
    hex_truncated(&out, 4, 4)
}

/// G2 point as truncated hex (compressed 96 bytes per blst; first 4 + "..." + last 4 hex chars).
/// Uses blst_p2_compress (96 bytes). Do not use blst_p2_serialize which requires 192 bytes.
pub fn g2_hex(p: &blst_p2) -> String {
    let mut out = [0u8; 96];
    unsafe {
        blst::blst_p2_compress(out.as_mut_ptr(), p);
    }
    hex_truncated(&out, 4, 4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_hex_truncated_short() {
        let b = [0x12u8, 0x34]; // 4 hex chars
        assert_eq!(hex_truncated(&b, 4, 4), "1234");
    }

    #[test]
    fn test_hex_truncated_long() {
        let b = [0xab; 20]; // 40 hex chars
        let s = hex_truncated(&b, 4, 4);
        assert!(s.starts_with("abab"));
        assert!(s.contains("..."));
        assert!(s.ends_with("abab"));
    }
}
