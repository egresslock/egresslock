//! A pure-Rust RFC 4648 `base64` standard-alphabet decoder
//! (`EGL-682` D2 — the ~45-line replacement for every
//! `base64 -d` subprocess).
//!
//! The batch op `G` (the raw loopback HTTP response) and
//! `GW_CLEANUP_SCRIPT`'s `cfg`/`find` payloads ride base64 so the
//! container records stay single-line and TAB-free; the host side
//! decodes them **in memory** — zero `base64(1)` execs and zero
//! host temp files (`verify_gateway` is strictly zero-disk-write).
//!
//! Accepted input: the standard alphabet `A–Z a–z 0–9 + /` with `=`
//! padding, optionally broken by ASCII whitespace (GNU `base64 -d`
//! ignores newlines). Everything else — an invalid character, a
//! wrong-length quantum, mis-placed padding, or trailing garbage
//! after the padding — is rejected: a failed decode is a failed
//! read, never an empty payload.

/// Decode standard-alphabet base64 (`RFC 4648 §4`) in memory.
///
/// `None` on any malformed input (the caller maps it to its own
/// named read failure — this decoder never guesses).
#[must_use]
pub fn decode_base64_standard(input: &[u8]) -> Option<Vec<u8>> {
    fn value_of(byte: u8) -> Option<u32> {
        match byte {
            b'A'..=b'Z' => Some(u32::from(byte - b'A')),
            b'a'..=b'z' => Some(u32::from(byte - b'a') + 26),
            b'0'..=b'9' => Some(u32::from(byte - b'0') + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    // Strip every ASCII whitespace byte up front (GNU base64 -d
    // skips `\n`; accepting the full whitespace set is a tightening
    // that cannot change a valid payload's decode).
    let compact: Vec<u8> = input
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    let len = compact.len();
    if len % 4 != 0 {
        return None;
    }
    // GNU `base64 -d` accepts empty input (empty output, rc 0) —
    // an empty payload must not read as a decode failure.
    if len == 0 {
        return Some(Vec::new());
    }
    let quanta = len / 4;
    // The padding shape must be 0, 1, or 2 `=` at the very end of
    // the LAST quantum only (`=` anywhere else is malformed).
    let last = &compact[len - 4..];
    let padding = last.iter().rev().take_while(|b| **b == b'=').count();
    if padding > 2 {
        return None;
    }
    if compact[..len - 4].contains(&b'=') {
        return None;
    }
    if padding > 0 && quanta > 1 && compact[len - 5] == b'=' {
        return None;
    }
    let mut out = Vec::with_capacity(quanta * 3);
    for (qi, quantum) in compact.chunks_exact(4).enumerate() {
        let is_last = qi + 1 == quanta;
        let symbols = if is_last { 4 - padding } else { 4 };
        let mut acc = 0u32;
        for (bi, byte) in quantum.iter().enumerate() {
            if bi < symbols {
                acc = (acc << 6) | value_of(*byte)?;
            } else if *byte != b'=' {
                return None;
            }
        }
        // A non-padded quantum yields 3 bytes; `==` yields 1, `=`
        // yields 2. The unused low bits must be zero (canonical
        // encoding) — GNU base64 checks this too.
        match symbols {
            4 => {
                out.push(((acc >> 16) & 0xff) as u8);
                out.push(((acc >> 8) & 0xff) as u8);
                out.push((acc & 0xff) as u8);
            }
            3 => {
                // 18 bits accumulated from the bottom: the low 2
                // bits must be zero.
                if acc & 0x3 != 0 {
                    return None;
                }
                out.push(((acc >> 10) & 0xff) as u8);
                out.push(((acc >> 2) & 0xff) as u8);
            }
            2 => {
                // 12 bits accumulated from the bottom: the low 4
                // bits must be zero.
                if acc & 0xf != 0 {
                    return None;
                }
                out.push((acc >> 4) as u8);
            }
            _ => return None,
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_rfc4648_vectors_and_wrapped_input() {
        assert_eq!(decode_base64_standard(b""), Some(Vec::new()));
        assert_eq!(decode_base64_standard(b"Zg=="), Some(b"f".to_vec()));
        assert_eq!(decode_base64_standard(b"Zm8="), Some(b"fo".to_vec()));
        assert_eq!(decode_base64_standard(b"Zm9v"), Some(b"foo".to_vec()));
        assert_eq!(
            decode_base64_standard(b"Zm9vYmFy"),
            Some(b"foobar".to_vec())
        );
        // Newline-wrapped input decodes like GNU `base64 -d`.
        assert_eq!(
            decode_base64_standard(b"Zm9v\nYmFy\n"),
            Some(b"foobar".to_vec())
        );
        // Binary-safe: the EGL-393 HTTP payloads are arbitrary bytes.
        let raw: Vec<u8> = (0..=255u8).chain(0..13u8).collect();
        // 268 bytes -> padding 0; encode by hand via the table.
        let table: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut encoded = Vec::new();
        for chunk in raw.chunks(3) {
            let b = [
                chunk[0],
                *chunk.get(1).unwrap_or(&0),
                *chunk.get(2).unwrap_or(&0),
            ];
            let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
            encoded.push(table[(n >> 18) as usize & 63]);
            encoded.push(table[(n >> 12) as usize & 63]);
            encoded.push(table[(n >> 6) as usize & 63]);
            encoded.push(table[n as usize & 63]);
        }
        match raw.len() % 3 {
            0 => {}
            1 => {
                encoded.pop();
                encoded.pop();
                encoded.push(b'=');
                encoded.push(b'=');
            }
            _ => {
                encoded.pop();
                encoded.push(b'=');
            }
        }
        assert_eq!(decode_base64_standard(&encoded), Some(raw));
    }

    #[test]
    fn rejects_every_malformed_shape() {
        // Bad length.
        assert_eq!(decode_base64_standard(b"Zm9vYmE"), None);
        assert_eq!(decode_base64_standard(b"Z"), None);
        // Invalid characters.
        assert_eq!(decode_base64_standard(b"Zm9v-==="), None);
        assert_eq!(decode_base64_standard(b"@@@@@@@@"), None);
        // Padding in the wrong place.
        assert_eq!(decode_base64_standard(b"Zm=vYmFy"), None);
        // Padding count beyond 2.
        assert_eq!(decode_base64_standard(b"Zm====="), None);
        assert_eq!(decode_base64_standard(b"===="), None);
        // Non-canonical trailing bits.
        assert_eq!(decode_base64_standard(b"Zh=="), None);
        assert_eq!(decode_base64_standard(b"Zm9="), None);
    }
}
