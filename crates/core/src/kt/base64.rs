//! Strict standard Base64 codec (RFC 4648 §4) for C2SP signed notes.
//!
//! Public inputs only (no secrets). Refuses whitespace, URL-safe alphabet, missing or
//! extra padding, and non-zero trailing bits so every byte sequence has one canonical form.

use crate::CoreError;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn decode_char(b: u8) -> Result<u8, CoreError> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(CoreError::Codec),
    }
}

/// Encode `input` with the standard RFC 4648 §4 Base64 alphabet and `=` padding.
pub fn encode(input: &[u8]) -> String {
    if input.is_empty() {
        return String::new();
    }
    let out_len = input.len().div_ceil(3).saturating_mul(4);
    let mut out = String::with_capacity(out_len);
    for chunk in input.chunks(3) {
        match chunk {
            [b0, b1, b2] => {
                let n = (u32::from(*b0) << 16) | (u32::from(*b1) << 8) | u32::from(*b2);
                out.push(ALPHABET[((n >> 18) & 0x3f) as usize] as char);
                out.push(ALPHABET[((n >> 12) & 0x3f) as usize] as char);
                out.push(ALPHABET[((n >> 6) & 0x3f) as usize] as char);
                out.push(ALPHABET[(n & 0x3f) as usize] as char);
            }
            [b0, b1] => {
                let n = (u32::from(*b0) << 16) | (u32::from(*b1) << 8);
                out.push(ALPHABET[((n >> 18) & 0x3f) as usize] as char);
                out.push(ALPHABET[((n >> 12) & 0x3f) as usize] as char);
                out.push(ALPHABET[((n >> 6) & 0x3f) as usize] as char);
                out.push('=');
            }
            [b0] => {
                let n = u32::from(*b0) << 16;
                out.push(ALPHABET[((n >> 18) & 0x3f) as usize] as char);
                out.push(ALPHABET[((n >> 12) & 0x3f) as usize] as char);
                out.push('=');
                out.push('=');
            }
            _ => {}
        }
    }
    out
}

/// Strictly decode standard RFC 4648 §4 Base64 with required `=` padding.
pub fn decode(input: &[u8]) -> Result<Vec<u8>, CoreError> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let (chunks, remainder) = input.as_chunks::<4>();
    if !remainder.is_empty() {
        return Err(CoreError::Codec);
    }
    let chunk_count = chunks.len();
    let mut out = Vec::with_capacity(chunk_count.saturating_mul(3));
    for (idx, &[b0, b1, b2, b3]) in chunks.iter().enumerate() {
        let is_last = idx + 1 == chunk_count;
        let v0 = decode_char(b0)?;
        let v1 = decode_char(b1)?;
        match (b2 == b'=', b3 == b'=') {
            (false, false) => {
                let v2 = decode_char(b2)?;
                let v3 = decode_char(b3)?;
                out.push((v0 << 2) | (v1 >> 4));
                out.push((v1 << 4) | (v2 >> 2));
                out.push((v2 << 6) | v3);
            }
            (false, true) if is_last => {
                let v2 = decode_char(b2)?;
                if (v2 & 0x03) != 0 {
                    return Err(CoreError::Codec);
                }
                out.push((v0 << 2) | (v1 >> 4));
                out.push((v1 << 4) | (v2 >> 2));
            }
            (true, true) if is_last => {
                if (v1 & 0x0f) != 0 {
                    return Err(CoreError::Codec);
                }
                out.push((v0 << 2) | (v1 >> 4));
            }
            _ => return Err(CoreError::Codec),
        }
    }
    Ok(out)
}
