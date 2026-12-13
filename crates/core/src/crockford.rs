//! Fixed-length, unpadded Crockford base32 for GR1 and GP1.
use crate::CoreError;
use zeroize::Zeroizing;

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

pub(crate) fn encode(prefix: &str, raw: &[u8]) -> Result<Zeroizing<String>, CoreError> {
    let symbols = (raw.len() * 8).div_ceil(5);
    let mut out = Zeroizing::new(String::with_capacity(
        prefix.len() + symbols + symbols.div_ceil(4),
    ));
    out.push_str(prefix);
    let mut input = raw.iter();
    let mut bits = 0;
    let mut buf = 0u16;
    for i in 0..symbols {
        if i % 4 == 0 {
            out.push('-');
        }
        if bits < 5 {
            // The final partial symbol is padded on the right with zero bits.
            buf = (buf << 8) | u16::from(input.next().copied().unwrap_or_default());
            bits += 8;
        }
        bits -= 5;
        let index = usize::from((buf >> bits) & 31);
        out.push(char::from(*CROCKFORD.get(index).ok_or(CoreError::Codec)?));
    }
    Ok(out)
}

pub(crate) fn decode<const N: usize>(
    prefix: &[u8],
    input: impl Iterator<Item = u8>,
) -> Option<Zeroizing<[u8; N]>> {
    let mut chars = input
        .filter(|&b| b != b'-' && !b.is_ascii_whitespace())
        .map(|b| b.to_ascii_uppercase());
    for &expected in prefix {
        let b = chars.next()?;
        if b != expected && !(expected == b'1' && matches!(b, b'I' | b'L')) {
            return None;
        }
    }
    let mut raw = Zeroizing::new([0; N]);
    let mut bits = 0;
    let mut buf = 0u16;
    for byte in raw.iter_mut() {
        while bits < 8 {
            buf = (buf << 5) | u16::from(decode_crockford_char(chars.next()?)?);
            bits += 5;
        }
        bits -= 8;
        *byte = (buf >> bits) as u8;
    }
    // No extra symbols or alternate encodings in the unused low bits.
    if chars.next().is_some() || buf & ((1 << bits) - 1) != 0 {
        return None;
    }
    Some(raw)
}

fn decode_crockford_char(b: u8) -> Option<u8> {
    match b {
        b'0' | b'O' => Some(0),
        b'1' | b'I' | b'L' => Some(1),
        b'2'..=b'9' => Some(b - b'0'),
        b'A'..=b'H' => Some(b - b'A' + 10),
        b'J'..=b'K' => Some(b - b'J' + 18),
        b'M'..=b'N' => Some(b - b'M' + 20),
        b'P'..=b'T' => Some(b - b'P' + 22),
        b'V'..=b'Z' => Some(b - b'V' + 27),
        _ => None,
    }
}
