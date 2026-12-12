//! Canonical decoding.

use crate::error::CoreError;

/// Decode `T` from exactly `bytes`; trailing bytes are an error.
pub fn decode_exact<T: tls_codec::Deserialize>(bytes: &[u8]) -> Result<T, CoreError> {
    let mut rest = bytes;
    let value = T::tls_deserialize(&mut rest).map_err(|_| CoreError::Codec)?;
    if rest.is_empty() {
        Ok(value)
    } else {
        Err(CoreError::Codec)
    }
}
