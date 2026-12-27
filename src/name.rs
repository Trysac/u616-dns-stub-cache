//! Domain name validation and normalisation.

use crate::types::ResolveError;

/// Longest input accepted, in bytes.
const MAX_INPUT: usize = 512;
/// Longest name without the trailing dot, in bytes (RFC 1035).
const MAX_NAME: usize = 253;
/// Longest label, in bytes.
const MAX_LABEL: usize = 63;

/// Lower-cases the name and removes one trailing dot. The root name "." becomes an empty string.
pub(crate) fn normalize(name: &str) -> Result<String, ResolveError> {
    if name.len() > MAX_INPUT {
        return Err(ResolveError::InvalidName);
    }
    if name == "." {
        return Ok(String::new());
    }
    let trimmed = name.strip_suffix('.').unwrap_or(name);
    if trimmed.is_empty() || trimmed.len() > MAX_NAME {
        return Err(ResolveError::InvalidName);
    }
    for label in trimmed.split('.') {
        if label.is_empty()
            || label.len() > MAX_LABEL
            || !label.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(ResolveError::InvalidName);
        }
    }
    Ok(trimmed.to_ascii_lowercase())
}
