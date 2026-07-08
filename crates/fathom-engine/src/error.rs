use thiserror::Error;

/// A safe decode-time failure. The engine never panics on malformed or truncated input —
/// every bounds/consistency problem surfaces as one of these instead.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum EngineError {
    #[error(
        "field '{field}' truncated: needed {needed_bits} bits but only {available_bits} available"
    )]
    Truncated {
        field: String,
        needed_bits: u64,
        available_bits: u64,
    },

    #[error("field '{field}' requires a byte-aligned cursor position for a byte read")]
    Misaligned { field: String },

    #[error("field '{field}' has an invalid, zero, or unsupported length")]
    InvalidLength { field: String },

    #[error("field '{field}' is not valid text for its declared encoding")]
    InvalidText { field: String },

    #[error("field '{field}' has no null terminator before the end of its frame")]
    UnterminatedString { field: String },

    #[error("variant field '{field}' value '{value}' matched no case and no default was given")]
    VariantNoMatch { field: String, value: String },

    #[error("internal decode error in field '{field}': {reason}")]
    Internal { field: String, reason: String },
}
