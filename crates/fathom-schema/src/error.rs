use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum SchemaError {
    #[error("failed to read schema file {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("failed to parse YAML: {0}")]
    Parse(#[from] serde_yaml::Error),
    #[error(transparent)]
    Validation(#[from] ValidationError),
}

/// A single static-validation failure for a schema, raised at load time.
///
/// See "Validation performed at load time" in `docs/SCHEMA.md` for the full list of checks.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum ValidationError {
    #[error("duplicate field name '{name}' in {scope}")]
    DuplicateField { scope: String, name: String },

    #[error("field '{field}' references unknown or out-of-scope field '{reference}'")]
    UnknownFieldRef { field: String, reference: String },

    #[error("field '{field}' references '{reference}', which is not an integer/enum-typed field")]
    NonIntegerFieldRef { field: String, reference: String },

    #[error("field '{field}' has a zero-length `{kind}`")]
    ZeroLength { field: String, kind: &'static str },

    #[error("field '{field}' has an invalid `bytes` length; expected an integer or \"until_end\"")]
    InvalidBytesLength { field: String },

    #[error("field '{field}' uses `bytes: until_end` but is not the last field in its scope")]
    UntilEndNotLast { field: String },

    #[error(
        "array field '{field}' uses `repeat.until: end_of_field` but has no `length`/`length_ref`"
    )]
    UntilEndOfFieldWithoutLength { field: String },

    #[error("flags field '{field}' has overlapping or out-of-range bit ranges")]
    InvalidBitRanges { field: String },

    #[error(
        "enum field '{field}' has an invalid key '{key}' in `values` (expected decimal or 0x-hex integer)"
    )]
    InvalidEnumKey { field: String, key: String },

    #[error("enum field '{field}' has duplicate value {value:#x} in `values`")]
    DuplicateEnumValue { field: String, value: u64 },

    #[error("variant field '{field}' has no `cases`")]
    EmptyCases { field: String },

    #[error("protocol_ref field '{field}' has an empty dispatch `map`")]
    EmptyDispatchMap { field: String },
}
