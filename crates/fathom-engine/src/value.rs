//! The decoded field-value tree, and its `serde` export shape.

use serde::Serialize;

fn to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// The type-tagged decoded value of one [`DecodedField`].
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FieldValue {
    UInt {
        value: u64,
    },
    Int {
        value: i64,
    },
    Bool {
        value: bool,
    },
    Bytes {
        hex: String,
    },
    String {
        value: String,
    },
    Enum {
        raw: u64,
        name: String,
    },
    Flags {
        raw: u64,
        bits: Vec<DecodedField>,
    },
    Struct {
        fields: Vec<DecodedField>,
    },
    Array {
        elements: Vec<DecodedField>,
    },
    Variant {
        case: String,
        fields: Vec<DecodedField>,
    },
    ProtocolRef {
        schema: String,
        fields: Vec<DecodedField>,
    },
    /// Bytes that were not (or could not be) dissected further: an unresolved
    /// `protocol_ref` target, or the `raw`/`unknown` dispatch fallback.
    Raw {
        schema_hint: Option<String>,
        hex: String,
    },
}

impl FieldValue {
    pub(crate) fn bytes(data: &[u8]) -> Self {
        FieldValue::Bytes { hex: to_hex(data) }
    }

    pub(crate) fn raw(schema_hint: Option<String>, data: &[u8]) -> Self {
        FieldValue::Raw {
            schema_hint,
            hex: to_hex(data),
        }
    }

    /// The field's own value as an unsigned integer, for checksum comparison. Only
    /// meaningful for the integer-shaped variants.
    pub(crate) fn as_u64(&self) -> Option<u64> {
        match self {
            FieldValue::UInt { value } => Some(*value),
            FieldValue::Int { value } => u64::try_from(*value).ok(),
            FieldValue::Enum { raw, .. } => Some(*raw),
            FieldValue::Bool { value } => Some(*value as u64),
            _ => None,
        }
    }
}

/// The result of independently recomputing a `validate:` checksum over a byte range.
#[derive(Debug, Clone, Serialize)]
pub struct ChecksumResult {
    pub algorithm: String,
    pub computed: u64,
    pub expected: u64,
    pub valid: bool,
}

/// One node in the decoded field-value tree.
#[derive(Debug, Clone, Serialize)]
pub struct DecodedField {
    pub name: String,
    #[serde(flatten)]
    pub value: FieldValue,
    /// Absolute bit offset from the start of this field's frame.
    pub bit_offset: u64,
    /// Number of bits this field consumed.
    pub bit_length: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checksum: Option<ChecksumResult>,
}
