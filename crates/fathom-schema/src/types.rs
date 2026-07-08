//! Data model for the Declarative Schema format.
//!
//! This is a direct mapping of the format described in `docs/SCHEMA.md`. Keep the two in
//! sync when either changes.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// A complete Declarative Schema for one protocol.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct Schema {
    pub protocol: String,
    #[serde(default)]
    pub description: Option<String>,
    /// Default byte order for multi-byte integer fields; `Big` if unspecified.
    #[serde(default)]
    pub endianness: Option<Endianness>,
    pub fields: Vec<Field>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Endianness {
    #[default]
    Big,
    Little,
}

/// The underlying integer width used by `enum` fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub enum IntType {
    #[serde(rename = "u8")]
    U8,
    #[serde(rename = "u16")]
    U16,
    #[serde(rename = "u32")]
    U32,
    #[serde(rename = "u64")]
    U64,
}

/// A key in an `enum` field's `values` map. YAML lets these be written as bare decimal
/// (`6`), bare hex (`0x0800`), or quoted strings; `serde_yaml` parses unquoted numeric
/// scalars as integers, so this accepts either and validation re-parses [`EnumKey::Str`]
/// as decimal/hex.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(untagged)]
pub enum EnumKey {
    Int(u64),
    Str(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StringEncoding {
    Utf8,
    Ascii,
}

/// An absolute seek position, relative to the start of the current protocol frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub struct Offset {
    pub byte: u64,
    #[serde(default)]
    pub bit: u32,
}

/// A value for a `bytes:` length that may be a fixed count or the `until_end` sentinel.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum BytesValue {
    Fixed(u32),
    Symbol(String),
}

/// How much of the frame a field consumes.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum Length {
    Bits {
        bits: u32,
    },
    Bytes {
        bytes: BytesValue,
    },
    LengthRef {
        length_ref: String,
        #[serde(default)]
        length_adjust: i64,
    },
}

/// A single bit, or an inclusive range of bits, within a `flags` field.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum BitRange {
    Single { bit: u32 },
    Range { bits: (u32, u32) },
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct BitSpec {
    pub name: String,
    #[serde(flatten)]
    pub range: BitRange,
}

/// The shape decoded by one arm of a `variant` field.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct VariantCase {
    pub fields: Vec<Field>,
}

/// How an `array` field repeats its element.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum Repeat {
    Count { count: u64 },
    CountRef { count_ref: String },
    Until { until: UntilKind },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum UntilKind {
    EndOfField,
}

/// The (unnamed) shape of an `array` field's repeated element.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct ElementSchema {
    #[serde(flatten)]
    pub kind: FieldKind,
    #[serde(default)]
    pub length: Option<Length>,
    #[serde(default)]
    pub endianness: Option<Endianness>,
}

/// Where a `protocol_ref` field sends its remaining bytes.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct Dispatch {
    pub on: String,
    pub map: HashMap<String, String>,
    #[serde(default)]
    pub default: Option<String>,
}

/// A named field this field's value/range is compared or measured against.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct FieldRef {
    pub field: String,
    #[serde(default)]
    pub exclusive: bool,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct ChecksumRange {
    pub from: FieldRef,
    pub to: FieldRef,
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct Validate {
    #[serde(default)]
    pub algorithm: Option<String>,
    pub over: ChecksumRange,
    #[serde(default)]
    pub pseudo_header: Option<String>,
}

/// A literal compared against a decoded value in a `when:` condition.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(untagged)]
pub enum ConditionValue {
    Bool(bool),
    Int(i64),
    Str(String),
}

#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct Condition {
    pub field: String,
    pub equals: ConditionValue,
}

/// The type-specific payload of a [`Field`], selected by its `type:` tag.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
#[serde(tag = "type")]
pub enum FieldKind {
    #[serde(rename = "u8")]
    U8,
    #[serde(rename = "u16")]
    U16,
    #[serde(rename = "u32")]
    U32,
    #[serde(rename = "u64")]
    U64,
    #[serde(rename = "i8")]
    I8,
    #[serde(rename = "i16")]
    I16,
    #[serde(rename = "i32")]
    I32,
    #[serde(rename = "i64")]
    I64,
    #[serde(rename = "bytes")]
    Bytes,
    #[serde(rename = "string")]
    String {
        #[serde(default)]
        encoding: Option<StringEncoding>,
        #[serde(default)]
        null_terminated: bool,
    },
    #[serde(rename = "enum")]
    Enum {
        base_type: IntType,
        values: HashMap<EnumKey, String>,
        #[serde(default)]
        default: Option<String>,
    },
    #[serde(rename = "flags")]
    Flags { bits: Vec<BitSpec> },
    #[serde(rename = "struct")]
    Struct { fields: Vec<Field> },
    #[serde(rename = "array")]
    Array {
        element: Box<ElementSchema>,
        repeat: Repeat,
    },
    #[serde(rename = "protocol_ref")]
    ProtocolRef { dispatch: Dispatch },
    #[serde(rename = "variant")]
    Variant {
        on: String,
        cases: HashMap<String, VariantCase>,
        #[serde(default)]
        default: Option<VariantCase>,
    },
}

/// One field in a schema's `fields` list.
#[derive(Debug, Clone, PartialEq, Deserialize, Serialize)]
pub struct Field {
    pub name: String,
    #[serde(flatten)]
    pub kind: FieldKind,
    #[serde(default)]
    pub offset: Option<Offset>,
    #[serde(default)]
    pub length: Option<Length>,
    #[serde(default)]
    pub endianness: Option<Endianness>,
    #[serde(default)]
    pub when: Option<Condition>,
    #[serde(default)]
    pub validate: Option<Validate>,
}
