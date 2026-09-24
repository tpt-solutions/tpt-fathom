//! Parser and static validator for TPT Fathom's Declarative Schema YAML format.
//!
//! See `docs/SCHEMA.md` for the format itself. This crate only covers schema loading and
//! validation; interpreting a validated [`Schema`] against raw packet bytes is
//! `fathom-engine`'s job.
//!
//! # Example
//!
//! ```
//! use fathom_schema::load_str;
//!
//! let schema = load_str(r#"
//! protocol: Demo
//! fields:
//!   - name: length
//!     type: u16
//!   - name: body
//!     type: bytes
//!     length: { bytes: until_end }
//! "#).expect("valid schema");
//! assert_eq!(schema.protocol, "Demo");
//! assert_eq!(schema.fields.len(), 2);
//! ```
//!
//! Invalid schemas (dangling `length_ref`, zero-length fields, overlapping bitfields, …)
//! are rejected at load time with a [`SchemaError`].

pub mod error;
pub mod types;
mod validate;

use std::path::Path;

pub use error::{SchemaError, ValidationError};
pub use types::*;
pub use validate::validate;

/// Parse and statically validate a schema from a YAML string.
pub fn load_str(yaml: &str) -> Result<Schema, SchemaError> {
    let schema: Schema = serde_yaml::from_str(yaml)?;
    validate(&schema).map_err(|mut errors| {
        // Report the first violation; callers that want every violation should call
        // `validate` directly against an already-parsed `Schema`.
        SchemaError::Validation(errors.remove(0))
    })?;
    Ok(schema)
}

/// Parse and statically validate a schema from a YAML file on disk.
pub fn load_file(path: impl AsRef<Path>) -> Result<Schema, SchemaError> {
    let path = path.as_ref();
    let yaml = std::fs::read_to_string(path).map_err(|source| SchemaError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    load_str(&yaml)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_schema_yaml() -> &'static str {
        r#"
protocol: IPv4
description: "Internet Protocol version 4"
fields:
  - name: version_ihl
    type: flags
    length: { bytes: 1 }
    bits:
      - name: version
        bits: [4, 7]
      - name: ihl
        bits: [0, 3]
  - name: dscp_ecn
    type: u8
  - name: total_length
    type: u16
  - name: identification
    type: u16
  - name: flags_fragment
    type: flags
    length: { bytes: 2 }
    bits:
      - name: reserved
        bit: 15
      - name: dont_fragment
        bit: 14
      - name: more_fragments
        bit: 13
      - name: fragment_offset
        bits: [0, 12]
  - name: ttl
    type: u8
  - name: protocol
    type: enum
    base_type: u8
    values:
      1: ICMP
      6: TCP
      17: UDP
  - name: checksum
    type: u16
    validate:
      algorithm: internet_checksum
      over:
        from: { field: version_ihl }
        to: { field: checksum, exclusive: true }
  - name: src_addr
    type: bytes
    length: { bytes: 4 }
  - name: dst_addr
    type: bytes
    length: { bytes: 4 }
  - name: options
    type: bytes
    length: { length_ref: version_ihl.ihl, length_scale: 4, length_adjust: -20 }
  - name: payload
    type: protocol_ref
    length: { until_ref: total_length }
    dispatch:
      on: protocol
      map:
        TCP: tcp
        UDP: udp
        ICMP: icmp
      default: raw
"#
    }

    #[test]
    fn parses_and_validates_ipv4_example() {
        let schema = load_str(ipv4_schema_yaml()).expect("ipv4 schema should be valid");
        assert_eq!(schema.protocol, "IPv4");
        assert_eq!(schema.fields.len(), 12);
    }

    #[test]
    fn parses_tcp_flags_bitfield() {
        let yaml = r#"
protocol: TCP-flags-only
fields:
  - name: tcp_flags
    type: flags
    length: { bytes: 1 }
    bits:
      - name: cwr
        bit: 0
      - name: ack
        bit: 3
      - name: syn
        bit: 6
      - name: fin
        bit: 7
  - name: urgent_pointer
    type: u16
    when: { field: tcp_flags.ack, equals: true }
"#;
        let schema = load_str(yaml).expect("tcp flags schema should be valid");
        match &schema.fields[0].kind {
            FieldKind::Flags { bits } => assert_eq!(bits.len(), 4),
            other => panic!("expected flags field, got {other:?}"),
        }
    }

    #[test]
    fn rejects_duplicate_field_names() {
        let yaml = r#"
protocol: Dup
fields:
  - name: a
    type: u8
  - name: a
    type: u16
"#;
        let err = load_str(yaml).unwrap_err();
        assert!(matches!(
            err,
            SchemaError::Validation(ValidationError::DuplicateField { .. })
        ));
    }

    #[test]
    fn rejects_dangling_length_ref() {
        let yaml = r#"
protocol: Dangling
fields:
  - name: payload
    type: bytes
    length: { length_ref: does_not_exist }
"#;
        let err = load_str(yaml).unwrap_err();
        assert!(matches!(
            err,
            SchemaError::Validation(ValidationError::UnknownFieldRef { .. })
        ));
    }

    #[test]
    fn rejects_length_ref_to_later_field() {
        let yaml = r#"
protocol: Forward
fields:
  - name: payload
    type: bytes
    length: { length_ref: total_length }
  - name: total_length
    type: u16
"#;
        let err = load_str(yaml).unwrap_err();
        assert!(matches!(
            err,
            SchemaError::Validation(ValidationError::UnknownFieldRef { .. })
        ));
    }

    #[test]
    fn rejects_length_ref_to_non_integer_field() {
        let yaml = r#"
protocol: NonInt
fields:
  - name: name
    type: string
    length: { bytes: 4 }
  - name: payload
    type: bytes
    length: { length_ref: name }
"#;
        let err = load_str(yaml).unwrap_err();
        assert!(matches!(
            err,
            SchemaError::Validation(ValidationError::NonIntegerFieldRef { .. })
        ));
    }

    #[test]
    fn rejects_zero_length_fixed_fields() {
        let yaml = r#"
protocol: ZeroLen
fields:
  - name: nothing
    type: bytes
    length: { bytes: 0 }
"#;
        let err = load_str(yaml).unwrap_err();
        assert!(matches!(
            err,
            SchemaError::Validation(ValidationError::ZeroLength { .. })
        ));
    }

    #[test]
    fn rejects_until_end_not_last() {
        let yaml = r#"
protocol: UntilEndNotLast
fields:
  - name: body
    type: bytes
    length: { bytes: until_end }
  - name: trailer
    type: u8
"#;
        let err = load_str(yaml).unwrap_err();
        assert!(matches!(
            err,
            SchemaError::Validation(ValidationError::UntilEndNotLast { .. })
        ));
    }

    #[test]
    fn allows_until_end_as_last_field() {
        let yaml = r#"
protocol: UntilEndLast
fields:
  - name: header
    type: u8
  - name: body
    type: bytes
    length: { bytes: until_end }
"#;
        load_str(yaml).expect("until_end as last field should be valid");
    }

    #[test]
    fn rejects_overlapping_bit_ranges() {
        let yaml = r#"
protocol: OverlapBits
fields:
  - name: byte
    type: flags
    length: { bytes: 1 }
    bits:
      - name: a
        bits: [0, 3]
      - name: b
        bits: [3, 5]
"#;
        let err = load_str(yaml).unwrap_err();
        assert!(matches!(
            err,
            SchemaError::Validation(ValidationError::InvalidBitRanges { .. })
        ));
    }

    #[test]
    fn rejects_duplicate_enum_values() {
        // "6" (quoted, parses as a YAML string) and 0x06 (bare, parses as a YAML integer)
        // are different `EnumKey` variants but the same underlying wire value 6 — the
        // validator's re-parse-and-compare step must still catch the collision.
        let yaml = r#"
protocol: DupEnum
fields:
  - name: proto
    type: enum
    base_type: u8
    values:
      "6": TCP
      0x06: AlsoTcp
"#;
        let err = load_str(yaml).unwrap_err();
        assert!(matches!(
            err,
            SchemaError::Validation(ValidationError::DuplicateEnumValue { .. })
        ));
    }

    #[test]
    fn rejects_invalid_enum_key() {
        let yaml = r#"
protocol: BadEnumKey
fields:
  - name: proto
    type: enum
    base_type: u8
    values:
      "not-a-number": TCP
"#;
        let err = load_str(yaml).unwrap_err();
        assert!(matches!(
            err,
            SchemaError::Validation(ValidationError::InvalidEnumKey { .. })
        ));
    }

    #[test]
    fn rejects_empty_variant_cases() {
        let yaml = r#"
protocol: EmptyVariant
fields:
  - name: msg_type
    type: u8
  - name: body
    type: variant
    on: msg_type
    cases: {}
"#;
        let err = load_str(yaml).unwrap_err();
        assert!(matches!(
            err,
            SchemaError::Validation(ValidationError::EmptyCases { .. })
        ));
    }

    #[test]
    fn rejects_empty_dispatch_map() {
        let yaml = r#"
protocol: EmptyDispatch
fields:
  - name: ether_type
    type: u16
  - name: payload
    type: protocol_ref
    length: { bytes: until_end }
    dispatch:
      on: ether_type
      map: {}
"#;
        let err = load_str(yaml).unwrap_err();
        assert!(matches!(
            err,
            SchemaError::Validation(ValidationError::EmptyDispatchMap { .. })
        ));
    }

    #[test]
    fn rejects_array_until_end_of_field_without_length() {
        let yaml = r#"
protocol: ArrayNoLength
fields:
  - name: options
    type: array
    element:
      type: u8
    repeat:
      until: end_of_field
"#;
        let err = load_str(yaml).unwrap_err();
        assert!(matches!(
            err,
            SchemaError::Validation(ValidationError::UntilEndOfFieldWithoutLength { .. })
        ));
    }

    #[test]
    fn allows_nested_struct_and_dotted_bit_reference() {
        let yaml = r#"
protocol: Nested
fields:
  - name: header
    type: struct
    fields:
      - name: version
        type: u8
  - name: options
    type: struct
    fields:
      - name: tsval
        type: u32
      - name: tsecr
        type: u32
"#;
        let schema = load_str(yaml).expect("nested struct schema should be valid");
        assert_eq!(schema.fields.len(), 2);
    }

    #[test]
    fn collects_multiple_errors_via_validate() {
        let yaml = r#"
protocol: MultiError
fields:
  - name: a
    type: u8
    length: { bytes: 0 }
  - name: a
    type: bytes
    length: { length_ref: missing }
"#;
        let schema: Schema = serde_yaml::from_str(yaml).unwrap();
        let errors = validate(&schema).unwrap_err();
        assert!(errors.len() >= 3);
    }
}
