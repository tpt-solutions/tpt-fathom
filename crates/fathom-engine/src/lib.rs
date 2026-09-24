//! Interprets a validated `fathom-schema` [`Schema`](fathom_schema::Schema) against raw
//! packet bytes, producing a decoded field-value tree.
//!
//! All decode failures (truncated input, dangling dispatch, unterminated strings, ...)
//! surface as [`EngineError`] — nothing here panics or performs unchecked indexing on
//! attacker-controlled bytes.
//!
//! # Example
//!
//! ```
//! use fathom_engine::{SchemaRegistry, decode};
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
//! "#).unwrap();
//!
//! let registry = SchemaRegistry::new();
//! let fields = decode(&schema, &[0x00, 0x03, b'a', b'b', b'c'], &registry).unwrap();
//! assert_eq!(fields.len(), 2);
//! ```

mod cursor;
mod decode;
mod error;
mod registry;
mod value;

pub use decode::decode;
pub use error::EngineError;
pub use registry::SchemaRegistry;
pub use value::{ChecksumResult, DecodedField, FieldValue};

/// Serialize a decoded field-value tree to pretty-printed JSON.
pub fn to_json(fields: &[DecodedField]) -> serde_json::Result<String> {
    serde_json::to_string_pretty(fields)
}

/// Serialize a decoded field-value tree to YAML.
pub fn to_yaml(fields: &[DecodedField]) -> Result<String, serde_yaml::Error> {
    serde_yaml::to_string(fields)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fathom_schema::load_str;

    fn ipv4_schema() -> fathom_schema::Schema {
        load_str(
            r#"
protocol: IPv4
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
  - name: payload
    type: bytes
    length: { length_ref: total_length, length_adjust: -20 }
"#,
        )
        .expect("schema should be valid")
    }

    /// A minimal, correctly-checksummed 20-byte IPv4 header (no options) with a 4-byte
    /// payload, total_length = 24.
    fn ipv4_packet_bytes() -> Vec<u8> {
        let mut bytes = vec![
            0x45, // version=4, ihl=5
            0x00, // dscp/ecn
            0x00, 0x18, // total_length = 24
            0x00, 0x00, // identification
            0x00, 0x00, // flags/fragment
            0x40, // ttl = 64
            0x06, // protocol = TCP
            0x00, 0x00, // checksum placeholder
            192, 168, 0, 1, // src
            192, 168, 0, 2, // dst
        ];
        // Matches the schema's `validate.over`: version_ihl..checksum (exclusive), i.e. the
        // first 10 header bytes, which does not include checksum/src/dst.
        let checksum = {
            let mut sum: u32 = 0;
            for chunk in bytes[..10].chunks_exact(2) {
                sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
            }
            while sum >> 16 != 0 {
                sum = (sum & 0xFFFF) + (sum >> 16);
            }
            !(sum as u16)
        };
        bytes[10] = (checksum >> 8) as u8;
        bytes[11] = (checksum & 0xff) as u8;
        bytes.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]); // 4-byte payload
        bytes
    }

    #[test]
    fn decodes_ipv4_happy_path() {
        let schema = ipv4_schema();
        let bytes = ipv4_packet_bytes();
        let registry = SchemaRegistry::new();
        let fields = decode(&schema, &bytes, &registry).expect("decode should succeed");

        let by_name = |name: &str| fields.iter().find(|f| f.name == name).unwrap();

        match &by_name("version_ihl").value {
            FieldValue::Flags { raw, bits } => {
                assert_eq!(*raw, 0x45);
                let version = bits.iter().find(|b| b.name == "version").unwrap();
                assert!(matches!(version.value, FieldValue::UInt { value: 4 }));
                let ihl = bits.iter().find(|b| b.name == "ihl").unwrap();
                assert!(matches!(ihl.value, FieldValue::UInt { value: 5 }));
            }
            other => panic!("expected flags, got {other:?}"),
        }

        match &by_name("protocol").value {
            FieldValue::Enum { raw, name } => {
                assert_eq!(*raw, 6);
                assert_eq!(name, "TCP");
            }
            other => panic!("expected enum, got {other:?}"),
        }

        let checksum_field = by_name("checksum");
        let checksum = checksum_field
            .checksum
            .as_ref()
            .expect("checksum should be verified");
        assert!(checksum.valid, "checksum should validate: {checksum:?}");

        match &by_name("payload").value {
            FieldValue::Bytes { hex } => assert_eq!(hex, "deadbeef"),
            other => panic!("expected bytes, got {other:?}"),
        }

        // Round-trips through serde without error.
        let json = to_json(&fields).expect("json export should succeed");
        assert!(json.contains("\"name\": \"protocol\""));
    }

    #[test]
    fn truncated_input_is_a_clean_error_not_a_panic() {
        let schema = ipv4_schema();
        let full = ipv4_packet_bytes();
        // Cut the packet off mid-header (before src/dst addresses).
        let truncated = &full[..10];
        let registry = SchemaRegistry::new();

        let err =
            decode(&schema, truncated, &registry).expect_err("truncated input must fail cleanly");
        assert!(matches!(err, EngineError::Truncated { .. }), "got {err:?}");
    }

    #[test]
    fn truncated_payload_length_ref_is_reported() {
        let schema = ipv4_schema();
        let mut full = ipv4_packet_bytes();
        // total_length claims 24 bytes of frame, but truncate the actual payload short.
        full.truncate(22);
        let registry = SchemaRegistry::new();

        let err = decode(&schema, &full, &registry).expect_err("short payload must fail cleanly");
        assert!(matches!(err, EngineError::Truncated { .. }), "got {err:?}");
    }

    #[test]
    fn decodes_variant_field() {
        let schema = load_str(
            r#"
protocol: Variantly
fields:
  - name: msg_type
    type: enum
    base_type: u8
    values:
      1: Request
      2: Response
  - name: body
    type: variant
    on: msg_type
    cases:
      Request:
        fields:
          - name: request_id
            type: u16
      Response:
        fields:
          - name: status
            type: u8
"#,
        )
        .unwrap();

        let registry = SchemaRegistry::new();
        let bytes = [0x01, 0x00, 0x2a];
        let fields = decode(&schema, &bytes, &registry).unwrap();
        let body = fields.iter().find(|f| f.name == "body").unwrap();
        match &body.value {
            FieldValue::Variant { case, fields } => {
                assert_eq!(case, "Request");
                assert!(matches!(fields[0].value, FieldValue::UInt { value: 0x2a }));
            }
            other => panic!("expected variant, got {other:?}"),
        }
    }

    #[test]
    fn decodes_protocol_ref_with_registry() {
        let outer = load_str(
            r#"
protocol: Outer
fields:
  - name: kind
    type: enum
    base_type: u8
    values:
      1: Inner
  - name: payload
    type: protocol_ref
    length: { bytes: until_end }
    dispatch:
      on: kind
      map:
        Inner: inner
      default: raw
"#,
        )
        .unwrap();
        let inner = load_str(
            r#"
protocol: Inner
fields:
  - name: value
    type: u16
"#,
        )
        .unwrap();

        let mut registry = SchemaRegistry::new();
        registry.insert(inner);

        let bytes = [0x01, 0x12, 0x34];
        let fields = decode(&outer, &bytes, &registry).unwrap();
        let payload = fields.iter().find(|f| f.name == "payload").unwrap();
        match &payload.value {
            FieldValue::ProtocolRef { schema, fields } => {
                assert_eq!(schema, "inner");
                assert!(matches!(
                    fields[0].value,
                    FieldValue::UInt { value: 0x1234 }
                ));
            }
            other => panic!("expected protocol_ref, got {other:?}"),
        }
    }
}
