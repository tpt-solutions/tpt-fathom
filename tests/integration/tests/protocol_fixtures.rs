//! Decode-correctness tests: run the Phase 3 schemas against the raw-frame fixtures in
//! `../fixtures/` and assert on the decoded tree, exercising `protocol_ref` dispatch across
//! schema files (Ethernet -> IPv4 -> TCP/UDP) as well as each schema standalone.

use std::fs;
use std::path::Path;

use fathom_engine::{DecodedField, EngineError, FieldValue, SchemaRegistry, decode};
use fathom_schema::Schema;

fn schema(name: &str) -> Schema {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../../schemas/{name}.yaml"));
    fathom_schema::load_file(&path).unwrap_or_else(|e| panic!("failed to load {name}.yaml: {e}"))
}

fn fixture(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../fixtures/{name}"));
    fs::read(&path).unwrap_or_else(|e| panic!("failed to read fixture {name}: {e}"))
}

fn full_registry() -> SchemaRegistry {
    let mut registry = SchemaRegistry::new();
    registry.insert(schema("ipv4"));
    registry.insert(schema("tcp"));
    registry.insert(schema("udp"));
    registry
}

fn field<'a>(fields: &'a [DecodedField], name: &str) -> &'a DecodedField {
    fields
        .iter()
        .find(|f| f.name == name)
        .unwrap_or_else(|| panic!("no field named '{name}' in {fields:#?}"))
}

fn as_uint(f: &DecodedField) -> u64 {
    match f.value {
        FieldValue::UInt { value } => value,
        ref other => panic!("expected uint, got {other:?}"),
    }
}

fn as_bytes_hex(f: &DecodedField) -> &str {
    match &f.value {
        FieldValue::Bytes { hex } => hex,
        other => panic!("expected bytes, got {other:?}"),
    }
}

fn as_enum_name(f: &DecodedField) -> &str {
    match &f.value {
        FieldValue::Enum { name, .. } => name,
        other => panic!("expected enum, got {other:?}"),
    }
}

fn as_struct_fields(f: &DecodedField) -> &[DecodedField] {
    match &f.value {
        FieldValue::ProtocolRef { fields, .. } => fields,
        other => panic!("expected protocol_ref, got {other:?}"),
    }
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn decodes_ethernet_ipv4_tcp_fixture() {
    let eth = schema("ethernet");
    let registry = full_registry();
    let bytes = fixture("ethernet_ipv4_tcp.bin");

    let frame = decode(&eth, &bytes, &registry).expect("ethernet frame should decode");
    assert_eq!(as_enum_name(field(&frame, "ether_type")), "IPv4");

    let ip_fields = as_struct_fields(field(&frame, "payload"));
    assert_eq!(as_enum_name(field(ip_fields, "protocol")), "TCP");
    let ip_checksum = field(ip_fields, "checksum")
        .checksum
        .as_ref()
        .expect("ipv4 checksum should be verified");
    assert!(
        ip_checksum.valid,
        "ipv4 checksum should be valid: {ip_checksum:?}"
    );

    let tcp_fields = as_struct_fields(field(ip_fields, "payload"));
    assert_eq!(as_uint(field(tcp_fields, "src_port")), 51000);
    assert_eq!(as_uint(field(tcp_fields, "dst_port")), 80);
    assert_eq!(
        as_bytes_hex(field(tcp_fields, "payload")),
        to_hex(b"GET / HTTP/1.0\r\n\r\n")
    );

    // offset_flags is a bitfield: SYN should be set, everything else in that byte clear.
    match &field(tcp_fields, "offset_flags").value {
        FieldValue::Flags { bits, .. } => {
            let syn = bits.iter().find(|b| b.name == "syn").unwrap();
            assert!(matches!(syn.value, FieldValue::Bool { value: true }));
            let fin = bits.iter().find(|b| b.name == "fin").unwrap();
            assert!(matches!(fin.value, FieldValue::Bool { value: false }));
            let data_offset = bits.iter().find(|b| b.name == "data_offset").unwrap();
            assert!(matches!(data_offset.value, FieldValue::UInt { value: 5 }));
        }
        other => panic!("expected flags, got {other:?}"),
    }
}

#[test]
fn decodes_ethernet_ipv4_udp_fixture() {
    let eth = schema("ethernet");
    let registry = full_registry();
    let bytes = fixture("ethernet_ipv4_udp.bin");

    let frame = decode(&eth, &bytes, &registry).expect("ethernet frame should decode");
    let ip_fields = as_struct_fields(field(&frame, "payload"));
    assert_eq!(as_enum_name(field(ip_fields, "protocol")), "UDP");

    let udp_fields = as_struct_fields(field(ip_fields, "payload"));
    assert_eq!(as_uint(field(udp_fields, "src_port")), 53000);
    assert_eq!(as_uint(field(udp_fields, "dst_port")), 53);
    assert_eq!(
        as_bytes_hex(field(udp_fields, "payload")),
        to_hex(b"hello-udp")
    );
}

#[test]
fn decodes_tcp_schema_standalone() {
    let tcp = schema("tcp");
    let registry = SchemaRegistry::new();
    let bytes = fixture("tcp_only.bin");

    let fields = decode(&tcp, &bytes, &registry).expect("tcp header should decode");
    assert_eq!(as_uint(field(&fields, "src_port")), 12345);
    assert_eq!(as_uint(field(&fields, "dst_port")), 443);
    assert_eq!(as_bytes_hex(field(&fields, "payload")), to_hex(b"ok"));
}

#[test]
fn decodes_udp_schema_standalone() {
    let udp = schema("udp");
    let registry = SchemaRegistry::new();
    let bytes = fixture("udp_only.bin");

    let fields = decode(&udp, &bytes, &registry).expect("udp header should decode");
    assert_eq!(as_uint(field(&fields, "src_port")), 34567);
    assert_eq!(as_uint(field(&fields, "dst_port")), 7);
    assert_eq!(as_uint(field(&fields, "length")), 12);
    assert_eq!(as_bytes_hex(field(&fields, "payload")), to_hex(b"ping"));
}

#[test]
fn decodes_dns_header_fixture() {
    let dns = schema("dns");
    let registry = SchemaRegistry::new();
    let bytes = fixture("dns_query.bin");

    let fields = decode(&dns, &bytes, &registry).expect("dns header should decode");
    assert_eq!(as_uint(field(&fields, "transaction_id")), 0x1234);
    assert_eq!(as_uint(field(&fields, "question_count")), 1);
    assert_eq!(as_uint(field(&fields, "answer_count")), 0);

    match &field(&fields, "flags").value {
        FieldValue::Flags { bits, .. } => {
            let qr = bits.iter().find(|b| b.name == "qr").unwrap();
            assert!(
                matches!(qr.value, FieldValue::Bool { value: false }),
                "qr should be a query"
            );
            let rd = bits.iter().find(|b| b.name == "recursion_desired").unwrap();
            assert!(matches!(rd.value, FieldValue::Bool { value: true }));
        }
        other => panic!("expected flags, got {other:?}"),
    }

    // Not parsed further (see dns.yaml's description) but must be present and complete.
    let body_len_bytes = as_bytes_hex(field(&fields, "body")).len() / 2;
    assert_eq!(body_len_bytes, bytes.len() - 12);
}

#[test]
fn truncated_fixture_fails_safely_not_a_panic() {
    let eth = schema("ethernet");
    let registry = full_registry();
    let bytes = fixture("ethernet_ipv4_tcp.bin");

    // Cut the frame off partway through the IPv4 header — well past Ethernet's own fields,
    // deep inside a `protocol_ref`-dispatched child schema.
    let truncated = &bytes[..20];
    let err = decode(&eth, truncated, &registry).expect_err("truncated capture must not decode");
    assert!(matches!(err, EngineError::Truncated { .. }), "got {err:?}");
}
