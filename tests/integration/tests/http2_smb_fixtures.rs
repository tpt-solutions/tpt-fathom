//! Phase 6 decode-correctness tests: HTTP/2 and SMB2 schemas against the raw-frame fixtures
//! in `../fixtures/`. Each fixture is exactly one frame/message, matching both schemas'
//! documented "single message per decode() call" scope.

use std::fs;
use std::path::Path;

use fathom_engine::{DecodedField, FieldValue, SchemaRegistry, decode};
use fathom_schema::Schema;

fn schema(name: &str) -> Schema {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../../schemas/{name}.yaml"));
    fathom_schema::load_file(&path).unwrap_or_else(|e| panic!("failed to load {name}.yaml: {e}"))
}

fn fixture(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("../fixtures/{name}"));
    fs::read(&path).unwrap_or_else(|e| panic!("failed to read fixture {name}: {e}"))
}

fn field<'a>(fields: &'a [DecodedField], name: &str) -> &'a DecodedField {
    fields
        .iter()
        .find(|f| f.name == name)
        .unwrap_or_else(|| panic!("no field named '{name}' in {fields:#?}"))
}

fn try_field<'a>(fields: &'a [DecodedField], name: &str) -> Option<&'a DecodedField> {
    fields.iter().find(|f| f.name == name)
}

fn as_uint(f: &DecodedField) -> u64 {
    match f.value {
        FieldValue::UInt { value } => value,
        ref other => panic!("expected uint, got {other:?}"),
    }
}

fn as_bool(f: &DecodedField) -> bool {
    match f.value {
        FieldValue::Bool { value } => value,
        ref other => panic!("expected bool, got {other:?}"),
    }
}

fn as_enum_name(f: &DecodedField) -> &str {
    match &f.value {
        FieldValue::Enum { name, .. } => name,
        other => panic!("expected enum, got {other:?}"),
    }
}

fn as_bytes_hex(f: &DecodedField) -> &str {
    match &f.value {
        FieldValue::Bytes { hex } | FieldValue::Raw { hex, .. } => hex,
        other => panic!("expected bytes/raw, got {other:?}"),
    }
}

fn as_flags_bits(f: &DecodedField) -> &[DecodedField] {
    match &f.value {
        FieldValue::Flags { bits, .. } => bits,
        other => panic!("expected flags, got {other:?}"),
    }
}

fn as_variant(f: &DecodedField) -> (&str, &[DecodedField]) {
    match &f.value {
        FieldValue::Variant { case, fields } => (case, fields),
        other => panic!("expected variant, got {other:?}"),
    }
}

fn as_array(f: &DecodedField) -> &[DecodedField] {
    match &f.value {
        FieldValue::Array { elements } => elements,
        other => panic!("expected array, got {other:?}"),
    }
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn decodes_http2_settings_frame() {
    let http2 = schema("http2");
    let registry = SchemaRegistry::new();
    let bytes = fixture("http2_settings.bin");

    let frame = decode(&http2, &bytes, &registry).expect("http2 settings frame should decode");
    assert_eq!(as_uint(field(&frame, "length")), 12);
    assert_eq!(as_enum_name(field(&frame, "frame_type")), "SETTINGS");

    let (case, body) = as_variant(field(&frame, "payload"));
    assert_eq!(case, "SETTINGS");
    let settings = as_array(field(body, "settings"));
    assert_eq!(settings.len(), 2);
    let (first_case, first_fields) = match &settings[0].value {
        FieldValue::Struct { fields } => ("struct", fields.as_slice()),
        other => panic!("expected struct element, got {other:?}"),
    };
    assert_eq!(first_case, "struct");
    assert_eq!(
        as_enum_name(field(first_fields, "identifier")),
        "HEADER_TABLE_SIZE"
    );
    assert_eq!(as_uint(field(first_fields, "value")), 4096);
}

#[test]
fn decodes_http2_headers_frame() {
    let http2 = schema("http2");
    let registry = SchemaRegistry::new();
    let bytes = fixture("http2_headers.bin");

    let frame = decode(&http2, &bytes, &registry).expect("http2 headers frame should decode");
    assert_eq!(as_enum_name(field(&frame, "frame_type")), "HEADERS");
    let end_headers = as_flags_bits(field(&frame, "flags"))
        .iter()
        .find(|b| b.name == "end_headers")
        .unwrap();
    assert!(as_bool(end_headers));

    let (case, body) = as_variant(field(&frame, "payload"));
    assert_eq!(case, "HEADERS");
    assert!(try_field(body, "pad_length").is_none());
    assert!(try_field(body, "stream_dependency").is_none());
    assert_eq!(
        as_bytes_hex(field(body, "header_block_fragment")),
        to_hex(&[0x82, 0x86, 0x84, 0x01, 0x8c])
    );
}

#[test]
fn decodes_http2_headers_frame_with_padding_and_priority() {
    let http2 = schema("http2");
    let registry = SchemaRegistry::new();
    let bytes = fixture("http2_headers_padded_priority.bin");

    let frame = decode(&http2, &bytes, &registry).expect("http2 headers frame should decode");
    let (case, body) = as_variant(field(&frame, "payload"));
    assert_eq!(case, "HEADERS");
    assert_eq!(as_uint(field(body, "pad_length")), 2);

    let dep_bits = as_flags_bits(field(body, "stream_dependency"));
    let exclusive = dep_bits.iter().find(|b| b.name == "exclusive").unwrap();
    assert!(as_bool(exclusive));
    let dependency = dep_bits.iter().find(|b| b.name == "dependency").unwrap();
    assert_eq!(as_uint(dependency), 3);
    assert_eq!(as_uint(field(body, "weight")), 15);

    // header_block_fragment includes the trailing padding bytes (documented simplification).
    let frag = as_bytes_hex(field(body, "header_block_fragment"));
    assert_eq!(frag.len() / 2, 2 + 2); // 2 bytes header block + 2 bytes padding
}

#[test]
fn decodes_http2_data_frame() {
    let http2 = schema("http2");
    let registry = SchemaRegistry::new();
    let bytes = fixture("http2_data.bin");

    let frame = decode(&http2, &bytes, &registry).expect("http2 data frame should decode");
    let end_stream = as_flags_bits(field(&frame, "flags"))
        .iter()
        .find(|b| b.name == "end_stream_or_ack")
        .unwrap();
    assert!(as_bool(end_stream));

    let (case, body) = as_variant(field(&frame, "payload"));
    assert_eq!(case, "DATA");
    assert_eq!(as_bytes_hex(field(body, "data")), to_hex(b"hello-http2"));
}

#[test]
fn decodes_http2_window_update_frame() {
    let http2 = schema("http2");
    let registry = SchemaRegistry::new();
    let bytes = fixture("http2_window_update.bin");

    let frame = decode(&http2, &bytes, &registry).expect("http2 window_update frame should decode");
    let (case, body) = as_variant(field(&frame, "payload"));
    assert_eq!(case, "WINDOW_UPDATE");
    let bits = as_flags_bits(field(body, "window_size_increment"));
    let increment = bits.iter().find(|b| b.name == "increment").unwrap();
    assert_eq!(as_uint(increment), 65535);
}

#[test]
fn decodes_http2_rst_stream_frame() {
    let http2 = schema("http2");
    let registry = SchemaRegistry::new();
    let bytes = fixture("http2_rst_stream.bin");

    let frame = decode(&http2, &bytes, &registry).expect("http2 rst_stream frame should decode");
    let (case, body) = as_variant(field(&frame, "payload"));
    assert_eq!(case, "RST_STREAM");
    assert_eq!(as_enum_name(field(body, "error_code")), "CANCEL");
}

fn as_string(f: &DecodedField) -> &str {
    match &f.value {
        FieldValue::String { value } => value,
        other => panic!("expected string, got {other:?}"),
    }
}

#[test]
fn decodes_smb2_negotiate_request() {
    let smb = schema("smb");
    let registry = SchemaRegistry::new();
    let bytes = fixture("smb2_negotiate_request.bin");

    let msg = decode(&smb, &bytes, &registry).expect("smb2 negotiate request should decode");
    assert_eq!(as_enum_name(field(&msg, "command")), "NEGOTIATE");
    let server_to_redir = as_flags_bits(field(&msg, "flags"))
        .iter()
        .find(|b| b.name == "server_to_redir")
        .unwrap();
    assert!(!as_bool(server_to_redir));

    let (case, body) = as_variant(field(&msg, "body"));
    assert_eq!(case, "NEGOTIATE");
    assert_eq!(as_uint(field(body, "body_structure_size")), 36);
    assert_eq!(as_uint(field(body, "dialect_count")), 5);
    // response-only fields must not be present on the request path.
    assert!(try_field(body, "dialect_revision").is_none());
    assert!(try_field(body, "security_buffer").is_none());

    let dialects = as_array(field(body, "dialects"));
    assert_eq!(dialects.len(), 5);
    assert_eq!(as_uint(&dialects[4]), 0x0311);
}

#[test]
fn decodes_smb2_negotiate_response() {
    let smb = schema("smb");
    let registry = SchemaRegistry::new();
    let bytes = fixture("smb2_negotiate_response.bin");

    let msg = decode(&smb, &bytes, &registry).expect("smb2 negotiate response should decode");
    let server_to_redir = as_flags_bits(field(&msg, "flags"))
        .iter()
        .find(|b| b.name == "server_to_redir")
        .unwrap();
    assert!(as_bool(server_to_redir));

    let (case, body) = as_variant(field(&msg, "body"));
    assert_eq!(case, "NEGOTIATE");
    assert_eq!(as_uint(field(body, "body_structure_size")), 65);
    assert_eq!(as_enum_name(field(body, "dialect_revision")), "3.1.1");
    // request-only fields must not be present on the response path.
    assert!(try_field(body, "dialect_count").is_none());
    assert!(try_field(body, "dialects").is_none());
    assert_eq!(as_uint(field(body, "security_buffer_offset")), 128);
    assert_eq!(as_uint(field(body, "security_buffer_length")), 4);
    assert_eq!(
        as_bytes_hex(field(body, "security_buffer")),
        to_hex(&[0x60, 0x28, 0x06, 0x06])
    );
}

#[test]
fn decodes_smb2_tree_connect_request() {
    let smb = schema("smb");
    let registry = SchemaRegistry::new();
    let bytes = fixture("smb2_tree_connect_request.bin");

    let msg = decode(&smb, &bytes, &registry).expect("smb2 tree_connect request should decode");
    assert_eq!(as_enum_name(field(&msg, "command")), "TREE_CONNECT");

    let (case, body) = as_variant(field(&msg, "body"));
    assert_eq!(case, "TREE_CONNECT");
    assert_eq!(as_uint(field(body, "body_structure_size")), 9);
    assert_eq!(as_uint(field(body, "path_offset")), 72);
    assert_eq!(as_string(field(body, "path")), "\\\\server\\share");
}
