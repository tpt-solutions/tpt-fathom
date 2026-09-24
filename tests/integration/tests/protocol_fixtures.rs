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
    registry.insert(schema("ipv6"));
    registry.insert(schema("tcp"));
    registry.insert(schema("udp"));
    registry.insert(schema("icmp"));
    registry.insert(schema("arp"));
    registry.insert(schema("dns"));
    registry.insert(schema("dhcp"));
    registry.insert(schema("dhcpv6"));
    registry.insert(schema("http"));
    registry.insert(schema("tls"));
    registry.insert(schema("vlan"));
    registry.insert(schema("smb"));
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
        FieldValue::Bytes { hex } | FieldValue::Raw { hex, .. } => hex,
        other => panic!("expected bytes/raw, got {other:?}"),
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

fn as_array(f: &DecodedField) -> &[DecodedField] {
    match &f.value {
        FieldValue::Array { elements } => elements,
        other => panic!("expected array, got {other:?}"),
    }
}

fn as_struct_fields_of(f: &DecodedField) -> &[DecodedField] {
    match &f.value {
        FieldValue::Struct { fields } => fields,
        other => panic!("expected struct, got {other:?}"),
    }
}

fn as_variant_fields(f: &DecodedField) -> &[DecodedField] {
    match &f.value {
        FieldValue::Variant { fields, .. } => fields,
        other => panic!("expected variant, got {other:?}"),
    }
}

fn as_string(f: &DecodedField) -> &str {
    match &f.value {
        FieldValue::String { value } => value,
        other => panic!("expected string, got {other:?}"),
    }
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
    // Port 80 now dispatches to the HTTP schema rather than staying raw.
    let http_fields = as_struct_fields(field(tcp_fields, "payload"));
    match &field(http_fields, "message").value {
        FieldValue::String { value } => {
            assert_eq!(value, "GET / HTTP/1.0\r\n\r\n");
        }
        other => panic!("expected http string message, got {other:?}"),
    }

    // TCP checksum is verified against the IPv4 pseudo-header when nested under IPv4.
    let tcp_checksum = field(tcp_fields, "checksum")
        .checksum
        .as_ref()
        .expect("tcp checksum should be verified under ipv4");
    assert!(
        tcp_checksum.valid,
        "tcp checksum should be valid: {tcp_checksum:?}"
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
fn decodes_ethernet_ipv4_tcp_options_fixture() {
    let eth = schema("ethernet");
    let registry = full_registry();
    let bytes = fixture("ethernet_ipv4_tcp_options.bin");

    let frame = decode(&eth, &bytes, &registry).expect("frame with ip options should decode");
    let ip_fields = as_struct_fields(field(&frame, "payload"));
    match &field(ip_fields, "version_ihl").value {
        FieldValue::Flags { bits, .. } => {
            let ihl = bits.iter().find(|b| b.name == "ihl").unwrap();
            assert!(matches!(ihl.value, FieldValue::UInt { value: 6 }));
        }
        other => panic!("expected flags, got {other:?}"),
    }
    // options: four NOP bytes, sized via length_scale (ihl*4 - 20 = 4)
    assert_eq!(as_bytes_hex(field(ip_fields, "options")), "01010101");
    let tcp_fields = as_struct_fields(field(ip_fields, "payload"));
    assert_eq!(as_uint(field(tcp_fields, "src_port")), 51000);
    assert_eq!(as_uint(field(tcp_fields, "dst_port")), 80);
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
    assert_eq!(as_uint(field(udp_fields, "src_port")), 12345);
    assert_eq!(as_uint(field(udp_fields, "dst_port")), 9999);
    // Non-53 ports: payload stays raw (default of udp.yaml's dispatch).
    assert_eq!(
        as_bytes_hex(field(udp_fields, "payload")),
        to_hex(b"hello-udp")
    );
}

#[test]
fn decodes_ethernet_ipv4_udp_dns_via_port_dispatch() {
    let eth = schema("ethernet");
    let mut registry = full_registry();
    registry.insert(schema("dns"));
    let bytes = fixture("ethernet_ipv4_udp_dns.bin");

    let frame = decode(&eth, &bytes, &registry).expect("frame should decode");
    let ip_fields = as_struct_fields(field(&frame, "payload"));
    let udp_fields = as_struct_fields(field(ip_fields, "payload"));
    let dns_fields = as_struct_fields(field(udp_fields, "payload"));
    assert_eq!(as_uint(field(dns_fields, "transaction_id")), 0x1234);
    assert_eq!(as_uint(field(dns_fields, "question_count")), 1);
}

#[test]
fn decodes_ethernet_ipv4_udp_dhcp_via_port_dispatch() {
    let eth = schema("ethernet");
    let registry = full_registry();
    let bytes = fixture("ethernet_ipv4_udp_dhcp.bin");

    let frame = decode(&eth, &bytes, &registry).expect("dhcp frame should decode");
    let ip_fields = as_struct_fields(field(&frame, "payload"));
    let udp_fields = as_struct_fields(field(ip_fields, "payload"));
    assert_eq!(as_uint(field(udp_fields, "dst_port")), 67);
    let dhcp = as_struct_fields(field(udp_fields, "payload"));
    assert_eq!(as_enum_name(field(dhcp, "op")), "BOOTREQUEST");
    assert_eq!(as_enum_name(field(dhcp, "htype")), "Ethernet");
    assert_eq!(as_uint(field(dhcp, "hlen")), 6);
    assert_eq!(as_uint(field(dhcp, "xid")), 0x12345678);
    assert_eq!(as_uint(field(dhcp, "magic_cookie")), 0x63825363);

    // Options walked as TLV: message type, parameter list, END.
    let options = as_array(field(dhcp, "options"));
    assert_eq!(options.len(), 3);
    let opt0 = as_struct_fields_of(&options[0]);
    assert_eq!(as_enum_name(field(opt0, "code")), "MESSAGE_TYPE");
    let rest0_fields = as_variant_fields(field(opt0, "rest"));
    assert_eq!(as_uint(field(rest0_fields, "length")), 1);
    assert_eq!(as_bytes_hex(field(rest0_fields, "value")), "01");

    let opt1 = as_struct_fields_of(&options[1]);
    assert_eq!(as_enum_name(field(opt1, "code")), "PARAMETER_REQUEST_LIST");
    let rest1_fields = as_variant_fields(field(opt1, "rest"));
    assert_eq!(as_uint(field(rest1_fields, "length")), 4);
    assert_eq!(as_bytes_hex(field(rest1_fields, "value")), "0103060f");

    let opt2 = as_struct_fields_of(&options[2]);
    assert_eq!(as_enum_name(field(opt2, "code")), "END");
    // END is a single-byte option: its `rest` variant has no length/value subfields.
    assert!(as_variant_fields(field(opt2, "rest")).is_empty());
}

#[test]
fn decodes_ethernet_ipv6_dhcpv6_via_port_dispatch() {
    let eth = schema("ethernet");
    let registry = full_registry();
    let bytes = fixture("ethernet_ipv6_dhcpv6.bin");

    let frame = decode(&eth, &bytes, &registry).expect("dhcpv6 frame should decode");
    let ip6 = as_struct_fields(field(&frame, "payload"));
    let udp = as_struct_fields(field(ip6, "payload"));
    assert_eq!(as_uint(field(udp, "dst_port")), 547);
    let dhcpv6 = as_struct_fields(field(udp, "payload"));
    assert_eq!(as_enum_name(field(dhcpv6, "msg_type")), "SOLICIT");
    assert_eq!(
        as_bytes_hex(field(dhcpv6, "transaction_id")),
        to_hex(&[0x12, 0x34, 0x56])
    );
    assert_eq!(
        as_bytes_hex(field(dhcpv6, "options")),
        to_hex(&[0, 1, 0, 0])
    );
}

#[test]
fn decodes_ethernet_ipv4_tcp_smb_via_port_dispatch() {
    let eth = schema("ethernet");
    let mut registry = full_registry();
    registry.insert(schema("smb"));
    let bytes = fixture("ethernet_ipv4_tcp_smb.bin");

    let frame = decode(&eth, &bytes, &registry).expect("frame should decode");
    let ip_fields = as_struct_fields(field(&frame, "payload"));
    let tcp_fields = as_struct_fields(field(ip_fields, "payload"));
    assert_eq!(as_uint(field(tcp_fields, "dst_port")), 445);
    let smb_fields = as_struct_fields(field(tcp_fields, "payload"));
    assert_eq!(
        as_bytes_hex(field(smb_fields, "protocol_id")),
        to_hex(b"\xfeSMB")
    );
}

#[test]
fn invalid_tcp_checksum_is_reported() {
    let eth = schema("ethernet");
    let registry = full_registry();
    let bytes = fixture("ethernet_ipv4_tcp_bad_checksum.bin");

    let frame = decode(&eth, &bytes, &registry).expect("frame should still decode");
    let ip_fields = as_struct_fields(field(&frame, "payload"));
    let tcp_fields = as_struct_fields(field(ip_fields, "payload"));
    let checksum = field(tcp_fields, "checksum")
        .checksum
        .as_ref()
        .expect("tcp checksum should be verified");
    assert!(
        !checksum.valid,
        "deliberately corrupted checksum must be invalid: {checksum:?}"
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
    // No enclosing IPv4 in context: checksum verification is skipped (None), not failed.
    assert!(field(&fields, "checksum").checksum.is_none());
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

    // Question section is parsed: one question for example.com A IN.
    let questions = as_array(field(&fields, "questions"));
    assert_eq!(questions.len(), 1);
    let q = as_struct_fields_of(&questions[0]);
    let labels = as_array(field(q, "name"));
    // Labels: "example", "com", then the root terminator (label_length=0).
    assert_eq!(labels.len(), 3);
    let l0 = as_struct_fields_of(&labels[0]);
    assert_eq!(as_uint(field(l0, "label_length")), 7);
    assert_eq!(as_string(field(l0, "label")), "example");
    let l1 = as_struct_fields_of(&labels[1]);
    assert_eq!(as_uint(field(l1, "label_length")), 3);
    assert_eq!(as_string(field(l1, "label")), "com");
    let l2 = as_struct_fields_of(&labels[2]);
    assert_eq!(as_uint(field(l2, "label_length")), 0);
    assert_eq!(as_string(field(l2, "label")), "");
    assert_eq!(as_enum_name(field(q, "qtype")), "A");
    assert_eq!(as_enum_name(field(q, "qclass")), "IN");

    // Zero answer/authority/additional sections decode as empty arrays.
    assert_eq!(as_array(field(&fields, "answers")).len(), 0);
    assert_eq!(as_array(field(&fields, "authority")).len(), 0);
    assert_eq!(as_array(field(&fields, "additional")).len(), 0);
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

#[test]
fn decodes_ethernet_arp_request_via_dispatch() {
    let eth = schema("ethernet");
    let registry = full_registry();
    let bytes = fixture("ethernet_arp_request.bin");

    let frame = decode(&eth, &bytes, &registry).expect("arp frame should decode");
    assert_eq!(as_enum_name(field(&frame, "ether_type")), "ARP");
    let arp = as_struct_fields(field(&frame, "payload"));
    assert_eq!(as_enum_name(field(arp, "hardware_type")), "Ethernet");
    assert_eq!(as_enum_name(field(arp, "protocol_type")), "IPv4");
    assert_eq!(as_enum_name(field(arp, "opcode")), "request");
    assert_eq!(as_uint(field(arp, "hardware_size")), 6);
    assert_eq!(as_uint(field(arp, "protocol_size")), 4);
    assert_eq!(
        as_bytes_hex(field(arp, "sender_ip")),
        to_hex(&[10, 0, 0, 1])
    );
    assert_eq!(
        as_bytes_hex(field(arp, "target_ip")),
        to_hex(&[10, 0, 0, 2])
    );
}

#[test]
fn decodes_ethernet_ipv6_udp_via_dispatch() {
    let eth = schema("ethernet");
    let registry = full_registry();
    let bytes = fixture("ethernet_ipv6_udp.bin");

    let frame = decode(&eth, &bytes, &registry).expect("ipv6 frame should decode");
    assert_eq!(as_enum_name(field(&frame, "ether_type")), "IPv6");
    let ip6 = as_struct_fields(field(&frame, "payload"));
    match &field(ip6, "version_tc_flow").value {
        FieldValue::Flags { bits, .. } => {
            let version = bits.iter().find(|b| b.name == "version").unwrap();
            assert!(matches!(version.value, FieldValue::UInt { value: 6 }));
        }
        other => panic!("expected flags, got {other:?}"),
    }
    assert_eq!(as_uint(field(ip6, "payload_length")), 16); // 8-byte UDP header + 8-byte payload
    assert_eq!(as_enum_name(field(ip6, "next_header")), "UDP");
    let udp = as_struct_fields(field(ip6, "payload"));
    assert_eq!(as_uint(field(udp, "dst_port")), 9999);
    assert_eq!(as_bytes_hex(field(udp, "payload")), to_hex(b"hello-v6"));
}

#[test]
fn decodes_ethernet_ipv4_icmp_echo_via_dispatch() {
    let eth = schema("ethernet");
    let registry = full_registry();
    let bytes = fixture("ethernet_ipv4_icmp_echo.bin");

    let frame = decode(&eth, &bytes, &registry).expect("icmp frame should decode");
    let ip = as_struct_fields(field(&frame, "payload"));
    assert_eq!(as_enum_name(field(ip, "protocol")), "ICMP");
    let icmp = as_struct_fields(field(ip, "payload"));
    assert_eq!(as_enum_name(field(icmp, "type")), "echo_request");
    assert_eq!(as_uint(field(icmp, "code")), 0);
    let cs = field(icmp, "checksum")
        .checksum
        .as_ref()
        .expect("icmp checksum should be verified");
    assert!(cs.valid, "icmp checksum should be valid: {cs:?}");
    assert_eq!(as_bytes_hex(field(icmp, "payload")), to_hex(b"abcd"));
}

#[test]
fn decodes_ethernet_ipv4_tcp_http_via_port_dispatch() {
    let eth = schema("ethernet");
    let registry = full_registry();
    let bytes = fixture("ethernet_ipv4_tcp_http.bin");

    let frame = decode(&eth, &bytes, &registry).expect("http frame should decode");
    let ip = as_struct_fields(field(&frame, "payload"));
    let tcp = as_struct_fields(field(ip, "payload"));
    assert_eq!(as_uint(field(tcp, "dst_port")), 80);
    let http = as_struct_fields(field(tcp, "payload"));
    match &field(http, "message").value {
        FieldValue::String { value } => {
            assert!(
                value.starts_with("GET /index.html HTTP/1.1"),
                "got {value:?}"
            );
            assert!(value.contains("Host: example.com"));
        }
        other => panic!("expected string message, got {other:?}"),
    }
}

#[test]
fn decodes_ethernet_ipv4_tcp_tls_via_port_dispatch() {
    let eth = schema("ethernet");
    let registry = full_registry();
    let bytes = fixture("ethernet_ipv4_tcp_tls.bin");

    let frame = decode(&eth, &bytes, &registry).expect("tls frame should decode");
    let ip = as_struct_fields(field(&frame, "payload"));
    let tcp = as_struct_fields(field(ip, "payload"));
    assert_eq!(as_uint(field(tcp, "dst_port")), 443);
    let tls = as_struct_fields(field(tcp, "payload"));
    assert_eq!(as_enum_name(field(tls, "content_type")), "handshake");
    assert_eq!(as_enum_name(field(tls, "version")), "TLS_1_2");
    assert_eq!(as_uint(field(tls, "length")), 32);
    let payload_hex = as_bytes_hex(field(tls, "payload"));
    assert_eq!(payload_hex.len(), 64);
    assert!(payload_hex.chars().all(|c| c == '0'
        || c == '1'
        || c == '2'
        || c == '3'
        || c == '4'
        || c == '5'
        || c == '6'
        || c == '7'
        || c == '8'
        || c == '9'
        || c == 'a'
        || c == 'b'
        || c == 'c'
        || c == 'd'
        || c == 'e'
        || c == 'f'));
    // bytes(range(32)) = 00 01 02 … 1f
    assert!(payload_hex.starts_with("00010203"));
    assert!(payload_hex.ends_with("1c1d1e1f"));
}

fn bitfield_uint(f: &DecodedField, bit_name: &str) -> u64 {
    match &f.value {
        FieldValue::Flags { bits, .. } => {
            let b = bits
                .iter()
                .find(|b| b.name == bit_name)
                .unwrap_or_else(|| panic!("no bit '{bit_name}' in {f:?}"));
            match b.value {
                FieldValue::UInt { value } => value,
                FieldValue::Bool { value } => value as u64,
                ref other => panic!("expected uint/bool bit, got {other:?}"),
            }
        }
        other => panic!("expected flags, got {other:?}"),
    }
}

#[test]
fn decodes_ethernet_vlan_ipv4_tcp() {
    let eth = schema("ethernet");
    let registry = full_registry();
    let bytes = fixture("ethernet_vlan_ipv4_tcp.bin");

    let frame = decode(&eth, &bytes, &registry).expect("vlan frame should decode");
    assert_eq!(as_enum_name(field(&frame, "ether_type")), "VLAN");
    let vlan = as_struct_fields(field(&frame, "payload"));
    assert_eq!(bitfield_uint(field(vlan, "tci"), "vid"), 100);
    assert_eq!(bitfield_uint(field(vlan, "tci"), "pcp"), 0);
    assert_eq!(as_enum_name(field(vlan, "ether_type")), "IPv4");
    let ip = as_struct_fields(field(vlan, "payload"));
    assert_eq!(as_enum_name(field(ip, "protocol")), "TCP");
    let tcp = as_struct_fields(field(ip, "payload"));
    assert_eq!(as_uint(field(tcp, "dst_port")), 80);
    let http = as_struct_fields(field(tcp, "payload"));
    match &field(http, "message").value {
        FieldValue::String { value } => assert!(value.starts_with("GET / HTTP/1.0")),
        other => panic!("expected http string, got {other:?}"),
    }
}

#[test]
fn decodes_ethernet_qinq_ipv4_udp() {
    let eth = schema("ethernet");
    let registry = full_registry();
    let bytes = fixture("ethernet_qinq_ipv4_udp.bin");

    let frame = decode(&eth, &bytes, &registry).expect("qinq frame should decode");
    assert_eq!(as_enum_name(field(&frame, "ether_type")), "VLAN");
    let outer = as_struct_fields(field(&frame, "payload"));
    assert_eq!(bitfield_uint(field(outer, "tci"), "vid"), 10);
    assert_eq!(bitfield_uint(field(outer, "tci"), "pcp"), 5);
    assert_eq!(as_enum_name(field(outer, "ether_type")), "VLAN");
    let inner = as_struct_fields(field(outer, "payload"));
    assert_eq!(bitfield_uint(field(inner, "tci"), "vid"), 200);
    assert_eq!(bitfield_uint(field(inner, "tci"), "dei"), 1);
    assert_eq!(as_enum_name(field(inner, "ether_type")), "IPv4");
    let ip = as_struct_fields(field(inner, "payload"));
    assert_eq!(as_enum_name(field(ip, "protocol")), "UDP");
    let udp = as_struct_fields(field(ip, "payload"));
    assert_eq!(as_uint(field(udp, "dst_port")), 9999);
    assert_eq!(as_bytes_hex(field(udp, "payload")), to_hex(b"hello-qinq"));
}
