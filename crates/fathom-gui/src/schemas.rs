//! Bundled schemas used to dissect every frame, and a helper to summarize the resulting
//! protocol chain (e.g. "Ethernet > IPv4 > TCP") for display in the packet list.

use fathom_engine::{DecodedField, FieldValue, SchemaRegistry};
use fathom_schema::Schema;

fn load_embedded(name: &str, yaml: &str) -> Schema {
    fathom_schema::load_str(yaml)
        .unwrap_or_else(|e| panic!("bundled {name}.yaml must be a valid schema: {e}"))
}

pub fn ethernet_schema() -> Schema {
    load_embedded("ethernet", include_str!("../../../schemas/ethernet.yaml"))
}

pub fn dispatch_registry() -> SchemaRegistry {
    let mut registry = SchemaRegistry::new();
    registry.insert(load_embedded(
        "ipv4",
        include_str!("../../../schemas/ipv4.yaml"),
    ));
    registry.insert(load_embedded(
        "tcp",
        include_str!("../../../schemas/tcp.yaml"),
    ));
    registry.insert(load_embedded(
        "udp",
        include_str!("../../../schemas/udp.yaml"),
    ));
    registry.insert(load_embedded(
        "dns",
        include_str!("../../../schemas/dns.yaml"),
    ));
    registry
}

/// Walks the decoded tree following `protocol_ref` links to build a human-readable summary of
/// the protocol stack, e.g. `["Ethernet", "IPv4", "TCP"]`.
pub fn protocol_chain(fields: &[DecodedField]) -> Vec<String> {
    let mut chain = vec!["Ethernet".to_string()];
    let mut current = fields;
    loop {
        if let Some((schema, next)) = current.iter().find_map(|f| match &f.value {
            FieldValue::ProtocolRef { schema, fields } => Some((schema.clone(), fields.as_slice())),
            _ => None,
        }) {
            chain.push(schema);
            current = next;
            continue;
        }
        if let Some(hint) = current.iter().find_map(|f| match &f.value {
            FieldValue::Raw {
                schema_hint: Some(hint),
                ..
            } => Some(hint.clone()),
            _ => None,
        }) {
            chain.push(format!("{hint} (undissected)"));
        }
        break;
    }
    chain
}
