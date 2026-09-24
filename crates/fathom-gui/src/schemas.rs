//! Bundled schemas used to dissect every frame, and a helper to summarize the resulting
//! protocol chain (e.g. "Ethernet > IPv4 > TCP") for display in the packet list.
//!
//! Registry construction lives in `fathom-bundled` so CLI and GUI cannot drift apart.

use fathom_engine::{DecodedField, FieldValue};

pub use fathom_bundled::{dispatch_registry, ethernet_schema};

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
