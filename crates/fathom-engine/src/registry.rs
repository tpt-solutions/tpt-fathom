//! Lookup of `protocol_ref` dispatch targets by logical schema name.

use std::collections::HashMap;

use fathom_schema::Schema;

/// The set of schemas a decode session knows about, keyed by lowercased `protocol:` name —
/// the same names used in a `protocol_ref` field's `dispatch.map` values.
#[derive(Debug, Default)]
pub struct SchemaRegistry {
    schemas: HashMap<String, Schema>,
}

impl SchemaRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, schema: Schema) {
        self.schemas.insert(schema.protocol.to_lowercase(), schema);
    }

    pub fn get(&self, name: &str) -> Option<&Schema> {
        self.schemas.get(&name.to_lowercase())
    }
}
