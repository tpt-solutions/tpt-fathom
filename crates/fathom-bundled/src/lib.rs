//! Compile-time bundled protocol schemas and the single dispatch registry shared by
//! `fathom-cli` and `fathom-gui` (so the two frontends cannot drift apart).
//!
//! Schemas are embedded with `include_str!` from `schemas/*.yaml` at the workspace root.

use fathom_engine::SchemaRegistry;
use fathom_schema::Schema;

fn load_embedded(name: &str, yaml: &str) -> Schema {
    fathom_schema::load_str(yaml)
        .unwrap_or_else(|e| panic!("bundled {name}.yaml must be a valid schema: {e}"))
}

/// The default start-of-frame schema (Ethernet II).
pub fn ethernet_schema() -> Schema {
    load_embedded("ethernet", include_str!("../../../schemas/ethernet.yaml"))
}

/// Load a bundled schema by lowercased `protocol:` name (e.g. `"ipv4"`, `"dns"`).
pub fn schema_by_name(name: &str) -> Option<Schema> {
    let yaml = match name.to_lowercase().as_str() {
        "ethernet" => include_str!("../../../schemas/ethernet.yaml"),
        "ipv4" => include_str!("../../../schemas/ipv4.yaml"),
        "ipv6" => include_str!("../../../schemas/ipv6.yaml"),
        "tcp" => include_str!("../../../schemas/tcp.yaml"),
        "udp" => include_str!("../../../schemas/udp.yaml"),
        "icmp" => include_str!("../../../schemas/icmp.yaml"),
        "arp" => include_str!("../../../schemas/arp.yaml"),
        "dns" => include_str!("../../../schemas/dns.yaml"),
        "dhcp" => include_str!("../../../schemas/dhcp.yaml"),
        "dhcpv6" => include_str!("../../../schemas/dhcpv6.yaml"),
        "http" => include_str!("../../../schemas/http.yaml"),
        "http2" => include_str!("../../../schemas/http2.yaml"),
        "tls" => include_str!("../../../schemas/tls.yaml"),
        "vlan" => include_str!("../../../schemas/vlan.yaml"),
        "smb" | "smb2" => include_str!("../../../schemas/smb.yaml"),
        _ => return None,
    };
    Some(load_embedded(name, yaml))
}

/// Every bundled schema name (lowercased), for `--list-schemas`.
pub fn schema_names() -> Vec<&'static str> {
    vec![
        "ethernet", "ipv4", "ipv6", "tcp", "udp", "icmp", "arp", "dns", "dhcp", "dhcpv6", "http",
        "http2", "tls", "vlan", "smb",
    ]
}

/// Non-Ethernet schemas registered for `protocol_ref` dispatch (Ethernet itself is the
/// start schema, not a dispatch target).
pub fn dispatch_registry() -> SchemaRegistry {
    let mut registry = SchemaRegistry::new();
    for name in [
        "ipv4", "ipv6", "tcp", "udp", "icmp", "arp", "dns", "dhcp", "dhcpv6", "http", "http2",
        "tls", "vlan", "smb",
    ] {
        registry.insert(
            schema_by_name(name).unwrap_or_else(|| panic!("bundled schema {name} missing")),
        );
    }
    registry
}
