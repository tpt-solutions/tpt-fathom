//! Reads a `.pcap`/`.pcapng` capture file, or captures live from a network interface, decodes
//! each frame starting from Ethernet, and prints the result either as an indented field tree
//! or as JSON.

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

use fathom_capture::{CapturedPacket, list_device_names, open_live_capture, read_capture_file};
use fathom_engine::{DecodedField, FieldValue, SchemaRegistry, decode};
use fathom_schema::Schema;
use futures::StreamExt;
use serde::Serialize;

enum Source {
    File(PathBuf),
    Interface(String),
    ListInterfaces,
}

struct Args {
    source: Source,
    json: bool,
}

fn usage() -> String {
    "usage: fathom-cli <capture.pcap|capture.pcapng> [--json]\n       \
     fathom-cli --interface <name> [--json]\n       \
     fathom-cli --list-interfaces"
        .to_string()
}

fn parse_args() -> Result<Args, String> {
    let mut source = None;
    let mut json = false;
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--json" => json = true,
            "-h" | "--help" => return Err(usage()),
            "--list-interfaces" if source.is_none() => source = Some(Source::ListInterfaces),
            "--interface" if source.is_none() => {
                let name = args
                    .next()
                    .ok_or_else(|| format!("--interface requires a value\n\n{}", usage()))?;
                source = Some(Source::Interface(name));
            }
            other if source.is_none() => source = Some(Source::File(PathBuf::from(other))),
            other => return Err(format!("unexpected argument '{other}'\n\n{}", usage())),
        }
    }
    let source = source.ok_or_else(usage)?;
    Ok(Args { source, json })
}

fn load_embedded(name: &str, yaml: &str) -> Schema {
    fathom_schema::load_str(yaml)
        .unwrap_or_else(|e| panic!("bundled {name}.yaml must be a valid schema: {e}"))
}

fn ethernet_schema() -> Schema {
    load_embedded("ethernet", include_str!("../../../schemas/ethernet.yaml"))
}

fn dispatch_registry() -> SchemaRegistry {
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

#[tokio::main]
async fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(args) => args,
        Err(message) => {
            eprintln!("{message}");
            return ExitCode::FAILURE;
        }
    };

    match args.source {
        Source::ListInterfaces => run_list_interfaces(),
        Source::File(path) => run_file(&path, args.json),
        Source::Interface(name) => run_live(&name, args.json).await,
    }
}

fn run_list_interfaces() -> ExitCode {
    match list_device_names() {
        Ok(names) => {
            for name in names {
                println!("{name}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("error: failed to list interfaces: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_file(path: &std::path::Path, json: bool) -> ExitCode {
    let packets = match read_capture_file(path) {
        Ok(packets) => packets,
        Err(e) => {
            eprintln!("error: failed to read '{}': {e}", path.display());
            return ExitCode::FAILURE;
        }
    };

    let ethernet = ethernet_schema();
    let registry = dispatch_registry();

    if json {
        print_json(&packets, &ethernet, &registry);
    } else {
        for (index, packet) in packets.iter().enumerate() {
            print_tree_entry(index, packet, &ethernet, &registry);
        }
    }

    ExitCode::SUCCESS
}

/// Captures live from `device` until interrupted (Ctrl+C), decoding and printing each frame as
/// it arrives. `--json` mode prints one JSON object per line (JSON Lines), since — unlike file
/// mode — there's no fixed end to wrap in a single JSON array.
async fn run_live(device: &str, json: bool) -> ExitCode {
    let stream = match open_live_capture(device) {
        Ok(stream) => stream,
        Err(e) => {
            eprintln!("error: failed to open interface '{device}': {e}");
            return ExitCode::FAILURE;
        }
    };
    tokio::pin!(stream);

    let ethernet = ethernet_schema();
    let registry = dispatch_registry();
    let mut index = 0usize;

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                return ExitCode::SUCCESS;
            }
            packet = stream.next() => {
                let Some(packet) = packet else {
                    return ExitCode::SUCCESS;
                };
                match packet {
                    Ok(packet) => {
                        if json {
                            print_json_line(index, &packet, &ethernet, &registry);
                        } else {
                            print_tree_entry(index, &packet, &ethernet, &registry);
                        }
                        index += 1;
                    }
                    Err(e) => eprintln!("error: capture failed: {e}"),
                }
            }
        }
    }
}

#[derive(Serialize)]
struct PacketOutput {
    index: usize,
    timestamp_secs: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    fields: Option<Vec<DecodedField>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

fn packet_output(
    index: usize,
    packet: &CapturedPacket,
    ethernet: &Schema,
    registry: &SchemaRegistry,
) -> PacketOutput {
    match decode(ethernet, &packet.data, registry) {
        Ok(fields) => PacketOutput {
            index,
            timestamp_secs: packet.timestamp.as_secs_f64(),
            fields: Some(fields),
            error: None,
        },
        Err(e) => PacketOutput {
            index,
            timestamp_secs: packet.timestamp.as_secs_f64(),
            fields: None,
            error: Some(e.to_string()),
        },
    }
}

fn print_json(packets: &[CapturedPacket], ethernet: &Schema, registry: &SchemaRegistry) {
    let output: Vec<PacketOutput> = packets
        .iter()
        .enumerate()
        .map(|(index, packet)| packet_output(index, packet, ethernet, registry))
        .collect();

    match serde_json::to_string_pretty(&output) {
        Ok(json) => println!("{json}"),
        Err(e) => eprintln!("error: failed to serialize decoded packets: {e}"),
    }
}

fn print_json_line(
    index: usize,
    packet: &CapturedPacket,
    ethernet: &Schema,
    registry: &SchemaRegistry,
) {
    let output = packet_output(index, packet, ethernet, registry);
    match serde_json::to_string(&output) {
        Ok(json) => println!("{json}"),
        Err(e) => eprintln!("error: failed to serialize decoded packet: {e}"),
    }
}

fn print_tree_entry(
    index: usize,
    packet: &CapturedPacket,
    ethernet: &Schema,
    registry: &SchemaRegistry,
) {
    println!(
        "Packet #{index} ({} bytes, t={:.6}s)",
        packet.data.len(),
        packet.timestamp.as_secs_f64()
    );
    match decode(ethernet, &packet.data, registry) {
        Ok(fields) => print_fields(&fields, 1),
        Err(e) => println!("  decode error: {e}"),
    }
    println!();
}

fn print_fields(fields: &[DecodedField], depth: usize) {
    for field in fields {
        print_field(field, depth);
    }
}

fn print_field(field: &DecodedField, depth: usize) {
    let indent = "  ".repeat(depth);
    let checksum_note = field
        .checksum
        .as_ref()
        .map(|c| {
            if c.valid {
                format!(" [checksum {} ok]", c.algorithm)
            } else {
                format!(
                    " [checksum {} INVALID expected=0x{:x} computed=0x{:x}]",
                    c.algorithm, c.expected, c.computed
                )
            }
        })
        .unwrap_or_default();

    match &field.value {
        FieldValue::UInt { value } => println!("{indent}{}: {value}{checksum_note}", field.name),
        FieldValue::Int { value } => println!("{indent}{}: {value}{checksum_note}", field.name),
        FieldValue::Bool { value } => println!("{indent}{}: {value}{checksum_note}", field.name),
        FieldValue::Bytes { hex } => println!("{indent}{}: 0x{hex}{checksum_note}", field.name),
        FieldValue::String { value } => {
            println!("{indent}{}: {value:?}{checksum_note}", field.name)
        }
        FieldValue::Enum { raw, name } => {
            println!("{indent}{}: {name} ({raw}){checksum_note}", field.name)
        }
        FieldValue::Flags { raw, bits } => {
            println!("{indent}{}: 0x{raw:x}{checksum_note}", field.name);
            print_fields(bits, depth + 1);
        }
        FieldValue::Struct { fields } => {
            println!("{indent}{}:", field.name);
            print_fields(fields, depth + 1);
        }
        FieldValue::Array { elements } => {
            println!("{indent}{}: [{} elements]", field.name, elements.len());
            print_fields(elements, depth + 1);
        }
        FieldValue::Variant { case, fields } => {
            println!("{indent}{}: variant {case}", field.name);
            print_fields(fields, depth + 1);
        }
        FieldValue::ProtocolRef { schema, fields } => {
            println!("{indent}{}: -> {schema}", field.name);
            print_fields(fields, depth + 1);
        }
        FieldValue::Raw { schema_hint, hex } => {
            let hint = schema_hint.as_deref().unwrap_or("unknown");
            println!(
                "{indent}{}: raw ({hint}) 0x{hex}{checksum_note}",
                field.name
            );
        }
    }
}
