//! Reads a `.pcap`/`.pcapng` capture file, or captures live from a network interface, decodes
//! each frame starting from the bundled start schema (Ethernet by default, or the capture's
//! link type when known), and prints the result either as an indented field tree or as JSON.

mod filter;

use std::env;
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use fathom_bundled::{dispatch_registry, schema_by_name, schema_names};
use fathom_capture::{
    CaptureStream, CapturedPacket, LinkType, LiveCaptureStream, PcapStreamWriter,
    list_device_names, open_live_capture,
};
use fathom_engine::{DecodedField, FieldValue, SchemaRegistry, decode};
use fathom_schema::Schema;
use futures::StreamExt;
use serde::Serialize;

enum Source {
    File(PathBuf),
    Interface(String),
    ListInterfaces,
    ListSchemas,
}

struct Args {
    source: Source,
    json: bool,
    yaml: bool,
    start_schema: Option<String>,
    filter: Option<filter::Filter>,
    bpf: Option<String>,
    count: Option<usize>,
    write: Option<PathBuf>,
}

const USAGE: &str = "\
TPT Fathom — memory-safe declarative packet dissector

USAGE:
    fathom-cli <capture.pcap|capture.pcapng> [OPTIONS]
    fathom-cli --interface <name> [OPTIONS]
    fathom-cli --list-interfaces
    fathom-cli --list-schemas

OPTIONS:
    --json                  Emit JSON (array for files; JSON Lines for live capture)
    --yaml                  Emit a YAML document (file mode only)
    --start-schema <name>   Start dissection from this bundled schema instead of
                            auto-detecting from the capture's link type (default: ethernet)
    --filter <expr>         Display filter over the decoded field tree, e.g.
                            'protocol==TCP and dst_port==80' (see filter grammar below)
    -f <bpf>                Capture filter (classic BPF, live mode only), e.g. 'port 53'
    -c <N>                  Stop after N packets
    -w <file.pcap>          Write captured/read packets to a classic-pcap file
    --interface <name>      Capture live from the named interface until Ctrl+C
    --list-interfaces       Print capture interface names and exit
    --list-schemas          Print bundled schema names and exit
    -h, --help              Print this help and exit
    -V, --version           Print version and exit

DISPLAY FILTER (--filter):
    presence:   protocol            dst_port           payload.method
    compare:    protocol==TCP       dst_port!=443      name==\"GET /\"
    combine:    a and b             a or b             not a     (a)
    Values match integers (decimal), enums (name or number), strings, bools,
    and bytes as hex. Paths are suffix-matched, so bare leaf names work at any depth.

EXIT CODES:
    0  success (per-packet decode errors are reported in the output, not via exit code)
    1  usage error, unreadable capture, or capture-backend failure
";

fn parse_args() -> Result<Args, String> {
    let mut source = None;
    let mut json = false;
    let mut yaml = false;
    let mut start_schema = None;
    let mut filter_expr: Option<String> = None;
    let mut bpf: Option<String> = None;
    let mut count: Option<usize> = None;
    let mut write: Option<PathBuf> = None;
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--json" => json = true,
            "--yaml" => yaml = true,
            "-h" | "--help" => return Err(USAGE.to_string()),
            "-V" | "--version" => {
                return Err(format!("fathom-cli {}", env!("CARGO_PKG_VERSION")));
            }
            "--list-interfaces" if source.is_none() => source = Some(Source::ListInterfaces),
            "--list-schemas" if source.is_none() => source = Some(Source::ListSchemas),
            "--interface" if source.is_none() => {
                let name = args
                    .next()
                    .ok_or_else(|| format!("--interface requires a value\n\n{USAGE}"))?;
                source = Some(Source::Interface(name));
            }
            "--start-schema" => {
                let name = args
                    .next()
                    .ok_or_else(|| format!("--start-schema requires a value\n\n{USAGE}"))?;
                start_schema = Some(name);
            }
            "--filter" => {
                let expr = args
                    .next()
                    .ok_or_else(|| format!("--filter requires a value\n\n{USAGE}"))?;
                filter_expr = Some(expr);
            }
            "-f" => {
                let expr = args
                    .next()
                    .ok_or_else(|| format!("-f requires a BPF expression\n\n{USAGE}"))?;
                bpf = Some(expr);
            }
            "-c" => {
                let raw = args
                    .next()
                    .ok_or_else(|| format!("-c requires a packet count\n\n{USAGE}"))?;
                count = Some(raw.parse().map_err(|_| {
                    format!("invalid -c value '{raw}' (expected a number)\n\n{USAGE}")
                })?);
            }
            "-w" => {
                let raw = args
                    .next()
                    .ok_or_else(|| format!("-w requires an output path\n\n{USAGE}"))?;
                write = Some(PathBuf::from(raw));
            }
            other if other.starts_with('-') && other != "-" => {
                return Err(format!("unknown option '{other}'\n\n{USAGE}"));
            }
            other if source.is_none() => source = Some(Source::File(PathBuf::from(other))),
            other => return Err(format!("unexpected argument '{other}'\n\n{USAGE}")),
        }
    }
    if yaml && json {
        return Err(format!(
            "--json and --yaml are mutually exclusive\n\n{USAGE}"
        ));
    }
    if yaml && matches!(source, Some(Source::Interface(_))) {
        return Err(format!("--yaml is file-mode only\n\n{USAGE}"));
    }
    if bpf.is_some() && !matches!(source, Some(Source::Interface(_))) {
        return Err(format!(
            "-f (BPF capture filter) is live-mode only — for files use --filter\n\n{USAGE}"
        ));
    }
    if count == Some(0) {
        return Err(format!("-c requires a count of at least 1\n\n{USAGE}"));
    }
    let filter = match filter_expr {
        Some(expr) => Some(
            filter::parse(&expr)
                .map_err(|e| format!("invalid --filter expression: {e}\n\n{USAGE}"))?,
        ),
        None => None,
    };
    let source = source.ok_or_else(|| {
        format!("error: no input specified (capture file or --interface)\n\n{USAGE}")
    })?;
    Ok(Args {
        source,
        json,
        yaml,
        start_schema,
        filter,
        bpf,
        count,
        write,
    })
}

/// `--help` / `--version` print to stderr via the usage path but still exit 0.
fn is_info_message(msg: &str) -> bool {
    msg == USAGE || msg.starts_with("fathom-cli ")
}

fn pick_start_schema(explicit: Option<&str>, linktype: LinkType) -> Result<Schema, String> {
    if let Some(name) = explicit {
        return schema_by_name(name)
            .ok_or_else(|| format!("unknown start schema '{name}' (try --list-schemas)"));
    }
    let name = linktype.default_start_schema().ok_or_else(|| {
        format!(
            "capture link type DLT {} has no bundled start schema — pass --start-schema \
                 (available: {})",
            linktype.to_dlt(),
            schema_names().join(", ")
        )
    })?;
    schema_by_name(name).ok_or_else(|| format!("bundled start schema '{name}' failed to load"))
}

/// ANSI color helpers — only emit escapes when the target stream is a terminal, so
/// redirected/piped output stays clean for scripts and CI.
fn paint(stream_is_tty: bool, code: &str, text: &str) -> String {
    if stream_is_tty {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

fn stderr_tty() -> bool {
    std::io::stderr().is_terminal()
}

fn stdout_tty() -> bool {
    std::io::stdout().is_terminal()
}

#[tokio::main]
async fn main() -> ExitCode {
    let args = match parse_args() {
        Ok(args) => args,
        Err(message) => {
            eprintln!("{message}");
            return if is_info_message(&message) {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            };
        }
    };

    match &args.source {
        Source::ListInterfaces => run_list_interfaces(),
        Source::ListSchemas => {
            for name in schema_names() {
                println!("{name}");
            }
            ExitCode::SUCCESS
        }
        Source::File(path) => run_file(path, &args),
        Source::Interface(name) => run_live(name, &args).await,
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

fn run_file(path: &Path, args: &Args) -> ExitCode {
    let mut stream = match CaptureStream::open(path) {
        Ok(stream) => stream,
        Err(e) => {
            eprintln!("error: failed to read '{}': {e}", path.display());
            return ExitCode::FAILURE;
        }
    };

    let start = match pick_start_schema(args.start_schema.as_deref(), stream.linktype()) {
        Ok(schema) => schema,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let registry = dispatch_registry();

    let mut writer = match &args.write {
        Some(out) => match PcapStreamWriter::create(out, stream.linktype()) {
            Ok(w) => Some(w),
            Err(e) => {
                eprintln!("error: failed to create '{}': {e}", out.display());
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };

    // Stream packets one at a time so multi-GB captures aren't buffered twice
    // (file bytes + full packet vec). -c stops the read; -w writes each frame as seen.
    let limit = args.count.unwrap_or(usize::MAX);
    let mut index = 0usize;
    let mut json_items: Vec<PacketOutput> = Vec::new();
    let mut yaml_items: Vec<PacketOutput> = Vec::new();

    if args.json {
        print!("[");
    }

    loop {
        if index >= limit {
            break;
        }
        let Some(result) = stream.next_packet() else {
            break;
        };
        let packet = match result {
            Ok(p) => p,
            Err(e) => {
                eprintln!("error: failed to read packet: {e}");
                break;
            }
        };

        if let Some(w) = writer.as_mut() {
            if let Err(e) = w.write_packet(&packet) {
                eprintln!("error: failed to write capture: {e}");
                break;
            }
        }

        let decoded = decode(&start, &packet.data, &registry).map_err(|e| e.to_string());
        let kept = keep(args.filter.as_ref(), &decoded);
        let item = PacketOutput {
            index,
            timestamp_secs: packet.timestamp.as_secs_f64(),
            fields: match &decoded {
                Ok(fields) if kept => Some(fields.clone()),
                _ => None,
            },
            error: match &decoded {
                Err(e) if kept => Some(e.clone()),
                _ => None,
            },
        };

        if args.json {
            if kept {
                let prefix = if json_items.is_empty() { "" } else { "," };
                match serde_json::to_string(&item) {
                    Ok(s) => print!("{prefix}{s}"),
                    Err(e) => eprintln!("error: serialize: {e}"),
                }
                json_items.push(item);
            }
        } else if args.yaml {
            if kept {
                yaml_items.push(item);
            }
        } else {
            print_tree_entry(index, &packet, &start, &registry, args.filter.as_ref());
        }

        index += 1;
    }

    if args.json {
        println!("]");
    } else if args.yaml {
        match serde_yaml::to_string(&yaml_items) {
            Ok(y) => print!("{y}"),
            Err(e) => eprintln!("error: failed to serialize YAML: {e}"),
        }
    }

    if let Some(mut w) = writer {
        if let Err(e) = w.flush() {
            eprintln!("error: failed to flush capture file: {e}");
        }
    }
    ExitCode::SUCCESS
}

/// Captures live from `device` until interrupted (Ctrl+C), `-c N` packets, or stream end,
/// decoding and printing each frame as it arrives. `--json` mode prints one JSON object
/// per line (JSON Lines). Optional BPF (`-f`) filters in the kernel before frames arrive;
/// optional `-w` writes the same frames to a classic-pcap file as they stream in.
async fn run_live(device: &str, args: &Args) -> ExitCode {
    let live = match open_live_capture(device, args.bpf.as_deref()) {
        Ok(live) => live,
        Err(e) => {
            eprintln!("error: failed to open interface '{device}': {e}");
            return ExitCode::FAILURE;
        }
    };
    let LiveCaptureStream { linktype, stream } = live;
    let start = match pick_start_schema(args.start_schema.as_deref(), linktype) {
        Ok(schema) => schema,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::FAILURE;
        }
    };
    let mut writer = match &args.write {
        Some(path) => match PcapStreamWriter::create(path, linktype) {
            Ok(w) => Some(w),
            Err(e) => {
                eprintln!("error: failed to create '{}': {e}", path.display());
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };
    tokio::pin!(stream);

    let registry = dispatch_registry();
    let mut index = 0usize;
    let limit = args.count.unwrap_or(usize::MAX);

    loop {
        if index >= limit {
            break;
        }
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                break;
            }
            packet = stream.next() => {
                let Some(packet) = packet else {
                    break;
                };
                match packet {
                    Ok(packet) => {
                        if let Some(w) = writer.as_mut() {
                            if let Err(e) = w.write_packet(&packet) {
                                eprintln!("error: failed to write capture: {e}");
                                break;
                            }
                        }
                        if args.json {
                            print_json_line(index, &packet, &start, &registry, args.filter.as_ref());
                        } else {
                            print_tree_entry(index, &packet, &start, &registry, args.filter.as_ref());
                        }
                        index += 1;
                    }
                    Err(e) => eprintln!("error: capture failed: {e}"),
                }
            }
        }
    }

    if let Some(mut w) = writer {
        if let Err(e) = w.flush() {
            eprintln!("error: failed to flush capture file: {e}");
        }
    }
    ExitCode::SUCCESS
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

/// Apply the display filter to a successful decode; decode errors always pass (they're
/// not field trees a filter can match, and hiding them would be surprising).
fn keep(filter: Option<&filter::Filter>, decoded: &Result<Vec<DecodedField>, String>) -> bool {
    match (filter, decoded) {
        (None, _) => true,
        (Some(_), Err(_)) => true,
        (Some(f), Ok(fields)) => filter::matches(f, fields),
    }
}

fn print_json_line(
    index: usize,
    packet: &CapturedPacket,
    start: &Schema,
    registry: &SchemaRegistry,
    display: Option<&filter::Filter>,
) {
    let decoded = decode(start, &packet.data, registry).map_err(|e| e.to_string());
    if !keep(display, &decoded) {
        return;
    }
    let output = match decoded {
        Ok(fields) => PacketOutput {
            index,
            timestamp_secs: packet.timestamp.as_secs_f64(),
            fields: Some(fields),
            error: None,
        },
        Err(error) => PacketOutput {
            index,
            timestamp_secs: packet.timestamp.as_secs_f64(),
            fields: None,
            error: Some(error),
        },
    };
    match serde_json::to_string(&output) {
        Ok(json) => println!("{json}"),
        Err(e) => eprintln!("error: failed to serialize decoded packet: {e}"),
    }
}

fn print_tree_entry(
    index: usize,
    packet: &CapturedPacket,
    start: &Schema,
    registry: &SchemaRegistry,
    display: Option<&filter::Filter>,
) {
    match decode(start, &packet.data, registry) {
        Ok(fields) => {
            if let Some(f) = display {
                if !filter::matches(f, &fields) {
                    return;
                }
            }
            println!(
                "Packet #{index} ({} bytes, t={:.6}s)",
                packet.data.len(),
                packet.timestamp.as_secs_f64()
            );
            print_fields(&fields, 1);
            println!();
        }
        // Decode errors go to stderr so piping stdout stays clean.
        // Display filters don't hide them (they have no field tree to match).
        Err(e) => {
            let msg = paint(stderr_tty(), "31", &format!("  decode error: {e}"));
            eprintln!("{msg}");
        }
    }
}

fn print_fields(fields: &[DecodedField], depth: usize) {
    for field in fields {
        print_field(field, depth);
    }
}

fn print_field(field: &DecodedField, depth: usize) {
    let indent = "  ".repeat(depth);
    let tty = stdout_tty();
    let checksum_note = field
        .checksum
        .as_ref()
        .map(|c| {
            if c.valid {
                format!(" [checksum {} ok]", c.algorithm)
            } else {
                paint(
                    tty,
                    "31",
                    &format!(
                        " [checksum {} INVALID expected=0x{:x} computed=0x{:x}]",
                        c.algorithm, c.expected, c.computed
                    ),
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

// Ensure decode errors that reach stdout via println in older paths are gone: helper used by
// tests / future streaming writers that need stderr without panicking on EPIPE.
#[allow(dead_code)]
fn eprintln_flush(msg: &str) {
    let _ = writeln!(std::io::stderr(), "{msg}");
}
