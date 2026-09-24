# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Declarative Schema format (`docs/SCHEMA.md`) with load-time static validation
- Panic-free decode engine (`fathom-engine`) producing a `DecodedField` tree
- Protocol schemas: Ethernet, IPv4, TCP, UDP, DNS, HTTP/2, SMB2, ARP, IPv6, ICMP,
  HTTP/1.x, TLS (record layer), VLAN (802.1Q + QinQ), DHCP, DHCPv6
- Multi-field `protocol_ref` `dispatch.on` (list form) for either-port matching
- End-to-end port dispatch: UDP/53 → DNS, UDP/67-68 → DHCP, UDP/546-547 → DHCPv6,
  TCP/445 → SMB2, TCP/80 → HTTP, TCP/443 → TLS
- Ethernet dispatch: IPv4, ARP, IPv6, VLAN; IPv4 dispatch: ICMP, TCP, UDP;
  VLAN dispatches inner IPv4/IPv6/ARP (and stacked QinQ tags)
- `ipv4_tcp_udp` pseudo-header checksum validation for nested TCP/UDP
- `crc32` checksum algorithm support; ICMP-style checksums that cover the checksum
  field itself are zeroed before recomputation
- Link-type plumbing from pcap/pcapng through `fathom-capture` to CLI start-schema
  selection (`LinkType`, `--start-schema`, Ethernet vs raw-IP)
- Shared `fathom-bundled` crate (single schema registry for CLI and GUI)
- CLI: `--version`, `--help` (exit 0), `--list-schemas`, `--yaml`, `--start-schema`;
  decode errors on stderr
- CLI: display filter `--filter <expr>` over the decoded field tree (presence, `==`/`!=`,
  `and`/`or`/`not`, parenthesized boolean expressions; integer/enum/string/bool/hex values;
  suffix path matching)
- CLI: BPF capture filter `-f <bpf>` for live capture (kernel-side prefilter)
- CLI: packet count limit `-c N` and capture export `-w <file.pcap>`
- CLI: pcap writing (`write_capture_file`, streaming `PcapStreamWriter` for live mode)
- CLI/capture: streaming `CaptureStream` file reader (BufReader, one packet at a time —
  multi-GB captures aren't loaded entirely into memory); pcapng Simple Packet Blocks
  accepted; interface linktypes and `if_tsresol` honored via `pcap-file`
- CLI live capture with link-type-aware start schema
- egui GUI with packet list, hex dump, field tree, file open, live capture
- GUI: search/filter box, export JSON, recent files, sortable columns, keyboard
  navigation (arrow keys / j/k, Cmd+C copy field), capture error log window
- AI schema-extraction tool (`tools/ai-extractor`) for drafting schemas from RFC text
- Fuzz corpus generator (`tools/fuzz`) with Ethernet/IPv4/TCP/UDP/DNS/HTTP/2/SMB2 seeds
- Integration fixture suite with real TCP checksums and deliberate bad-checksum frames
  plus ARP/IPv6/ICMP/HTTP/TLS/VLAN/QinQ frames
- Schema format: `length_scale` on `length_ref` (multiply referenced value before
  `length_adjust` — IPv4/TCP options from IHL/`data_offset` in 32-bit words) and
  `until_ref` (consume to an absolute frame offset — IPv4 payload after options)
- Schema format: UTF-16 string encodings `utf16_le`/`utf16_be` (SMB2 paths/filenames)
- Schema format: runtime `offset:` field references
  (`offset: { byte: { field: ... } }` — SMB2 security buffer / path addressing)
- Schema format: value-driven array repeat via `stop_when` (sentinel-terminated or
  self-delimiting sequences: DHCP option END/PAD walking, DNS label runs); combinable
  with `until: end_of_field` for early stop within a declared length; `not_equals`
  condition operator
- `dhcp.yaml`: walk `options` as TLV (code + length/value, PAD/END special-cased)
  instead of an opaque blob
- `dns.yaml`: parse question/answer/authority/additional sections — label sequences
  via `stop_when`, RR type/class enums, TTL, RDLENGTH/RDATA
- ARP addresses sized from `hardware_size`/`protocol_size` via `length_ref`
- TTY-aware ANSI color for checksum INVALID notes and decode errors (off when piped)
- GitHub issue templates (bug / feature / schema request), SECURITY.md, CONTRIBUTING.md
  (issues-only external contribution model)

### Fixed

- GUI swallowed interface-listing errors (`unwrap_or_default`)
- GUI `unreachable!()` panic risk in leaf-value renderer
- Dead `fathom-engine` dependency removed from `fathom-capture`
- LICENSE copyright-holder consistency (TPT Solutions)

### Changed

- `protocol_ref` child decode now inherits parent scalar/blob context (enables
  pseudo-header checksums and future parent-relative references)
- Unknown `protocol_ref` dispatch targets are marked `Raw { schema_hint: "… (unregistered)" }`
- Unknown checksum algorithms return `Ok(None)` (skip) instead of pretending to be "none"
