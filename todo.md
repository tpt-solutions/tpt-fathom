# TPT Fathom — Project Todo

Tracks all work toward v1 of TPT Fathom (memory-safe, declarative-schema Wireshark successor).
See `docs/SCHEMA.md` for the Declarative Schema format, and `README.md` for architecture/usage.

## Phase 0 — Bootstrap

- [x] Read spec.txt and clarify scope with user
- [x] Write todo.md
- [x] `git init`, `.gitignore`
- [x] `LICENSE` (Apache-2.0)
- [x] `README.md` skeleton
- [x] Cargo workspace + 5 crates (`fathom-schema`, `fathom-engine`, `fathom-capture`, `fathom-cli`, `fathom-gui`)
- [x] `.github/workflows/ci.yml` (fmt, clippy, build, test)
- [x] `schemas/`, `tools/ai-extractor/`, `tools/fuzz/`, `tests/fixtures/`, `tests/integration/`, `docs/` skeleton dirs
- [x] `cargo build --workspace` succeeds

## Phase 1 — Declarative Schema format

- [x] Write `docs/SCHEMA.md`: field types, byte/bit offsets & lengths, endianness, fixed vs.
      variable-length fields, conditional/variant fields, nested/child protocol refs, checksums
- [x] `fathom-schema`: serde_yaml parser for the format
- [x] `fathom-schema`: schema validation (bounds consistency, dangling refs) at load time
- [x] Unit tests for schema parsing/validation

## Phase 2 — Core dissection engine

- [x] `fathom-engine`: zerocopy-based decode of schema + raw bytes -> field-value tree
- [x] Safe bounds checks — no panics/UB on truncated/malformed input
- [x] `serde`-based export of decoded tree to JSON/YAML
- [x] Unit tests for engine decode paths (happy path + truncated input)

## Phase 3 — First protocol schemas (simple)

- [x] `schemas/ethernet.yaml`
- [x] `schemas/ipv4.yaml`
- [x] `schemas/tcp.yaml`
- [x] `schemas/udp.yaml`
- [x] `schemas/dns.yaml`
- [x] `tests/fixtures/`: sample raw-frame fixtures for each of the above (a real `.pcap`
      fixture, `sample.pcap`, was added in Phase 4 once `fathom-capture` could read one)
- [x] `tests/integration/`: decode-correctness tests against fixtures (`fathom-integration-tests` workspace crate)

## Phase 4 — CLI

- [x] `fathom-cli`: read `.pcap`/`.pcapng` file, decode each packet via engine + schemas
- [x] `fathom-cli`: print decoded tree and/or export JSON

## Phase 5 — Fuzz testing (manual)

- [x] `tools/fuzz`: script generating malformed/truncated packets per protocol (no scapy —
      not installed in this environment; hand-built with `struct`, matching
      `tests/fixtures/gen_fixtures.py`'s convention)
- [x] Document manual run procedure against `fathom-cli`
- [x] Manually confirm zero panics/crashes across generated corpus (894 packets, exit 0 in
      both tree and `--json` modes, JSON parses cleanly — see `tools/fuzz/README.md`)

## Phase 6 — Complex protocol schemas

- [x] `schemas/http2.yaml` (frame header + DATA/HEADERS/PRIORITY/RST_STREAM/SETTINGS/
      PUSH_PROMISE/PING/GOAWAY/WINDOW_UPDATE/CONTINUATION; single frame per `decode()` call)
- [x] `schemas/smb.yaml` (64-byte header + NEGOTIATE/SESSION_SETUP/TREE_CONNECT bodies,
      request/response disambiguated via `when:` on a shared flags bit; single, non-compound
      message per `decode()` call)
- [x] Iterate on `docs/SCHEMA.md` for gaps these surfaced: no runtime-condition repeat (HTTP/2
      multi-frame buffers, SMB2 compounding), no self-describing variable-length encoding
      (HPACK), no stateful/cross-message decode (HPACK dynamic table, SMB2 session/credit
      state), `offset:` can't reference a runtime field, no UTF-16 string encoding — all
      documented as known gaps/simplifications rather than implemented (see "Known gaps
      surfaced by complex protocols" in `docs/SCHEMA.md`); no `fathom-schema`/`fathom-engine`
      code changes were needed to express what's in scope
- [x] Fixtures + integration tests for HTTP/2 and SMB (`tests/fixtures/gen_fixtures.py`,
      `tests/integration/tests/http2_smb_fixtures.rs`)

## Phase 7 — Live capture

- [x] `fathom-capture`: pcap/pcapng file reading (done in Phase 4, via the pure-Rust
      `pcap-file` crate — no Npcap/libpcap needed for file reading)
- [x] `fathom-capture`: live capture via `pcap` crate + Npcap (Windows) + tokio async loop
      (`src/live.rs`; `Capture::stream()` on a non-blocking handle -> `futures::Stream`).
      Build-time only needs the Npcap SDK (`tools/fetch-npcap-sdk.ps1`, vendored under
      `vendor/npcap-sdk/`, gitignored — see `vendor/README.md`); actually running live
      capture needs the Npcap runtime installed separately. `wpcap.dll`/`Packet.dll` are
      linked `/DELAYLOAD` (`.cargo/config.toml`) so file-mode decoding keeps working with no
      Npcap install at all; `fathom-capture` also does its own `LoadLibrary` preflight before
      any `pcap` call so a missing driver is a clean `CaptureError`, not a process crash from
      the default delay-load failure hook.
- [x] `fathom-cli`: support live-interface capture, same decode path as file mode
      (`--interface <name>`, `--list-interfaces`; JSON mode streams JSON Lines instead of one
      array, since a live capture has no fixed end)

## Phase 8 — GUI

- [x] `fathom-gui`: egui app skeleton (`eframe`/`egui` 0.35, `egui_extras` for the table
      widget, `rfd` for the native file-open dialog)
- [x] Packet list view (`egui_extras::TableBuilder`: #, time, length, protocol-chain summary
      derived by walking `protocol_ref`/`raw` nodes in the decoded tree)
- [x] Hex dump pane (16 bytes/row, offset + hex + ASCII, highlights the byte range of the
      selected field)
- [x] Field-tree detail pane synced to selection (recursive `CollapsingHeader`s over
      `DecodedField`; clicking a leaf sets the highlighted byte range in the hex pane)
- [x] Open pcap file action (`rfd::FileDialog`, decodes every packet via the same
      `ethernet_schema()` + dispatch `SchemaRegistry` path as `fathom-cli`)
- [x] Start/stop live capture action (interface-picker window; capture runs on a background
      thread with its own single-threaded tokio runtime, forwarding decoded frames to the UI
      thread over an `mpsc` channel and waking it via `egui::Context::request_repaint`)

## Phase 9 — AI schema-extraction tool

- [x] `tools/ai-extractor`: Python tool, stdlib-only, supporting Claude API (Anthropic),
      OpenRouter, and Ollama (local) as pluggable providers (`providers.py`, `--provider`)
- [x] Input: protocol spec (RFC text) — explicitly not Wireshark C source (GPL vs. Apache-2.0)
- [x] Prompt: extract Protocol Hierarchy Graph from spec text (`extract.py` stage 1 ->
      `output/<schema-name>.hierarchy.json`, `prompts.py`)
- [x] Output: draft YAML schema conforming to `docs/SCHEMA.md` (stage 2, using
      `docs/SCHEMA.md` + `schemas/ipv4.yaml` as style reference -> `output/<schema-name>.yaml`)
- [x] Document human-review step before merging generated schema into `schemas/`
      (`tools/ai-extractor/README.md` "Human review" section); draft output is gitignored
      and never written directly into `schemas/`

## Phase 10 — Docs & polish

- [x] Flesh out `README.md` (architecture overview, running CLI/GUI, live capture setup)
- [x] `CONTRIBUTING.md`: issues-only contribution model + maintainer protocol-how-to

## Phase 11 — Correctness & reachability

Audit findings (2026-09-24). Bugs and silent failures first, then wiring so shipped
schemas are actually reachable from real captures.

- [x] CLI polish: `--version`/`-V`, `-h`/`--help` exits 0, decode errors to **stderr**
      (not stdout), richer usage text
- [x] Implement `ipv4_tcp_udp` pseudo-header checksum validation (TCP/UDP currently
      silently skip validation when `pseudo_header:` is set — `decode.rs`)
- [x] Implement or un-document `crc32` checksum algorithm (documented in SCHEMA.md,
      silent no-op in engine)
- [x] Multi-field `dispatch.on` (list form) so a payload can match **either** port
      direction — prerequisite for UDP→DNS and TCP port dispatch
- [x] Wire DNS end-to-end: `udp.yaml` `payload` dispatches on `[src_port, dst_port]` → `dns`
      (today DNS is registered but unreachable from Ethernet)
- [x] Wire SMB2 end-to-end: `tcp.yaml` `payload` dispatches `445` → `smb`
- [x] HTTP/2 stays schema-select/test-only until TLS exists — document clearly (port 443
      carries TLS, not cleartext h2)
- [x] Plumb **link type** from pcap/pcapng through `fathom-capture` to decode; support
      non-Ethernet starts (`--start-schema`, at least Ethernet vs raw-IP)
- [x] Seed child `protocol_ref` decode context from parent (needed for pseudo-header;
      also future parent-relative refs)
- [x] Fix silent failures: GUI `list_device_names().unwrap_or_default()` swallows errors;
      engine missing-registry `protocol_ref` target still falls back to raw but should be
      distinguishable; unknown checksum algorithm should not pretend to be "none"
- [x] Remove GUI `unreachable!()` panic risk in leaf renderer
- [x] Remove dead `fathom-engine` dependency from `fathom-capture`
- [x] Unify duplicated CLI/GUI `dispatch_registry()` into one shared source
      (e.g. `fathom-bundled` crate or shared module) so they can't drift
- [x] LICENSE copyright-holder consistency (root says "Phillip", crates say
      "TPT Solutions"); add LICENSE to cli/gui crates
- [x] Fix doc drift: `vendor/README.md` "CI does this automatically" (CI is Linux-only),
      `.cargo/config.toml` → `vendor/README.md` path, README "four steps" wording,
      AGENTS/CLAUDE build-command parity
- [x] Integration test: deliberately **invalid** IPv4 checksum → `valid == false`
      (TCP bad-checksum fixture added; IPv4 path shares the same validator)
- [x] Integration test: UDP frame reaches DNS fields via dispatch (not just standalone)
- [x] Integration test: TCP frame reaches SMB2 fields via port 445 dispatch
- [x] Fixtures: real TCP checksums via pseudo-header; UDP moved off port 53 so generic
      UDP fixture doesn't accidentally hit DNS; new dns/smb/bad-checksum frames

## Phase 12 — Adoption & developer experience

- [x] `examples/decode.rs`: load schema + decode bytes as a library consumer (works as
      `cargo run --example` and as a rustdoc snippet)
- [x] Crate landing docs for docs.rs: `#![doc = include_str!...]` / rustdoc examples;
      make SCHEMA.md reachable from `fathom-schema` docs on docs.rs
- [x] Cargo metadata: `readme`, `authors`, `rust-version` (MSRV ≥ 1.85 for edition 2024),
      `homepage`/`documentation` where useful; `description` on cli/gui
- [x] `schemas/_template.yaml`: minimal annotated starter schema + "start here" pointer
      in CONTRIBUTING/README
- [x] CLI: `--list-schemas`, `--yaml` output (engine `to_yaml` exists but unused),
      `--start-schema <name>`
- [x] CLI: TTY-aware color for checksum INVALID / decode errors (optional dependency or
      ANSI when stdout is a terminal)
- [x] README accuracy: mark HTTP/2 & SMB as reachable-or-test-only honestly; fix
      "seven schemas" vs dispatch-reachable count; CI step count
- [x] `fathom-schema`/`fathom-engine` rustdoc: one end-to-end example each

## Phase 13 — Community & automation

- [x] `CONTRIBUTING.md`: **issues-only** model (bug/feature/schema-request issues;
      external PRs not accepted for now) — rewrite already started in Phase 10, verify
- [x] Move/keep protocol how-to as maintainer guide section (or `docs/ADDING_A_PROTOCOL.md`)
- [x] `SECURITY.md`: vulnerability reporting contact/process (security-themed project)
- [x] `.github/ISSUE_TEMPLATE/` — bug report, feature request, schema request + template
      config (`blank_issues_enabled` etc.)
- [x] CI: add `windows-latest` leg (Npcap link path is currently untested in CI)
- [x] CI: run fuzz corpus after build (regenerate + exit-code + JSON parse check)
- [x] CI: fixture-drift check (`gen_fixtures.py && git diff --exit-code`)
- [x] CI: `cargo doc --workspace --no-deps` smoke test
- [x] `fathom-capture` unit tests + a `.pcapng` fixture (pcapng path is completely
      untested today)
- [x] Extend `tools/fuzz` corpus with HTTP/2 + SMB2 seeds; refresh last-run date
- [x] `CHANGELOG.md` bootstrap for release-plz (or confirm org workflow creates it)
- [x] Optional: dependabot.yml for cargo + GitHub Actions
- [x] Optional: PR template for maintainers (even with issues-only external model)

## Phase 14 — Features (priority order)

- [x] Display filter MVP: `--filter` over decoded tree (CLI), later GUI bar — biggest
      Wireshark-parity gap
- [x] BPF capture filter: `-f "port 53"` on live capture (`Capture::filter`)
- [x] Packet limit `-c N`, output to file `-w`
- [x] pcap/pcapng **writing** (export capture, merge)
- [x] `schemas/arp.yaml` + Ethernet map (enum already present)
- [x] `schemas/ipv6.yaml` + Ethernet map (enum already present)
- [x] `schemas/icmp.yaml` + IPv4 map; later ICMPv6 with IPv6
- [x] VLAN (802.1Q) — Ethernet payload shape change / QinQ
- [x] `schemas/tls.yaml` record layer — prerequisite for HTTP/2-over-443 reality
- [x] `schemas/http.yaml` (HTTP/1.1) — highest-volume cleartext app protocol
- [x] DHCP/DHCPv6 over UDP once port dispatch exists
- [x] GUI: keyboard navigation, search/filter box, export JSON, recent files, sortable
      columns, copy field value
- [x] GUI: surface capture errors in a dialog/log pane, not only status label
- [x] Streaming file decode (don't buffer entire multi-GB pcap twice)
- [x] pcapng: honor interface linktypes + timestamp resolution (`if_tsresol`), accept
      Simple Packet Blocks
- [x] DNS record-body parsing once format gap (sentinel-terminated repeat) is addressed
- [x] Format gap: multiplication for options lengths — `length_scale` on `length_ref`
      (IPv4/TCP options, ARP dynamic sizes) + `until_ref` for absolute end offsets
      (IPv4 payload after options)
- [x] Format gap: UTF-16 string encoding (`utf16le`/`utf16be`) — wire into `smb.yaml`
      filenames/paths; unblocks readable paths in tree/UI
- [x] Format gap: runtime `offset:` field refs (`offset: { byte: { field: ... } }`) —
      wire into `smb.yaml` trailing buffers (security_buffer, path) so layout isn't
      "assumes buffers immediately follow fixed fields"
- [x] Format gap: value-driven/sentinel-terminated array repeat (`when`/`stop_when` or
      `until_value` on element fields) — unblocks DHCP option walking (0xFF end / 0x00
      pad), IPv4/TCP option *content* walking, and DNS record bodies
- [x] DHCP: walk `options` as TLV once value-driven repeat exists (replaces opaque blob)
- [x] Wire UTF-16 + runtime offsets into `smb.yaml`; keep tests green

## Phase 15 — Release (deferred, needs explicit go-ahead)

- [x] Create GitHub remote (origin exists)
- [x] Push initial history (5+ commits on remote as of audit)
- [ ] Confirm release-plz org workflow has run; first crates.io publish of
      `fathom-schema`/`fathom-engine`/`fathom-capture`
- [ ] Tag v0.1.0 / GitHub release notes from CHANGELOG
