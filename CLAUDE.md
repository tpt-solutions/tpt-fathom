# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

TPT Fathom is a memory-safe, declarative-schema packet dissector — a spiritual successor
to Wireshark. Wireshark's dissectors are hand-written C parsing untrusted bytes; Fathom's
dissectors are YAML **Declarative Schemas** (`schemas/*.yaml`) interpreted at runtime by a
safe Rust engine built on `zerocopy`. Adding a new protocol should mean writing a schema
file, not writing unsafe parsing code.

`todo.md` is the authoritative build-out checklist/status tracker — check it for what
phase the project is in before assuming a feature exists.

## Commands

Building on Windows requires the Npcap SDK (headers + import libs only) before the first
build, since `fathom-capture` links against it:

```
pwsh tools/fetch-npcap-sdk.ps1
```

This is build-time only — it does not require the Npcap runtime/driver. Plain file-mode
decoding works without ever installing Npcap; only `--interface`/`--list-interfaces` need
the Npcap runtime (https://npcap.com/#download) installed to actually run.

```
cargo build --workspace --all-targets
cargo test --workspace
cargo test -p fathom-schema                          # single crate
cargo test -p fathom-engine decodes_variant_field     # single test by name
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
```

CI (`.github/workflows/ci.yml`) runs fmt check, clippy (`-D warnings`), build, and test, in
that order — match this locally before considering work done.

Running the CLI/GUI against a capture:

```
cargo run -p fathom-cli -- path/to/capture.pcap [--json]
cargo run -p fathom-cli -- --interface <name> [--json]   # live capture, needs Npcap runtime
cargo run -p fathom-cli -- --list-interfaces
cargo run -p fathom-gui
```

Regenerating fixtures or the fuzz corpus (Python, stdlib-only, no scapy — see each
directory's README for why):

```
python3 tests/fixtures/gen_fixtures.py
python3 tools/fuzz/fuzz_gen.py
```

## Architecture

Five workspace crates, each with one job, layered strictly in this order (no cycles):

- **`fathom-schema`** — parses & statically validates the Declarative Schema YAML format.
  `load_str`/`load_file` -> `Schema`. Validation (`validate.rs`) is purely static (schema
  shape only, no packet bytes involved) and rejects things like dangling `length_ref`s,
  forward references, overlapping bitfields, zero-length fields — see `SCHEMA.md`'s
  "Validation performed at load time" for the full list. This crate has no knowledge of
  decoding.
- **`fathom-engine`** — interprets a validated `Schema` against raw bytes
  (`decode(&schema, &bytes, &registry) -> Vec<DecodedField>`). Everything here must be
  panic-free and do bounds-checked reads on attacker-controlled input — decode failures
  (truncated input, dangling dispatch, etc.) surface as `EngineError`, never a panic. A
  `SchemaRegistry` maps logical schema names (e.g. `"tcp"`) to loaded `Schema`s so
  `protocol_ref` fields can dispatch to another protocol's schema at decode time.
- **`fathom-capture`** — pcap/pcapng file reading (pure-Rust `pcap-file`, no Npcap needed)
  and live capture (`pcap` crate + Npcap, async via `Capture::stream() -> impl Stream`).
  `wpcap.dll`/`Packet.dll` are `/DELAYLOAD`ed (`.cargo/config.toml`) and preflighted via
  `LoadLibrary` before any `pcap` call, so a missing Npcap install is a clean
  `CaptureError` in live-capture paths only — file-mode decoding is unaffected even with
  no Npcap present at all.
- **`fathom-cli`** — thin composition root: reads a file or opens a live stream via
  `fathom-capture`, decodes each frame starting from the bundled start schema (Ethernet by
  default, or the capture's link type when known) via `fathom-engine`, prints an indented
  tree or JSON/JSON-Lines/YAML. Protocol schemas live in `crates/fathom-bundled`
  (`include_str!`) and are shared with the GUI.
- **`fathom-gui`** — `eframe`/`egui` desktop app, same decode path as the CLI
  (`app.rs`: packet list + hex dump + field-tree pane; `capture.rs`: live capture on a
  background thread with its own tokio runtime, forwarding decoded frames to the UI thread
  over `mpsc` and waking it via `egui::Context::request_repaint`; `schemas.rs`: re-exports
  `fathom-bundled`).
- **`fathom-bundled`** — compile-time embedded `schemas/*.yaml` + the single
  `dispatch_registry()` / `ethernet_schema()` used by both frontends.

Decode dispatch across layers happens two ways — know which one a given schema field uses:
`protocol_ref` hands remaining bytes to a *different* schema file (e.g. IPv4 -> TCP/UDP,
resolved via the `SchemaRegistry` at decode time); `variant` branches into one of several
shapes *within* the same schema file (e.g. request vs. response bodies). See `docs/SCHEMA.md`
for the full field-type reference — it is the authoritative spec for the YAML format, and
`fathom-schema`'s types (`crates/fathom-schema/src/types.rs`) are a direct mapping of it.
Read its "Known gaps surfaced by complex protocols" section before extending the format —
several limitations (no runtime-conditional array repeat, no self-describing variable-length
encodings, no stateful/cross-message decode, no UTF-16 strings) are already known and
deliberately worked around in `http2.yaml`/`smb.yaml`/`dns.yaml` rather than fixed, so check
there before treating one as a bug to solve.

`tools/ai-extractor` (Python, stdlib-only) drafts new schemas from protocol spec text (not
Wireshark's GPL C source — this project is Apache-2.0) via Anthropic/OpenRouter/Ollama; its
own README documents the required human-review pass before a draft goes into `schemas/`.
`tools/fuzz` generates a malformed/truncated-packet corpus for manually confirming
`fathom-engine` never panics.

### Adding a new protocol schema

1. Copy `schemas/_template.yaml` -> `schemas/<name>.yaml` per `docs/SCHEMA.md` (or draft
   via `tools/ai-extractor` and review — see that tool's README).
2. Add fixtures the way `tests/fixtures/gen_fixtures.py` does for existing protocols.
3. Add an integration test in `tests/integration/tests/` decoding the fixture and asserting
   on the resulting field tree (see `protocol_fixtures.rs`/`http2_smb_fixtures.rs`).
4. If it needs to be reachable from the start schema by default, register it in
   `crates/fathom-bundled/src/lib.rs` (`schema_by_name` / `dispatch_registry`) — shared by
   CLI and GUI — and wire up its dispatch `map` entry in the parent schema (e.g. IPv4's
   `protocol` field for TCP/UDP, or TCP/UDP `payload` for port-based dispatch).
