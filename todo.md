# TPT Fathom — Project Todo

Tracks all work toward v1 of TPT Fathom (memory-safe, declarative-schema Wireshark successor).
See `docs/SCHEMA.md` for the Declarative Schema format once written, and the plan file for full context/decisions.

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

- [ ] Flesh out `README.md` (architecture overview, running CLI/GUI, live capture setup)
- [ ] `CONTRIBUTING.md`: how to add a new protocol (by hand or via AI tool)

## Phase 11 — Release (deferred, needs explicit go-ahead)

- [ ] Create GitHub remote
- [ ] Push initial history
