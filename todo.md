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

- [ ] Write `docs/SCHEMA.md`: field types, byte/bit offsets & lengths, endianness, fixed vs.
      variable-length fields, conditional/variant fields, nested/child protocol refs, checksums
- [ ] `fathom-schema`: serde_yaml parser for the format
- [ ] `fathom-schema`: schema validation (bounds consistency, dangling refs) at load time
- [ ] Unit tests for schema parsing/validation

## Phase 2 — Core dissection engine

- [ ] `fathom-engine`: zerocopy-based decode of schema + raw bytes -> field-value tree
- [ ] Safe bounds checks — no panics/UB on truncated/malformed input
- [ ] `serde`-based export of decoded tree to JSON/YAML
- [ ] Unit tests for engine decode paths (happy path + truncated input)

## Phase 3 — First protocol schemas (simple)

- [ ] `schemas/ethernet.yaml`
- [ ] `schemas/ipv4.yaml`
- [ ] `schemas/tcp.yaml`
- [ ] `schemas/udp.yaml`
- [ ] `schemas/dns.yaml`
- [ ] `tests/fixtures/`: sample pcaps for each of the above
- [ ] `tests/integration/`: decode-correctness tests against fixtures

## Phase 4 — CLI

- [ ] `fathom-cli`: read `.pcap`/`.pcapng` file, decode each packet via engine + schemas
- [ ] `fathom-cli`: print decoded tree and/or export JSON

## Phase 5 — Fuzz testing (manual)

- [ ] `tools/fuzz`: scapy script generating malformed/truncated packets per protocol
- [ ] Document manual run procedure against `fathom-cli`
- [ ] Manually confirm zero panics/crashes across generated corpus

## Phase 6 — Complex protocol schemas

- [ ] `schemas/http2.yaml` (framing, streams)
- [ ] `schemas/smb.yaml` (versioned, complex structure)
- [ ] Iterate on `docs/SCHEMA.md` / `fathom-schema` / `fathom-engine` for any gaps these surface
- [ ] Fixtures + integration tests for HTTP/2 and SMB

## Phase 7 — Live capture

- [ ] `fathom-capture`: pcap/pcapng file reading
- [ ] `fathom-capture`: live capture via `pcap` crate + Npcap (Windows) + tokio async loop
- [ ] `fathom-cli`: support live-interface capture, same decode path as file mode

## Phase 8 — GUI

- [ ] `fathom-gui`: egui app skeleton
- [ ] Packet list view
- [ ] Hex dump pane
- [ ] Field-tree detail pane synced to selection
- [ ] Open pcap file action
- [ ] Start/stop live capture action

## Phase 9 — AI schema-extraction tool

- [ ] `tools/ai-extractor`: Python + Claude API tool
- [ ] Input: protocol spec (RFC text) — explicitly not Wireshark C source (GPL vs. Apache-2.0)
- [ ] Prompt: extract Protocol Hierarchy Graph from spec text
- [ ] Output: draft YAML schema conforming to `docs/SCHEMA.md`
- [ ] Document human-review step before merging generated schema into `schemas/`

## Phase 10 — Docs & polish

- [ ] Flesh out `README.md` (architecture overview, running CLI/GUI, live capture setup)
- [ ] `CONTRIBUTING.md`: how to add a new protocol (by hand or via AI tool)

## Phase 11 — Release (deferred, needs explicit go-ahead)

- [ ] Create GitHub remote
- [ ] Push initial history
