# Contributing to TPT Fathom

## How to contribute: issues only

External contribution is **issues-first**. At this stage we are not accepting pull
requests from outside the core team — please open an issue instead of a PR. Maintainers
implement fixes and features from there.

| You want to… | Open… |
|--------------|--------|
| Report a crash, misdecode, or bad docs | [Bug report](../../issues/new?template=bug_report.yml) |
| Suggest a feature or UX improvement | [Feature request](../../issues/new?template=feature_request.yml) |
| Request a new protocol schema (or a field/variant we don't parse yet) | [Schema request](../../issues/new?template=schema_request.yml) |
| Ask a usage question | [Discussions](../../discussions) or an issue |

Please include, when applicable:

- A minimal `.pcap`/`.pcapng` or raw frame bytes (redact addresses if you need to)
- What you expected vs what Fathom printed
- `fathom-cli --version` and OS/Rust version if building from source

Security issues: see [SECURITY.md](SECURITY.md) — **do not** open a public issue for
vulnerabilities.

## Ground rules (for everyone)

- **Apache-2.0 only.** Do not derive schemas, prompts, or code from GPL sources
  (notably Wireshark's C dissectors). Use the protocol's RFC / public spec text.
- **No panics in the engine.** `fathom-engine` returns `EngineError` for malformed
  input; a panic on bad bytes is a bug (report it).
- **Schemas are the extension point.** New protocols belong in YAML
  (`schemas/*.yaml`), not protocol-specific Rust. Format gaps get documented in
  `docs/SCHEMA.md` ("Known gaps") rather than one-off syntax.

## Maintainer guide: adding a protocol

Skip this section unless you are a maintainer (or you're drafting a schema to attach to
a schema-request issue). Templates: `schemas/_template.yaml` (minimal), then study
`schemas/ipv4.yaml` (dispatch), `schemas/tcp.yaml` (bitfields/checksums),
`schemas/http2.yaml` (`variant`).

### By hand

1. **Write the schema** — `schemas/<name>.yaml` per [`docs/SCHEMA.md`](docs/SCHEMA.md).
   Unique top-level `protocol:` name; put deliberate simplifications in `description:`
   (see `dns.yaml`, `smb.yaml`).
2. **Fixture builder** — add `build_*()` in `tests/fixtures/gen_fixtures.py` using only
   stdlib `struct` (no scapy), register it in `FIXTURES`.
3. **Regenerate fixtures** —

   ```bash
   python3 tests/fixtures/gen_fixtures.py      # or: py -3 on Windows
   python3 tests/fixtures/gen_pcap_fixture.py  # only if sample.pcap frames changed
   ```

4. **Integration test** — `tests/integration/tests/` (copy the `schema()`/`fixture()`/
   `field()` helpers). Assert decoded values, not just "no error".
5. **Dispatch registration** (if reachable from Ethernet) — add `include_str!` entries
   to the shared bundled registry (single source used by CLI **and** GUI), and add the
   parent schema's `dispatch.map` entry (e.g. `ethernet.yaml` for a new EtherType).
   Registry keys are the lowercased `protocol:` name.
6. **Docs** — update README schema list and `schemas/README.md` if the set changed.

Schemas that aren't reachable from the Ethernet chain yet (e.g. HTTP/2 above TLS) still
get schema + fixtures + tests; they're exercised standalone until parent dispatch exists.

### Via the AI extractor

[`tools/ai-extractor/`](tools/ai-extractor/README.md) drafts a schema from RFC text
(hierarchy JSON → YAML). Drafts land in gitignored `output/`, never `schemas/`.

```bash
cd tools/ai-extractor
python3 extract.py --spec path/to/rfc9110.txt --protocol HTTP --schema-name http
```

**Human review is mandatory** before attaching a draft to an issue or merging (full
checklist in the tool README): diff the hierarchy JSON against the RFC, check YAML
against `docs/SCHEMA.md`, decode real bytes, then fixtures + tests as above.

Attach `output/*.yaml` + the hierarchy JSON to a schema-request issue for review.

### Changing the schema format or engine

- Update `docs/SCHEMA.md` in the same change (authoritative; `fathom-schema` types
  mirror it).
- Load-time errors name the offending field.
- Every new decode path gets a truncated/malformed unit test; no `unwrap` on
  attacker-controlled bytes.
- Reshape fixtures if schema shape changed; re-run `tools/fuzz/README.md` after
  decode-logic changes (exit code must be 0).

## Development commands

```bash
pwsh tools/fetch-npcap-sdk.ps1      # Windows, once — links fathom-capture
cargo build --workspace --all-targets
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Integration tests load `schemas/` via relative paths — run from the workspace root.
CI runs the same fmt/clippy/build/test sequence. Agent cheatsheets: `AGENTS.md`,
`CLAUDE.md`.
