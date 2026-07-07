# AI schema extractor

TODO (Phase 9): Python tool using the Claude API. Input is a protocol spec (RFC text) —
deliberately **not** Wireshark's GPL-licensed C dissector source, since this project is
Apache-2.0 licensed. The tool extracts the Protocol Hierarchy Graph from the spec and
outputs a draft YAML schema conforming to [`../../docs/SCHEMA.md`](../../docs/SCHEMA.md),
intended for human review before being placed in `../../schemas/`.
