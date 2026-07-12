# AI schema extractor

`extract.py` drafts a [Declarative Schema](../../docs/SCHEMA.md) from a protocol
specification's text, via an LLM. Input is spec prose — deliberately **not** Wireshark's
GPL-licensed C dissector source, since this project is Apache-2.0 licensed and a schema
derived from GPL code would carry that license with it.

No extra Python dependencies (stdlib `urllib` only), matching the convention already used
by `tools/fuzz/fuzz_gen.py`.

## Pipeline

Two LLM calls, both saved to `output/` (gitignored) so they're inspectable before anything
touches `schemas/`:

1. **Hierarchy graph**: spec text -> `output/<schema-name>.hierarchy.json`, a structured
   description of the wire format (fields, byte/bit offsets and lengths, nesting,
   conditionals, checksums). This is the step to check first — if the model misread the
   spec (wrong field width, missed a variant case), it's far easier to spot in this
   intermediate JSON than in the final YAML.
2. **YAML draft**: hierarchy graph + `docs/SCHEMA.md` + an existing schema (default
   `schemas/ipv4.yaml`) as style reference -> `output/<schema-name>.yaml`.

```
python3 extract.py --spec path/to/rfc9110.txt --protocol HTTP --schema-name http
```

Run only one stage with `--stage graph` or `--stage yaml` (the latter reuses an existing
`output/<schema-name>.hierarchy.json` instead of re-extracting it — useful after manually
editing the hierarchy graph to fix something the model got wrong).

## Providers

Pick with `--provider {anthropic,openrouter,ollama}` (default `anthropic`); override the
model with `--model`.

| Provider | Auth | Default model | Notes |
|----------|------|----------------|-------|
| `anthropic` | `ANTHROPIC_API_KEY` env var, or `--api-key` | `claude-sonnet-4-5` | Direct [Claude API](https://docs.anthropic.com/) |
| `openrouter` | `OPENROUTER_API_KEY` env var, or `--api-key` | `anthropic/claude-sonnet-4.5` | [OpenRouter](https://openrouter.ai/) — use `--model` to pick any model it hosts |
| `ollama` | none (local server) | `llama3.1` | Requires `ollama serve` running locally with the model pulled (`ollama pull llama3.1`); use `--base-url` to point at a non-default host |

Model IDs drift over time — the defaults above are current as of writing but may need
`--model` to override if a provider retires one.

`--base-url` overrides the endpoint for any provider (e.g. a self-hosted OpenRouter-
compatible gateway, or Ollama on a different host/port).

## Human review

**Do not copy an `output/*.yaml` draft into `schemas/` without review.** The model can
misread bit offsets, invent fields that don't exist on the wire, or reach for schema
syntax that isn't real (it's instructed not to, but isn't infallible). Before merging a
draft:

1. Read `output/<schema-name>.hierarchy.json` against the original spec section by
   section — this catches most misreadings before they propagate into YAML.
2. Read the draft YAML against `docs/SCHEMA.md` for syntax that doesn't actually exist in
   the format (fabricated `type:`, `length:` forms, etc.).
3. Move the file into `schemas/` and run it against real (or hand-built) packet bytes via
   `fathom-cli`/`fathom-gui` — `fathom-schema`'s load-time validation (see "Validation
   performed at load time" in `docs/SCHEMA.md`) will catch structural errors, but only a
   real decode confirms the offsets/lengths are actually correct.
4. Add fixtures and an integration test the same way `tests/fixtures/gen_fixtures.py` and
   `tests/integration/` do for the existing schemas, before considering the schema done.
