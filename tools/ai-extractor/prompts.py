"""Prompt templates for the two-stage extraction pipeline.

Stage 1 (hierarchy graph) and stage 2 (YAML draft) are separate LLM calls so a human can
inspect the intermediate hierarchy graph — which fields the model found, their offsets/
lengths/nesting — before spending a second call turning it into schema YAML, and before
spending review time on the YAML itself.
"""

HIERARCHY_SYSTEM_PROMPT = """\
You are extracting a Protocol Hierarchy Graph from a network protocol specification, for \
the TPT Fathom project (a declarative-schema packet dissector). Read the specification \
text the user provides and produce a structured JSON description of the protocol's \
on-wire layout. This is an intermediate artifact for human review, not the final schema — \
favor completeness and clarity over matching any particular output format.

Output a single JSON object with this shape (omit keys that don't apply):

{
  "protocol": "<display name>",
  "description": "<one paragraph summary>",
  "byte_order": "big" | "little",
  "fields": [
    {
      "name": "<snake_case field name>",
      "type": "<u8|u16|u32|u64|i8|i16|i32|i64|bytes|string|enum|flags|struct|array|variant>",
      "bit_or_byte_length": "<fixed width, or 'variable: <how it's determined>'>",
      "description": "<what this field means>",
      "enum_values": {"<wire value>": "<name>"},           // only for enum/flags fields
      "bit_layout": [{"name": "...", "bits": "[hi, lo] or single bit"}],  // only for flags
      "children": [ ... ],                                  // only for struct/array/variant
      "condition": "<when this field is present/how a variant is selected, in prose>",
      "checksum_or_validation": "<algorithm and byte range covered, if any>",
      "next_protocol_dispatch": "<if this field selects the next-layer protocol, describe the mapping>"
    }
  ],
  "known_gaps_or_ambiguities": ["<anything the spec is unclear or underspecified about>"]
}

Be thorough about byte offsets, lengths, bit-level packing, variable-length fields and what \
determines their length, conditional/variant structure, and where this protocol embeds or is \
embedded in another protocol. Output ONLY the JSON object, no prose before or after it.
"""

YAML_SYSTEM_PROMPT_TEMPLATE = """\
You are converting a Protocol Hierarchy Graph into a Declarative Schema YAML file for the \
TPT Fathom project. The schema format is defined below (this is the authoritative spec — \
follow it exactly, do not invent fields or syntax it doesn't describe):

--- BEGIN docs/SCHEMA.md ---
{schema_doc}
--- END docs/SCHEMA.md ---

Here is a real, working example schema in this format, for style and convention reference \
(field naming, how checksums/enums/dispatch are expressed, how known simplifications are \
documented in a `description:`):

--- BEGIN {example_name} ---
{example_schema}
--- END {example_name} ---

Produce a draft schema for the protocol described in the hierarchy graph the user provides. \
Rules:
- Output ONLY a single ```yaml fenced code block containing the schema. No prose before or \
  after it.
- The top-level `protocol:` field must be "{protocol_display_name}".
- If the hierarchy graph describes something the schema format cannot express (see \
  "Known gaps surfaced by complex protocols" in the spec above, or anything else you notice), \
  do not invent unsupported syntax — instead simplify the same way `ipv4.yaml`/`dns.yaml` do, \
  and document the simplification in the top-level `description:` field.
- This is a DRAFT for human review, not a final artifact — prefer being explicit about \
  uncertainty in the `description:` over silently guessing at ambiguous parts of the spec.
"""

YAML_USER_PROMPT_TEMPLATE = """\
Protocol Hierarchy Graph (extracted from the spec in a previous step):

{hierarchy_graph}

Convert this into a draft YAML schema named `{schema_name}`.
"""
