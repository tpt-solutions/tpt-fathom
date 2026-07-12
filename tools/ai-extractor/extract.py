#!/usr/bin/env python3
"""Extracts a draft Declarative Schema (see `../../docs/SCHEMA.md`) from a protocol
specification's text, via an LLM.

Two-stage pipeline:
  1. Spec text -> "Protocol Hierarchy Graph" (a structured JSON description of the wire
     format: fields, offsets/lengths, nesting, conditionals, checksums). Saved as
     `<schema-name>.hierarchy.json` for human inspection.
  2. Hierarchy graph -> draft schema YAML, using `docs/SCHEMA.md` and an existing schema
     as style/format reference. Saved as `<schema-name>.yaml`.

Both artifacts are written under `output/` (or --out-dir), never directly into `schemas/`
— see README.md's "Human review" section for why and what to check before merging.

Usage:
    python3 extract.py --spec path/to/rfc.txt --protocol IPv4 --schema-name ipv4
    python3 extract.py --spec rfc9110.txt --protocol HTTP --schema-name http \\
        --provider ollama --model llama3.1
"""
import argparse
import json
import re
import sys
from pathlib import Path

import providers
import prompts

HERE = Path(__file__).parent
REPO_ROOT = HERE.parent.parent
SCHEMA_DOC_PATH = REPO_ROOT / "docs" / "SCHEMA.md"
DEFAULT_EXAMPLE_SCHEMA_PATH = REPO_ROOT / "schemas" / "ipv4.yaml"
DEFAULT_OUT_DIR = HERE / "output"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--spec", required=True, type=Path, help="path to protocol spec text (e.g. RFC text)")
    parser.add_argument("--protocol", required=True, help="display name for the `protocol:` field, e.g. 'IPv4'")
    parser.add_argument("--schema-name", required=True, help="logical schema name, e.g. 'ipv4' (used for output filenames)")
    parser.add_argument("--provider", choices=["anthropic", "openrouter", "ollama"], default="anthropic")
    parser.add_argument("--model", default=None, help="defaults to a per-provider default model, see providers.py")
    parser.add_argument("--api-key", default=None, help="overrides the provider's default API key env var")
    parser.add_argument("--base-url", default=None, help="overrides the provider's default endpoint (e.g. a self-hosted Ollama)")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    parser.add_argument("--example-schema", type=Path, default=DEFAULT_EXAMPLE_SCHEMA_PATH, help="existing schema used as a style/format reference")
    parser.add_argument("--max-tokens", type=int, default=8000)
    parser.add_argument(
        "--stage",
        choices=["graph", "yaml", "both"],
        default="both",
        help="'graph' only extracts the hierarchy graph; 'yaml' reuses an existing "
        "<schema-name>.hierarchy.json in --out-dir instead of re-extracting it",
    )
    return parser.parse_args()


def extract_hierarchy_graph(args: argparse.Namespace, spec_text: str) -> str:
    print(f"[1/2] extracting Protocol Hierarchy Graph via {args.provider} ({args.model})...", file=sys.stderr)
    response = providers.generate(
        provider=args.provider,
        model=args.model,
        system_prompt=prompts.HIERARCHY_SYSTEM_PROMPT,
        user_prompt=spec_text,
        api_key=args.api_key,
        base_url=args.base_url,
        max_tokens=args.max_tokens,
    )
    # Best-effort: re-serialize as pretty JSON if it parses; otherwise save the raw text
    # so a human can still inspect and fix it up (e.g. move to --stage yaml manually).
    try:
        parsed = json.loads(_strip_code_fence(response, lang="json"))
        return json.dumps(parsed, indent=2)
    except json.JSONDecodeError:
        print("warning: hierarchy graph response was not valid JSON; saving raw text", file=sys.stderr)
        return response


def extract_yaml_schema(args: argparse.Namespace, hierarchy_graph: str) -> str:
    print(f"[2/2] drafting schema YAML via {args.provider} ({args.model})...", file=sys.stderr)
    schema_doc = SCHEMA_DOC_PATH.read_text(encoding="utf-8")
    example_schema = args.example_schema.read_text(encoding="utf-8")
    system_prompt = prompts.YAML_SYSTEM_PROMPT_TEMPLATE.format(
        schema_doc=schema_doc,
        example_name=args.example_schema.name,
        example_schema=example_schema,
        protocol_display_name=args.protocol,
    )
    user_prompt = prompts.YAML_USER_PROMPT_TEMPLATE.format(
        hierarchy_graph=hierarchy_graph,
        schema_name=args.schema_name,
    )
    response = providers.generate(
        provider=args.provider,
        model=args.model,
        system_prompt=system_prompt,
        user_prompt=user_prompt,
        api_key=args.api_key,
        base_url=args.base_url,
        max_tokens=args.max_tokens,
    )
    yaml_text = _strip_code_fence(response, lang="yaml")
    if yaml_text == response.strip():
        print("warning: response had no ```yaml fence; saving raw response as-is", file=sys.stderr)
    return yaml_text


def _strip_code_fence(text: str, lang: str) -> str:
    match = re.search(rf"```{lang}\s*\n(.*?)```", text, re.DOTALL)
    if match:
        return match.group(1).strip()
    match = re.search(r"```\s*\n(.*?)```", text, re.DOTALL)
    if match:
        return match.group(1).strip()
    return text.strip()


def main() -> None:
    args = parse_args()
    args.model = args.model or providers.DEFAULT_MODELS[args.provider]
    args.out_dir.mkdir(parents=True, exist_ok=True)

    hierarchy_path = args.out_dir / f"{args.schema_name}.hierarchy.json"
    yaml_path = args.out_dir / f"{args.schema_name}.yaml"

    if args.stage in ("graph", "both"):
        spec_text = args.spec.read_text(encoding="utf-8")
        hierarchy_graph = extract_hierarchy_graph(args, spec_text)
        hierarchy_path.write_text(hierarchy_graph, encoding="utf-8")
        print(f"wrote {hierarchy_path}", file=sys.stderr)
    else:
        hierarchy_graph = hierarchy_path.read_text(encoding="utf-8")

    if args.stage in ("yaml", "both"):
        yaml_text = extract_yaml_schema(args, hierarchy_graph)
        yaml_path.write_text(yaml_text, encoding="utf-8")
        print(f"wrote {yaml_path}", file=sys.stderr)
        print(
            "\nDRAFT ONLY — this schema has not been reviewed. Do not copy it into "
            "schemas/ without a human review pass; see README.md's \"Human review\" "
            "section.",
            file=sys.stderr,
        )


if __name__ == "__main__":
    main()
