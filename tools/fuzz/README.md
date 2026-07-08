# Fuzz input generator

`fuzz_gen.py` builds a corpus of malformed/truncated packets covering the schemas in
`schemas/` (Ethernet, IPv4, TCP, UDP, DNS) and packs them into a single classic-pcap file,
`fuzz_corpus.pcap`, for manual runs against `fathom-cli` to confirm the engine never panics
or exhibits undefined behavior on garbage input.

No scapy dependency — it wasn't installed in this project's dev environment, and the
existing fixture generators (`tests/fixtures/gen_fixtures.py`) already hand-build frames
with `struct`, so this script follows the same convention.

## What it generates

Starting from three well-formed seed frames (Ethernet+IPv4+TCP, Ethernet+IPv4+UDP,
Ethernet+IPv4+UDP+DNS), it produces:

- **Truncations**: every prefix length from 0 bytes up to the full frame, the single
  most likely place for off-by-one bounds bugs in length-prefixed/offset-driven fields.
- **Single-byte flips**: each byte set to `0x00`, `0xFF`, and a random value, one byte
  at a time — cheap coverage of boundary/garbage values without combinatorial blowup.
- **Length-field extremes**: the IPv4 `total_length`, UDP `length`, and DNS
  `question_count`/`answer_count` fields set to `0x0000`, `0xFFFF`, `0x8000`.
- **Random blobs**: 200 packets of pure random bytes/lengths with no protocol structure
  at all.

The RNG uses a fixed seed, so re-running the script produces an identical corpus.

## Running

Regenerate the corpus (only needed after changing a schema or the mutation strategies):

```
python3 fuzz_gen.py   # or: py -3 fuzz_gen.py   (Windows, if python3 isn't on PATH)
```

Then run `fathom-cli` against it in both output modes and check the exit code — a panic
shows up as a non-zero exit code and a Rust panic backtrace on stderr, whereas a
malformed/truncated packet that the engine correctly rejects shows up as `"error"` in the
JSON output (or `decode error: ...` in tree mode) with an overall exit code of `0`:

```
cargo build --release -p fathom-cli

./target/release/fathom-cli tools/fuzz/fuzz_corpus.pcap
echo "exit: $?"                          # must be 0 — nonzero means a crash, not a decode error

./target/release/fathom-cli tools/fuzz/fuzz_corpus.pcap --json > out.json
echo "exit: $?"                          # must be 0
python3 -c "import json; json.load(open('out.json', encoding='utf-8'))"  # must parse cleanly
```

If `RUST_BACKTRACE=1` is set, a panic (should one ever occur) prints a full backtrace to
stderr, which is the fastest way to locate the offending decode path.

## Last confirmed run

2026-07-08, corpus of 894 packets (from 3 seed frames): exit code `0` in both tree and
`--json` modes, JSON output parsed cleanly, zero panics. 213 packets correctly reported a
decode error (truncated/malformed input rejected safely); 681 decoded without error.
