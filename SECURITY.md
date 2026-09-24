# Security Policy

## Reporting a vulnerability

TPT Fathom parses untrusted packet data. If you find a crash, panic, memory-safety
issue, or other vulnerability in the engine, schema loader, capture path, CLI, or GUI:

- **Do not** open a public GitHub issue for security-sensitive reports.
- Email **security@tpt-solutions.example** (replace with the real contact before
  publishing) or use GitHub's private vulnerability reporting
  (**Security** → *Report a vulnerability* on this repository) if enabled.
- Include: affected commit/tag, OS, reproduction steps or a minimal pcap, and impact
  if known.

We aim to acknowledge within a few working days and to fix confirmed issues before
public disclosure.

## Supported versions

Until v1.0, only the latest commit on `main` (and the latest released tag, if any) is
supported. Please report against current `main` when possible.

## Scope notes

- Panics or out-of-bounds behavior on malformed **capture files** or **packet bytes**
  are in scope — the engine is specified to be panic-free (`EngineError` only).
- Live-capture issues that require a buggy Npcap/libpcap driver install are usually
  upstream; still report reproducible Fathom-side crashes.
- Denial-of-service via enormous captures (memory use) is acknowledged; hardening
  may land incrementally.
