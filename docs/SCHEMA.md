# Declarative Schema format

A **Declarative Schema** is a YAML document describing how to dissect one protocol into a
tree of named fields. `fathom-schema` parses and validates schema files at load time;
`fathom-engine` interprets a validated schema against raw packet bytes at decode time. No
protocol-specific Rust code is required to add a new protocol.

This document is the authoritative spec for the format. `fathom-schema`'s types
(`crates/fathom-schema/src/lib.rs`) are a direct mapping of what's described here.

## Top-level structure

```yaml
protocol: TCP        # required, unique display name
description: "Transmission Control Protocol"   # optional
fields:               # required, ordered list — see Fields below
  - ...
```

Fields are decoded strictly in list order. Later fields may reference earlier fields by
name (see Conditional/variant fields and Length references below); a field may never
reference a field that comes after it.

## Byte order

Every schema has an implicit default endianness of `big` (network byte order). Override it
per-schema with a top-level `endianness: little`, and/or per-field with a field-level
`endianness:` that overrides the schema default. Endianness only affects multi-byte
integer fields; it has no effect on `bytes`, `string`, or single-byte fields.

## Positioning: offsets and lengths

Fields are positioned two ways:

1. **Implicit/sequential (default)** — a field with no `offset` starts immediately after
   the previous field ends, at the current bit cursor. This is the common case and is all
   most fields need.
2. **Explicit** — a field may set `offset: { byte: N, bit: N }` (bit defaults to 0) to seek
   to an absolute position from the start of the *current* protocol frame before decoding.
   This is only needed for schemas describing unions/overlays or padding gaps; sequential
   layout should be preferred wherever the wire format allows it.

Every field has a `length` describing how much it consumes, in one of these forms:

- `bits: N` — a fixed bit-width field (used for bitfields packed into a shared byte/word;
  see Bitfields below).
- `bytes: N` — a fixed byte-width field.
- `bytes: until_end` — consumes all remaining bytes in the current frame (only legal as the
  last field, or last field of a variant arm).
- `length_ref: <field-name>` — variable length, taken at decode time from the
  already-decoded integer field named `<field-name>` (e.g. an IPv4 header's `total_length`,
  or a TLV's own length octet). The referenced field must appear earlier in the same
  `fields` list (or an enclosing scope — see Nested/child protocol references) and must be
  an unsigned integer type.
- `length_ref: <field-name>` may be combined with `length_adjust: N` (signed) when the wire
  length includes bytes not part of this field, e.g. `length_adjust: -20` when a
  "total length" includes a fixed 20-byte header this field's siblings already consumed.

Bounds checking is the engine's job at decode time, but the validator statically rejects
schemas where these rules are violated:

- A `length_ref` must name a field of an integer type that appears earlier in scope.
- Fixed `bytes`/`bits` lengths must be > 0.
- `bytes: until_end` may only be the last entry in its `fields` list.

## Field types

Every field has `name` (unique within its enclosing `fields` list) and `type`:

| `type`     | Meaning                                            | Valid lengths |
|------------|-----------------------------------------------------|---------------|
| `u8`/`u16`/`u32`/`u64` | Unsigned integer, given width            | `bits` (≤ width) or `bytes` (= width/8); omit `length` to default to the full width |
| `i8`/`i16`/`i32`/`i64` | Signed integer (two's complement), given width | same as above |
| `bytes`    | Opaque byte blob (hex-dumped, not further interpreted) | `bytes: N`, `bytes: until_end`, or `length_ref` |
| `string`   | Text, decoded per `encoding:` (default `utf8`; `ascii` also supported) | `bytes: N` or `length_ref`; `null_terminated: true` may be set instead of a fixed length to read until a `0x00` byte |
| `enum`     | Integer with named values (see Enums)               | as the underlying integer type |
| `flags`    | Bitfield with named single/multi-bit flags (see Bitfields) | `bits: N` or `bytes: N` |
| `struct`   | Nested group of sub-fields, decoded in place (see Nested structs) | implicit — sum of children |
| `array`    | Fixed or variable repetition of an element (see Arrays) | implicit — sum of elements |
| `protocol_ref` | Hands remaining bytes to another named schema (see Nested/child protocol references) | `bytes: until_end` or `length_ref` |

Integer fields with `bits:` lengths less than their declared width are bitfields packed
with neighboring fields into the same underlying byte(s); see Bitfields.

### Enums

```yaml
- name: ether_type
  type: enum
  base_type: u16
  values:
    0x0800: IPv4
    0x0806: ARP
    0x86DD: IPv6
  default: Unknown   # optional; if omitted, an unrecognized value decodes to "Unknown(0x...)"
```

`base_type` names the underlying integer type (any of `u8`/`u16`/`u32`/`u64`); `values` maps
wire values to display names. The validator rejects duplicate keys in `values`.

### Bitfields (`flags`)

Used when several boolean or small-integer fields are packed into a shared byte/word, e.g.
TCP flags or an IPv4 header's version+IHL byte.

```yaml
- name: tcp_flags
  type: flags
  length: { bytes: 1 }
  bits:
    - name: cwr
      bit: 0
    - name: ece
      bit: 1
    - name: urg
      bit: 2
    - name: ack
      bit: 3
    - name: psh
      bit: 4
    - name: rst
      bit: 5
    - name: syn
      bit: 6
    - name: fin
      bit: 7
```

Each entry in `bits` is either:
- `bit: N` — a single boolean flag (bit `N`, `0` = least significant bit of the field), or
- `bits: [N, M]` — an inclusive bit range decoded as an unsigned sub-integer (e.g. IHL is
  `bits: [4, 7]` of the version/IHL byte).

The validator rejects overlapping bit ranges and ranges that exceed the parent field's
declared width.

### Nested structs

```yaml
- name: timestamp_option
  type: struct
  fields:
    - name: tsval
      type: u32
    - name: tsecr
      type: u32
```

A `struct` field groups sub-fields under one named node in the decoded tree; it has no
wire representation of its own beyond its children's. `fields` follows the same rules as
the schema's top-level `fields` list, including access to sibling fields declared earlier
in any enclosing scope for `length_ref`/conditions.

### Arrays

```yaml
- name: options
  type: array
  element:
    type: struct
    fields: [...]
  repeat:
    until: end_of_field     # or `count_ref: <field-name>` or `count: N`
```

`repeat` is one of:
- `count: N` — a fixed number of elements.
- `count_ref: <field-name>` — element count taken from an earlier integer field.
- `until: end_of_field` — repeat until the array's own enclosing length (`length`/`length_ref`
  on the `array` field itself) is exhausted; used for TLV option lists of unknown count but
  known total length (e.g. IPv4/TCP options).

An `array` field must set its own `length` (`bytes: N` or `length_ref`) whenever
`repeat.until: end_of_field` is used, so the engine knows where to stop.

### Conditional/variant fields

A field may be gated on an earlier field's decoded value with `when:`, or branch into one
of several shapes with `variant:`.

**`when:`** — the field is only decoded (and present in the output tree) if the condition
holds; otherwise it's skipped entirely and consumes zero bytes.

```yaml
- name: urgent_pointer
  type: u16
  when: { field: tcp_flags.urg, equals: true }
```

`field` is a dotted path to an earlier field (dotting into `struct`/enum names as needed);
`equals` compares against a literal (bool, int, or enum display name).

**`variant:`** — picks one of several named shapes based on an earlier field, used for
e.g. "next header" dispatch within a single schema (contrast with `protocol_ref`, which
dispatches to a *different* schema file):

```yaml
- name: body
  type: variant
  on: msg_type          # earlier field this switches on
  cases:
    Request:
      fields: [...]
    Response:
      fields: [...]
  default:
    fields: [...]        # optional; if omitted, an unmatched value is a decode error
```

Each case's shape is the same `fields:` list as a `struct`. The validator checks that
`on` refers to an earlier enum or integer field, and (when the switched field is an
`enum`) warns if `cases` doesn't cover every declared enum value and no `default` is given
— this is a lint, not a hard error, since new/reserved wire values are common.

### Nested/child protocol references

`protocol_ref` hands the remaining bytes for this field off to a *different* named schema,
enabling e.g. Ethernet → IPv4 → TCP → HTTP layering without one giant schema file.

```yaml
- name: payload
  type: protocol_ref
  length: bytes: until_end
  dispatch:
    on: ether_type          # earlier field (typically an enum) selecting the child schema
    map:
      IPv4: ipv4             # value -> schema name (resolved by the engine's schema registry)
      IPv6: ipv6
      ARP: arp
    default: raw             # schema to use if no case matches (e.g. a schema that just stores bytes); "unknown" is reserved to mean "store raw bytes, no further dissection" if `default` is omitted entirely
```

`dispatch.map` values are logical schema names (matching another schema file's top-level
`protocol:` field, lowercased), not file paths — resolution happens in the engine's schema
registry at decode time, not in `fathom-schema`. The validator only checks structural
well-formedness (`on` refers to an earlier field, `map` is non-empty); it cannot check that
referenced schema names exist, since that depends on which other schemas are loaded
alongside this one.

### Checksum / validation fields

```yaml
- name: checksum
  type: u16
  validate:
    algorithm: internet_checksum   # or "crc32", or "none" (default)
    over:
      from: { field: version_ihl }   # inclusive start, by field name
      to: { field: checksum, exclusive: true }  # inclusive end, or exclusive of the named field
      pseudo_header: ipv4_tcp_udp    # optional named pseudo-header recipe understood by the engine
```

A `validate` block doesn't change how the field itself is decoded (it's still a plain
integer field); it tells the engine how to independently recompute and compare a checksum
over a byte range of the frame, and to surface a pass/fail alongside the decoded value.
`algorithm` and `pseudo_header` are open-ended names interpreted by the engine; the
validator only checks that `from`/`to` refer to fields in scope.

## Full example

```yaml
protocol: IPv4
description: "Internet Protocol version 4"
fields:
  - name: version_ihl
    type: flags
    length: { bytes: 1 }
    bits:
      - name: version
        bits: [4, 7]
      - name: ihl
        bits: [0, 3]
  - name: dscp_ecn
    type: u8
  - name: total_length
    type: u16
  - name: identification
    type: u16
  - name: flags_fragment
    type: flags
    length: { bytes: 2 }
    bits:
      - name: reserved
        bit: 15
      - name: dont_fragment
        bit: 14
      - name: more_fragments
        bit: 13
      - name: fragment_offset
        bits: [0, 12]
  - name: ttl
    type: u8
  - name: protocol
    type: enum
    base_type: u8
    values:
      1: ICMP
      6: TCP
      17: UDP
  - name: checksum
    type: u16
    validate:
      algorithm: internet_checksum
      over:
        from: { field: version_ihl }
        to: { field: checksum, exclusive: true }
  - name: src_addr
    type: bytes
    length: { bytes: 4 }
  - name: dst_addr
    type: bytes
    length: { bytes: 4 }
  - name: options
    type: array
    length: { length_ref: version_ihl.ihl, length_adjust: -20 }  # (ihl*4 - 20 in real units; illustrative)
    element:
      type: struct
      fields: [...]
    repeat:
      until: end_of_field
  - name: payload
    type: protocol_ref
    length: { length_ref: total_length, length_adjust: -20 }
    dispatch:
      on: protocol
      map:
        TCP: tcp
        UDP: udp
        ICMP: icmp
      default: raw
```

## Validation performed at load time

`fathom-schema` rejects a schema (with a specific error, not a panic) for:

- Duplicate field names within the same scope.
- `length_ref`/`count_ref`/`when.field`/`variant.on`/checksum `from`/`to` naming a field
  that doesn't exist, isn't in scope (declared later, or in a sibling branch), or isn't an
  integer/enum type where one is required.
- Zero-length fixed `bits`/`bytes`.
- `bytes: until_end` anywhere but the last field of its `fields` list.
- Overlapping or out-of-range bit ranges within a `flags` field.
- Duplicate values in an `enum`'s `values` map.
- Empty `cases`/`map` in a `variant`/`protocol_ref`.

Validation is purely static (schema-shape) and does not require sample packet bytes;
runtime bounds-checking against actual truncated/malformed input is `fathom-engine`'s
responsibility (Phase 2).

## Cross-field references from inside a nested scope

A `struct`/`variant case`/array `element` field's own `fields:` list creates a new naming
scope whose entries are addressed, from *outside* that scope, as `<enclosing-field-name>.
<child-name>` (e.g. a `flags` field named `tcp_flags` with a bit named `urg` is addressed as
`tcp_flags.urg`). This applies just as much to references made *from inside* that same
scope: a `length_ref`/`count_ref`/`when.field` naming a sibling declared earlier in the same
nested `fields:` list must still use the fully-qualified dotted path rooted at the schema's
top level, not the sibling's bare local name — the symbol table has no notion of "current
scope," only absolute paths. For example, inside a `variant` field named `body` with a case
containing both `security_buffer_length` and a later `security_buffer` that needs it:

```yaml
- name: body
  type: variant
  on: command
  cases:
    NEGOTIATE:
      fields:
        - name: security_buffer_length
          type: u16
        - name: security_buffer
          type: bytes
          length: { length_ref: body.security_buffer_length }   # not just `security_buffer_length`
```

## Known gaps surfaced by complex protocols (HTTP/2, SMB2)

Writing `schemas/http2.yaml` and `schemas/smb.yaml` (Phase 6) confirmed the format can
express fixed and simple variable-length binary layouts well, including per-message-type
branching (`variant`) and bidirectional (request/response) shape differences within one
`variant` case (via per-field `when:` gates on a shared discriminant like a flags bit). It
also surfaced gaps that are out of scope for now — documented here rather than worked
around, following the same pattern `dns.yaml`/`ipv4.yaml`/`tcp.yaml` already use for their
own simplifications:

- **No runtime-condition ("linked list" or "keep going until a value says stop") repeat.**
  `array.repeat` only supports `count`, `count_ref`, and `until: end_of_field`, all of which
  need the total extent known *before* decoding starts. This is enough for TLV-style option
  lists (IPv4/TCP options, HTTP/2 SETTINGS) but not for: multiple HTTP/2 frames packed
  back-to-back in one buffer (no separate "frame count" up front), or SMB2 compound requests
  chained via each header's `next_command` field (a runtime offset to the next message, i.e.
  a linked list). Both `http2.yaml` and `smb.yaml` are scoped to decoding exactly one
  frame/message per `decode()` call as a result — see each schema's `description`.
- **No support for self-describing variable-length encodings** (a value whose own bytes
  determine how many more bytes follow, with no separate length field) — needed for HPACK's
  prefix-coded integers/strings used in HTTP/2's HEADERS/PUSH_PROMISE/CONTINUATION header
  blocks. `http2.yaml` stores these as an opaque `header_block_fragment` byte blob rather
  than attempting to decompress them, the same way `dns.yaml` leaves compressed
  label/pointer sequences undissected.
- **No stateful/cross-message decode.** `fathom-engine::decode()` is one-shot: a fresh
  `BitCursor`/`Ctx` per call, nothing carried between calls. This rules out HPACK's dynamic
  header table (state shared across all HEADERS/CONTINUATION frames on a connection), SMB2
  session/tree/credit bookkeeping, and TCP-segment reassembly in general — none of these are
  schema-format gaps so much as a different, currently nonexistent decode API
  (`fathom-engine`, not `fathom-schema`, would need to grow a persistent session object).
- **`offset:` is a load-time constant, not a runtime field reference.** SMB2 addresses its
  variable-length trailing buffers (e.g. NEGOTIATE's security blob) by an absolute byte
  offset field on the wire, but a schema's own `offset: { byte: N }` only accepts a literal
  `N`, not `byte: { field: some_offset_field }`. `smb.yaml` works around this by decoding
  buffers via `length_ref` assuming they immediately follow the fixed fields (true for
  conforming implementations, not guaranteed by the wire format itself).
- **No UTF-16 string encoding.** `string` only supports `utf8`/`ascii`. SMB2 names/paths are
  UTF-16LE on the wire; `smb.yaml` exposes them as opaque `bytes` instead (consumers can
  decode UTF-16LE themselves, as the integration tests do).
