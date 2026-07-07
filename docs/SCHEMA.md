# Declarative Schema format

TODO (Phase 1): define the YAML Declarative Schema format used by `fathom-schema` and
compiled into a safe parser at runtime by `fathom-engine`. Must specify:

- Field types (integers of various widths, bytes, strings, enums, bitfields)
- Byte and bit offsets/lengths, endianness
- Fixed vs. variable-length fields
- Conditional/variant fields (e.g. IPv4 options, TCP flags)
- Nested/child protocol references (e.g. "next protocol = TCP port 80 -> HTTP")
- Checksum/validation fields
