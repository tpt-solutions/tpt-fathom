#!/usr/bin/env python3
"""Writes tests/fixtures/sample.pcapng: SHB + IDB (Ethernet) + one Enhanced Packet Block."""
import struct
from pathlib import Path

HERE = Path(__file__).parent


def block(type_id: int, body: bytes) -> bytes:
    total = 12 + len(body)
    return struct.pack("<II", type_id, total) + body + struct.pack("<I", total)


def main() -> None:
    shb_body = struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)
    shb = block(0x0A0D0D0A, shb_body)

    idb_body = struct.pack("<HHI", 1, 0, 65535)  # linktype=Ethernet, snaplen
    idb = block(0x00000001, idb_body)

    frame = bytes.fromhex("aabbccddeeff1122334455660800") + bytes(20)
    pad = (4 - (len(frame) % 4)) % 4
    epb_body = struct.pack("<IIIII", 0, 0, 0, len(frame), len(frame))
    epb_body += frame + b"\x00" * pad
    epb = block(0x00000006, epb_body)

    data = shb + idb + epb
    out = HERE / "sample.pcapng"
    out.write_bytes(data)
    print(f"wrote {out.name} ({len(data)} bytes)")


if __name__ == "__main__":
    main()
