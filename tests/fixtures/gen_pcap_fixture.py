#!/usr/bin/env python3
"""Generates `sample.pcap`, a real classic-pcap container wrapping the raw Ethernet frames
already produced by `gen_fixtures.py`, for exercising `fathom-cli`'s file-reading path.

Re-run after `gen_fixtures.py` if the underlying frame bytes change.
"""
import struct
from pathlib import Path

HERE = Path(__file__).parent

PCAP_MAGIC_NANOSECOND = 0xA1B23C4D
LINKTYPE_ETHERNET = 1


def pcap_global_header() -> bytes:
    version_major, version_minor = 2, 4
    thiszone = 0
    sigfigs = 0
    snaplen = 262144
    return struct.pack(
        "<IHHiIII",
        PCAP_MAGIC_NANOSECOND,
        version_major,
        version_minor,
        thiszone,
        sigfigs,
        snaplen,
        LINKTYPE_ETHERNET,
    )


def pcap_record(ts_sec: int, ts_nsec: int, frame: bytes) -> bytes:
    incl_len = orig_len = len(frame)
    return struct.pack("<IIII", ts_sec, ts_nsec, incl_len, orig_len) + frame


def main() -> None:
    frames = [
        (HERE / "ethernet_ipv4_tcp.bin").read_bytes(),
        (HERE / "ethernet_ipv4_udp.bin").read_bytes(),
    ]
    out = pcap_global_header()
    for i, frame in enumerate(frames):
        out += pcap_record(ts_sec=1_700_000_000 + i, ts_nsec=0, frame=frame)

    path = HERE / "sample.pcap"
    path.write_bytes(out)
    print(f"wrote {path.name} ({len(out)} bytes, {len(frames)} packets)")


if __name__ == "__main__":
    main()
