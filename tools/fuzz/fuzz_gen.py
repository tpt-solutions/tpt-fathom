#!/usr/bin/env python3
"""Generates a corpus of malformed/truncated packets for manual fuzz testing of `fathom-cli`.

No scapy dependency (not installed in this environment, and the project's other fixture
generators — see `tests/fixtures/gen_fixtures.py` — already build frames by hand with
`struct`), so this script builds well-formed seed frames the same way, then produces
mutated/truncated variants of each and packs the whole corpus into a single classic-pcap
file that `fathom-cli` can read directly.

Run with `python3 fuzz_gen.py` (or `py -3 fuzz_gen.py` on Windows). See README.md in this
directory for the manual run procedure against `fathom-cli`.
"""
import random
import struct
from pathlib import Path

HERE = Path(__file__).parent

PCAP_MAGIC_NANOSECOND = 0xA1B23C4D
LINKTYPE_ETHERNET = 1

SEED = 0xFA7B0117  # fixed seed: corpus is reproducible run-to-run
random.seed(SEED)

DST_MAC = bytes.fromhex("aabbccddeeff")
SRC_MAC = bytes.fromhex("112233445566")


# ---- seed frame builders (mirrors tests/fixtures/gen_fixtures.py) ----


def internet_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data)//2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ipv4_header(protocol: int, total_length: int, src: bytes, dst: bytes) -> bytes:
    version_ihl = 0x45
    dscp_ecn = 0x00
    identification = 0xABCD
    flags_fragment = 0x4000
    ttl = 64
    head = struct.pack(
        "!BBHHHBB", version_ihl, dscp_ecn, total_length, identification, flags_fragment, ttl, protocol
    )
    checksum = internet_checksum(head)
    return head + struct.pack("!H", checksum) + src + dst


def tcp_header(src_port: int, dst_port: int) -> bytes:
    seq = 0x00000001
    ack = 0x00000000
    data_offset_words = 5
    offset_flags = (data_offset_words << 12) | 0x0002
    window = 0xFFFF
    checksum = 0x0000
    urgent = 0x0000
    return struct.pack("!HHIIHHHH", src_port, dst_port, seq, ack, offset_flags, window, checksum, urgent)


def udp_header(src_port: int, dst_port: int, payload: bytes) -> bytes:
    length = 8 + len(payload)
    checksum = 0x0000
    return struct.pack("!HHHH", src_port, dst_port, length, checksum)


def dns_header() -> bytes:
    transaction_id = 0x1234
    flags = 0x0100
    qdcount, ancount, nscount, arcount = 1, 0, 0, 0
    header = struct.pack("!HHHHHH", transaction_id, flags, qdcount, ancount, nscount, arcount)
    qname = b"\x07example\x03com\x00"
    question = qname + struct.pack("!HH", 1, 1)
    return header + question


def ethernet_header(ether_type: int) -> bytes:
    return DST_MAC + SRC_MAC + struct.pack("!H", ether_type)


def build_ethernet_ipv4_tcp() -> bytes:
    payload = b"GET / HTTP/1.0\r\n\r\n"
    tcp = tcp_header(51000, 80) + payload
    ip = ipv4_header(6, 20 + len(tcp), bytes([10, 0, 0, 1]), bytes([10, 0, 0, 2])) + tcp
    return ethernet_header(0x0800) + ip


def build_ethernet_ipv4_udp() -> bytes:
    payload = b"hello-udp"
    udp = udp_header(53000, 53, payload) + payload
    ip = ipv4_header(17, 20 + len(udp), bytes([10, 0, 0, 3]), bytes([10, 0, 0, 4])) + udp
    return ethernet_header(0x0800) + ip


def build_ethernet_ipv4_dns() -> bytes:
    payload = dns_header()
    udp = udp_header(53000, 53, payload) + payload
    ip = ipv4_header(17, 20 + len(udp), bytes([10, 0, 0, 5]), bytes([10, 0, 0, 6])) + udp
    return ethernet_header(0x0800) + ip


def http2_frame(length: int, frame_type: int, flags: int, stream_id: int, payload: bytes) -> bytes:
    header = struct.pack("!I", length)[1:] + struct.pack("!BB", frame_type, flags)
    header += struct.pack("!I", stream_id & 0x7FFFFFFF)
    return header + payload


def build_ethernet_ipv4_tcp_http2() -> bytes:
    # Cleartext HTTP/2 SETTINGS frame over TCP (port 443, though real traffic is TLS).
    payload = struct.pack("!HI", 0x1, 4096) + struct.pack("!HI", 0x2, 0)
    frame = http2_frame(len(payload), 0x4, 0x00, 0, payload)
    tcp = tcp_header(51000, 443) + frame
    ip = ipv4_header(6, 20 + len(tcp), bytes([10, 0, 0, 7]), bytes([10, 0, 0, 8])) + tcp
    return ethernet_header(0x0800) + ip


def smb2_header(command: int, is_response: bool, message_id: int = 1) -> bytes:
    protocol_id = b"\xfeSMB"
    structure_size = 64
    credit_charge = 1
    credits = 1
    flags = 0x00000001 if is_response else 0x00000000
    status = 0
    next_command = 0
    header = struct.pack("<4sHHI", protocol_id, structure_size, credit_charge, status)
    header += struct.pack("<HHI", command, credits, flags)
    header += struct.pack("<I", next_command)
    header += struct.pack("<Q", message_id)
    header += struct.pack("<II", 0, 0)  # reserved + tree_id
    header += struct.pack("<Q", 0)  # session_id
    header += b"\x00" * 16  # signature
    return header


def build_ethernet_ipv4_tcp_smb() -> bytes:
    dialects = [0x0202, 0x0210, 0x0300, 0x0302, 0x0311]
    body = struct.pack("<H", len(dialects))
    body += struct.pack("<H", 0x01)
    body += struct.pack("<H", 0)
    body += struct.pack("<I", 0x00000001)
    body += bytes(range(16))
    body += struct.pack("<Q", 0)
    body += b"".join(struct.pack("<H", d) for d in dialects)
    frame = smb2_header(0x0, is_response=False) + body
    tcp = tcp_header(50000, 445) + frame
    ip = ipv4_header(6, 20 + len(tcp), bytes([10, 0, 0, 9]), bytes([10, 0, 0, 10])) + tcp
    return ethernet_header(0x0800) + ip


def build_ethernet_vlan_ipv4_tcp() -> bytes:
    # 802.1Q-tagged IPv4/TCP HTTP frame (TPID 0x8100, VID 100).
    payload = b"GET / HTTP/1.0\r\n\r\n"
    tcp = tcp_header(51000, 80) + payload
    ip = ipv4_header(6, 20 + len(tcp), bytes([10, 0, 0, 11]), bytes([10, 0, 0, 12])) + tcp
    tci = struct.pack("!H", 100)  # VID=100, PCP=0, DEI=0
    return ethernet_header(0x8100) + tci + struct.pack("!H", 0x0800) + ip


def build_ethernet_qinq_ipv4_udp() -> bytes:
    # Stacked 802.1ad (0x88a8) + 802.1Q (0x8100) tags then IPv4/UDP.
    payload = b"hello-qinq"
    udp = udp_header(12345, 9999, payload) + payload
    ip = ipv4_header(17, 20 + len(udp), bytes([10, 0, 0, 13]), bytes([10, 0, 0, 14])) + udp
    outer = struct.pack("!H", (5 << 13) | 10)
    inner = struct.pack("!H", (3 << 13) | (1 << 12) | 200)
    return (
        ethernet_header(0x88A8)
        + outer
        + struct.pack("!H", 0x8100)
        + inner
        + struct.pack("!H", 0x0800)
        + ip
    )


SEEDS = {
    "ethernet_ipv4_tcp": build_ethernet_ipv4_tcp(),
    "ethernet_ipv4_udp": build_ethernet_ipv4_udp(),
    "ethernet_ipv4_dns": build_ethernet_ipv4_dns(),
    "ethernet_ipv4_tcp_http2": build_ethernet_ipv4_tcp_http2(),
    "ethernet_ipv4_tcp_smb": build_ethernet_ipv4_tcp_smb(),
    "ethernet_vlan_ipv4_tcp": build_ethernet_vlan_ipv4_tcp(),
    "ethernet_qinq_ipv4_udp": build_ethernet_qinq_ipv4_udp(),
}


# ---- mutation strategies ----


def truncations(frame: bytes) -> list[bytes]:
    """Every possible truncation length, including zero bytes: the single most likely
    place for off-by-one bounds bugs in length-prefixed/offset-driven fields."""
    return [frame[:n] for n in range(0, len(frame))]


def single_byte_flips(frame: bytes) -> list[bytes]:
    """Flip each byte to 0x00, 0xFF, and a random value, one byte at a time — cheap
    coverage of every field's boundary/garbage values without combinatorial blowup."""
    variants = []
    for i in range(len(frame)):
        for repl in (0x00, 0xFF, random.randint(0, 255)):
            if frame[i] == repl:
                continue
            mutated = bytearray(frame)
            mutated[i] = repl
            variants.append(bytes(mutated))
    return variants


def length_field_extremes(frame: bytes, offsets: list[int]) -> list[bytes]:
    """Set each given 16-bit big-endian length/count field to 0x0000 and 0xFFFF —
    length fields lie at the heart of most parser out-of-bounds reads."""
    variants = []
    for off in offsets:
        for value in (0x0000, 0xFFFF, 0x8000):
            if off + 2 > len(frame):
                continue
            mutated = bytearray(frame)
            mutated[off : off + 2] = struct.pack("!H", value)
            variants.append(bytes(mutated))
    return variants


def random_blobs(count: int, max_len: int = 128) -> list[bytes]:
    """Pure random bytes of random length — unstructured garbage input with no
    resemblance to any protocol at all."""
    return [bytes(random.randint(0, 255) for _ in range(random.randint(0, max_len))) for _ in range(count)]


# offsets (within each seed frame) of interesting 16-bit length/count fields to hammer
LENGTH_FIELD_OFFSETS = {
    # ethernet(14) + ipv4.total_length is bytes[2:4] of the ipv4 header -> offset 16
    "ethernet_ipv4_tcp": [16],
    "ethernet_ipv4_udp": [16, 14 + 20 + 4],  # ipv4.total_length, udp.length
    "ethernet_ipv4_dns": [
        16,
        14 + 20 + 4,  # udp.length
        14 + 20 + 8 + 4,  # dns.question_count
        14 + 20 + 8 + 6,  # dns.answer_count
    ],
    "ethernet_ipv4_tcp_http2": [16],  # ipv4.total_length
    "ethernet_ipv4_tcp_smb": [16],  # ipv4.total_length
    # VLAN adds 4 bytes (TPID already consumed as ether_type by eth; TCI+inner type = 4)
    # so ipv4.total_length sits at 14 + 4 + 2 = 20 from frame start.
    "ethernet_vlan_ipv4_tcp": [20],
    # QinQ: outer TCI(2)+inner TPID(2)+inner TCI(2)+inner type(2) = 8 bytes after eth hdr
    "ethernet_qinq_ipv4_udp": [22, 22 + 20 + 4],  # ipv4.total_length, udp.length
}


def build_corpus() -> list[bytes]:
    corpus: list[bytes] = []
    for name, frame in SEEDS.items():
        corpus.append(frame)
        corpus.extend(truncations(frame))
        corpus.extend(single_byte_flips(frame))
        corpus.extend(length_field_extremes(frame, LENGTH_FIELD_OFFSETS[name]))
    corpus.extend(random_blobs(count=200))
    # de-duplicate while preserving order; some mutations coincide (e.g. flipping a byte
    # that's already that value is skipped, but different strategies can collide)
    seen = set()
    unique = []
    for frame in corpus:
        if frame in seen:
            continue
        seen.add(frame)
        unique.append(frame)
    return unique


# ---- pcap container ----


def pcap_global_header() -> bytes:
    return struct.pack(
        "<IHHiIII",
        PCAP_MAGIC_NANOSECOND,
        2,
        4,
        0,
        0,
        262144,
        LINKTYPE_ETHERNET,
    )


def pcap_record(ts_sec: int, ts_nsec: int, frame: bytes) -> bytes:
    incl_len = orig_len = len(frame)
    return struct.pack("<IIII", ts_sec, ts_nsec, incl_len, orig_len) + frame


def main() -> None:
    corpus = build_corpus()
    out = pcap_global_header()
    for i, frame in enumerate(corpus):
        out += pcap_record(ts_sec=1_700_000_000 + i, ts_nsec=0, frame=frame)

    path = HERE / "fuzz_corpus.pcap"
    path.write_bytes(out)
    print(f"wrote {path.name}: {len(corpus)} packets, {len(out)} bytes")


if __name__ == "__main__":
    main()
