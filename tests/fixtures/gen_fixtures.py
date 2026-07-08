#!/usr/bin/env python3
"""Generates the raw-frame fixtures in this directory.

These are raw link/network-layer frame bytes, NOT .pcap/.pcapng containers — fathom-capture
(file/live capture) doesn't exist yet (Phase 7), so integration tests decode these bytes
directly against fathom-schema/fathom-engine. Re-run this script (`python3 gen_fixtures.py`)
if the schemas in `schemas/` change shape.
"""
import struct
from pathlib import Path

HERE = Path(__file__).parent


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
    flags_fragment = 0x4000  # don't-fragment
    ttl = 64
    # first 10 bytes (version_ihl .. protocol) are what ipv4.yaml's checksum covers
    head = struct.pack("!BBHHHBB", version_ihl, dscp_ecn, total_length, identification, flags_fragment, ttl, protocol)
    checksum = internet_checksum(head)
    return head + struct.pack("!H", checksum) + src + dst


def tcp_header(src_port: int, dst_port: int, payload_len: int) -> bytes:
    seq = 0x00000001
    ack = 0x00000000
    data_offset_words = 5
    offset_flags = (data_offset_words << 12) | 0x0002  # SYN set
    window = 0xFFFF
    urgent = 0x0000
    checksum = 0x0000  # not verified (needs pseudo-header); leave as a placeholder
    return struct.pack("!HHIIHHHH", src_port, dst_port, seq, ack, offset_flags, window, checksum, urgent)


def udp_header(src_port: int, dst_port: int, payload: bytes) -> bytes:
    length = 8 + len(payload)
    checksum = 0x0000  # not verified (needs pseudo-header)
    return struct.pack("!HHHH", src_port, dst_port, length, checksum)


def ethernet_header(ether_type: int, dst_mac: bytes, src_mac: bytes) -> bytes:
    return dst_mac + src_mac + struct.pack("!H", ether_type)


DST_MAC = bytes.fromhex("aabbccddeeff")
SRC_MAC = bytes.fromhex("112233445566")


def build_ethernet_ipv4_tcp() -> bytes:
    payload = b"GET / HTTP/1.0\r\n\r\n"
    tcp = tcp_header(51000, 80, len(payload)) + payload
    ip = ipv4_header(protocol=6, total_length=20 + len(tcp), src=bytes([10, 0, 0, 1]), dst=bytes([10, 0, 0, 2])) + tcp
    return ethernet_header(0x0800, DST_MAC, SRC_MAC) + ip


def build_ethernet_ipv4_udp() -> bytes:
    payload = b"hello-udp"
    udp = udp_header(53000, 53, payload) + payload
    ip = ipv4_header(protocol=17, total_length=20 + len(udp), src=bytes([10, 0, 0, 3]), dst=bytes([10, 0, 0, 4])) + udp
    return ethernet_header(0x0800, DST_MAC, SRC_MAC) + ip


def build_tcp_only() -> bytes:
    payload = b"ok"
    return tcp_header(12345, 443, len(payload)) + payload


def build_udp_only() -> bytes:
    payload = b"ping"
    return udp_header(34567, 7, payload) + payload


def build_dns_query() -> bytes:
    transaction_id = 0x1234
    flags = 0x0100  # recursion desired, standard query
    qdcount, ancount, nscount, arcount = 1, 0, 0, 0
    header = struct.pack("!HHHHHH", transaction_id, flags, qdcount, ancount, nscount, arcount)
    # example.com A IN, not parsed by dns.yaml (see its description) but present in `body`
    qname = b"\x07example\x03com\x00"
    question = qname + struct.pack("!HH", 1, 1)
    return header + question


def http2_frame(length: int, frame_type: int, flags: int, stream_id: int, payload: bytes) -> bytes:
    header = struct.pack("!I", length)[1:] + struct.pack("!BB", frame_type, flags)
    header += struct.pack("!I", stream_id & 0x7FFFFFFF)  # top (reserved) bit clear
    return header + payload


def build_http2_settings() -> bytes:
    # Two SETTINGS params: HEADER_TABLE_SIZE=4096, ENABLE_PUSH=0.
    payload = struct.pack("!HI", 0x1, 4096) + struct.pack("!HI", 0x2, 0)
    return http2_frame(len(payload), 0x4, 0x00, 0, payload)


def build_http2_headers() -> bytes:
    # END_HEADERS (0x4) set, not padded, no priority. header_block_fragment left opaque
    # (see http2.yaml's description re: HPACK).
    header_block = b"\x82\x86\x84\x01\x8c"  # arbitrary opaque bytes, not decoded
    return http2_frame(len(header_block), 0x1, 0x04, 1, header_block)

def build_http2_headers_padded_priority() -> bytes:
    # PADDED (0x8) + PRIORITY (0x20) + END_HEADERS (0x4) set.
    pad_length = 2
    stream_dependency = struct.pack("!I", 0x80000003)  # exclusive=1, dependency=3
    weight = bytes([15])
    header_block = b"\x82\x86"
    padding = b"\x00" * pad_length
    payload = bytes([pad_length]) + stream_dependency + weight + header_block + padding
    return http2_frame(len(payload), 0x1, 0x04 | 0x08 | 0x20, 3, payload)


def build_http2_data() -> bytes:
    data = b"hello-http2"
    return http2_frame(len(data), 0x0, 0x01, 1, data)  # END_STREAM set


def build_http2_window_update() -> bytes:
    payload = struct.pack("!I", 65535)
    return http2_frame(len(payload), 0x8, 0x00, 0, payload)


def build_http2_rst_stream() -> bytes:
    payload = struct.pack("!I", 0x8)  # CANCEL
    return http2_frame(len(payload), 0x3, 0x00, 5, payload)


def smb2_header(
    command: int,
    is_response: bool,
    message_id: int = 1,
    session_id: int = 0,
    tree_id: int = 0,
    next_command: int = 0,
    status: int = 0,
) -> bytes:
    protocol_id = b"\xfeSMB"
    structure_size = 64
    credit_charge = 1
    credits = 1
    flags = 0x00000001 if is_response else 0x00000000
    header = struct.pack("<4sHHI", protocol_id, structure_size, credit_charge, status)
    header += struct.pack("<HHI", command, credits, flags)
    header += struct.pack("<I", next_command)
    header += struct.pack("<Q", message_id)
    header += struct.pack("<II", 0, tree_id)  # reserved (sync) + tree_id
    header += struct.pack("<Q", session_id)
    header += b"\x00" * 16  # signature
    return header


def build_smb2_negotiate_request() -> bytes:
    dialects = [0x0202, 0x0210, 0x0300, 0x0302, 0x0311]
    body = struct.pack("<H", len(dialects))  # dialect_count
    body += struct.pack("<H", 0x01)  # security_mode (signing_enabled)
    body += struct.pack("<H", 0)  # reserved
    body += struct.pack("<I", 0x00000001)  # capabilities (dfs)
    body += bytes(range(16))  # client_guid
    body += struct.pack("<Q", 0)  # client_start_time
    body += b"".join(struct.pack("<H", d) for d in dialects)
    return smb2_header(0x0, is_response=False) + body


def build_smb2_negotiate_response() -> bytes:
    security_buffer = b"\x60\x28\x06\x06"  # arbitrary opaque GSS token bytes
    body = struct.pack("<H", 0x01)  # security_mode
    body += struct.pack("<H", 0x0311)  # dialect_revision: 3.1.1
    body += struct.pack("<H", 0)  # reserved/negotiate context count
    body += bytes(range(16, 32))  # server_guid
    body += struct.pack("<I", 0x00000001)  # capabilities
    body += struct.pack("<I", 0x00800000)  # max_transact_size
    body += struct.pack("<I", 0x00800000)  # max_read_size
    body += struct.pack("<I", 0x00800000)  # max_write_size
    body += struct.pack("<Q", 0)  # system_time
    body += struct.pack("<Q", 0)  # server_start_time
    body += struct.pack("<H", 64 + 64)  # security_buffer_offset (informational only)
    body += struct.pack("<H", len(security_buffer))  # security_buffer_length
    body += struct.pack("<I", 0)  # reserved2
    body += security_buffer
    return smb2_header(0x0, is_response=True) + body


def build_smb2_tree_connect_request() -> bytes:
    path = "\\\\server\\share".encode("utf-16-le")
    body = struct.pack("<H", 0)  # reserved/flags
    body += struct.pack("<H", 64 + 8)  # path_offset (informational only)
    body += struct.pack("<H", len(path))  # path_length
    body += path
    return smb2_header(0x3, is_response=False, tree_id=0) + body


FIXTURES = {
    "ethernet_ipv4_tcp.bin": build_ethernet_ipv4_tcp,
    "ethernet_ipv4_udp.bin": build_ethernet_ipv4_udp,
    "tcp_only.bin": build_tcp_only,
    "udp_only.bin": build_udp_only,
    "dns_query.bin": build_dns_query,
    "http2_settings.bin": build_http2_settings,
    "http2_headers.bin": build_http2_headers,
    "http2_headers_padded_priority.bin": build_http2_headers_padded_priority,
    "http2_data.bin": build_http2_data,
    "http2_window_update.bin": build_http2_window_update,
    "http2_rst_stream.bin": build_http2_rst_stream,
    "smb2_negotiate_request.bin": build_smb2_negotiate_request,
    "smb2_negotiate_response.bin": build_smb2_negotiate_response,
    "smb2_tree_connect_request.bin": build_smb2_tree_connect_request,
}


def main() -> None:
    for filename, builder in FIXTURES.items():
        data = builder()
        (HERE / filename).write_bytes(data)
        print(f"wrote {filename} ({len(data)} bytes)")


if __name__ == "__main__":
    main()
