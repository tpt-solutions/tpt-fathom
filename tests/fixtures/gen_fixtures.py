#!/usr/bin/env python3
"""Generates the raw-frame fixtures in this directory.

These are raw link/network-layer frame bytes, NOT .pcap/.pcapng containers. Integration
tests decode these bytes directly against fathom-schema/fathom-engine. Re-run this script
(`python3 gen_fixtures.py`) if the schemas in `schemas/` change shape.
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


def ipv4_pseudo_header(src: bytes, dst: bytes, protocol: int, seg_len: int) -> bytes:
    return src + dst + bytes([0, protocol]) + struct.pack("!H", seg_len)


def tcp_header(
    src_port: int,
    dst_port: int,
    segment_len: int,
    src_ip: bytes,
    dst_ip: bytes,
    *,
    set_syn: bool = True,
) -> bytes:
    seq = 0x00000001
    ack = 0x00000000
    data_offset_words = 5
    offset_flags = (data_offset_words << 12) | (0x0002 if set_syn else 0)
    window = 0xFFFF
    urgent = 0x0000
    checksum = 0x0000
    head = struct.pack(
        "!HHIIHHHH",
        src_port, dst_port, seq, ack, offset_flags, window, checksum, urgent,
    )
    ph = ipv4_pseudo_header(src_ip, dst_ip, 6, segment_len)
    checksum = internet_checksum(ph + head)
    if checksum == 0:
        checksum = 0xFFFF
    return struct.pack(
        "!HHIIHHHH",
        src_port, dst_port, seq, ack, offset_flags, window, checksum, urgent,
    )


def tcp_header_bad_checksum(
    src_port: int, dst_port: int, src_ip: bytes, dst_ip: bytes, segment_len: int
) -> bytes:
    """Same layout as tcp_header but with a deliberately wrong checksum."""
    good = tcp_header(src_port, dst_port, segment_len, src_ip, dst_ip)
    bad_cs = (struct.unpack("!H", good[16:18])[0] ^ 0xFFFF) or 0x1234
    return good[:16] + struct.pack("!H", bad_cs) + good[18:]


def udp_header(src_port: int, dst_port: int, payload: bytes) -> bytes:
    # Checksum left 0 (= "not computed", accepted for IPv4 by allow_zero_checksum).
    length = 8 + len(payload)
    checksum = 0x0000
    return struct.pack("!HHHH", src_port, dst_port, length, checksum)


def ethernet_header(ether_type: int, dst_mac: bytes, src_mac: bytes) -> bytes:
    return dst_mac + src_mac + struct.pack("!H", ether_type)


DST_MAC = bytes.fromhex("aabbccddeeff")
SRC_MAC = bytes.fromhex("112233445566")
IP_A = bytes([10, 0, 0, 1])
IP_B = bytes([10, 0, 0, 2])
IP_C = bytes([10, 0, 0, 3])
IP_D = bytes([10, 0, 0, 4])


def build_ethernet_ipv4_tcp() -> bytes:
    payload = b"GET / HTTP/1.0\r\n\r\n"
    tcp = tcp_header(51000, 80, 20 + len(payload), IP_A, IP_B) + payload
    ip = ipv4_header(protocol=6, total_length=20 + len(tcp), src=IP_A, dst=IP_B) + tcp
    return ethernet_header(0x0800, DST_MAC, SRC_MAC) + ip


def build_ethernet_ipv4_tcp_options() -> bytes:
    """IPv4 with IHL=6 (4 bytes of NOP options) ahead of a TCP SYN."""
    tcp = tcp_header(51000, 80, 20, IP_A, IP_B)
    options = b"\x01\x01\x01\x01"  # four NOPs
    version_ihl = 0x46
    head = struct.pack(
        "!BBHHHBB",
        version_ihl,
        0x00,
        24 + len(tcp),
        0xABCD,
        0x4000,
        64,
        6,
    )
    checksum = internet_checksum(head)
    ip = head + struct.pack("!H", checksum) + IP_A + IP_B + options + tcp
    return ethernet_header(0x0800, DST_MAC, SRC_MAC) + ip


def build_ethernet_ipv4_udp() -> bytes:
    # Non-DNS ports so UDP payload stays opaque (DNS dispatch is exercised separately).
    payload = b"hello-udp"
    udp = udp_header(12345, 9999, payload) + payload
    ip = ipv4_header(protocol=17, total_length=20 + len(udp), src=IP_C, dst=IP_D) + udp
    return ethernet_header(0x0800, DST_MAC, SRC_MAC) + ip


def build_ethernet_ipv4_udp_dns() -> bytes:
    payload = build_dns_query()
    udp = udp_header(53000, 53, payload) + payload
    ip = ipv4_header(protocol=17, total_length=20 + len(udp), src=IP_C, dst=IP_D) + udp
    return ethernet_header(0x0800, DST_MAC, SRC_MAC) + ip


def build_ethernet_ipv4_tcp_smb() -> bytes:
    payload = build_smb2_negotiate_request()
    tcp = tcp_header(50000, 445, 20 + len(payload), IP_A, IP_B) + payload
    ip = ipv4_header(protocol=6, total_length=20 + len(tcp), src=IP_A, dst=IP_B) + tcp
    return ethernet_header(0x0800, DST_MAC, SRC_MAC) + ip


def build_ethernet_ipv4_tcp_bad_checksum() -> bytes:
    payload = b"xx"
    seg_len = 20 + len(payload)
    tcp = tcp_header_bad_checksum(51000, 80, IP_A, IP_B, seg_len) + payload
    ip = ipv4_header(protocol=6, total_length=20 + len(tcp), src=IP_A, dst=IP_B) + tcp
    return ethernet_header(0x0800, DST_MAC, SRC_MAC) + ip


def build_tcp_only() -> bytes:
    payload = b"ok"
    return tcp_header(12345, 443, 20 + len(payload), IP_A, IP_B) + payload


def build_udp_only() -> bytes:
    payload = b"ping"
    return udp_header(34567, 7, payload) + payload


def ipv6_header(next_header: int, payload_length: int, src: bytes, dst: bytes) -> bytes:
    # version=6, traffic_class=0, flow_label=0 -> 0x60000000
    version_tc_flow = 0x60000000
    hop_limit = 64
    return (
        struct.pack("!IHBB", version_tc_flow, payload_length, next_header, hop_limit)
        + src
        + dst
    )


IP6_A = bytes.fromhex("20010db8000000000000000000000001")
IP6_B = bytes.fromhex("20010db8000000000000000000000002")


def build_ethernet_ipv6_udp() -> bytes:
    payload = b"hello-v6"
    udp = udp_header(12345, 9999, payload) + payload
    ip6 = ipv6_header(next_header=17, payload_length=len(udp), src=IP6_A, dst=IP6_B) + udp
    return ethernet_header(0x86DD, DST_MAC, SRC_MAC) + ip6


def build_ethernet_arp_request() -> bytes:
    # Ethernet/IPv4 who-has 10.0.0.2 tell 10.0.0.1, padded to 46-byte min payload.
    body = struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)  # hw=Ethernet, proto=IPv4, op=request
    body += SRC_MAC + IP_A + bytes(6) + IP_B
    body += b"\x00" * 18  # Ethernet minimum-frame padding
    return ethernet_header(0x0806, DST_MAC, SRC_MAC) + body


def build_dhcp_discover() -> bytes:
    # BOOTP/DHCP client request: op=1, htype=Ethernet, hlen=6, xid=0x12345678.
    op, htype, hlen, hops = 1, 1, 6, 0
    xid = 0x12345678
    secs, flags = 0, 0x8000  # broadcast
    ciaddr = yiaddr = siaddr = giaddr = bytes(4)
    chaddr = SRC_MAC + bytes(10)
    sname = bytes(64)
    file = bytes(128)
    cookie = bytes.fromhex("63825363")
    # Minimal options: message type DHCPDISCOVER (53/1/1), parameter list, end.
    options = bytes([53, 1, 1, 55, 4, 1, 3, 6, 15, 255])
    body = struct.pack(
        "!BBBBIHH", op, htype, hlen, hops, xid, secs, flags
    )
    body += ciaddr + yiaddr + siaddr + giaddr + chaddr + sname + file + cookie + options
    udp = udp_header(68, 67, body) + body
    ip = ipv4_header(protocol=17, total_length=20 + len(udp), src=IP_A, dst=IP_B) + udp
    return ethernet_header(0x0800, DST_MAC, SRC_MAC) + ip


def build_ethernet_ipv6_dhcpv6_solicit() -> bytes:
    # Minimal DHCPv6 SOLICIT (msg_type=1) + empty transaction id + end option.
    body = bytes([1, 0x12, 0x34, 0x56]) + bytes([0, 1, 0, 0])  # type, xid, option END
    udp = udp_header(546, 547, body) + body
    ip6 = ipv6_header(next_header=17, payload_length=len(udp), src=IP6_A, dst=IP6_B) + udp
    return ethernet_header(0x86DD, DST_MAC, SRC_MAC) + ip6


def build_ethernet_ipv4_icmp_echo() -> bytes:
    # Echo request: type=8 code=0, id=0x0001 seq=0x0001, payload "abcd".
    rest = struct.pack("!HH", 1, 1)
    data = b"abcd"
    icmp_wo_cs = struct.pack("!BB", 8, 0) + b"\x00\x00" + rest + data
    cs = internet_checksum(icmp_wo_cs)
    icmp = struct.pack("!BBH", 8, 0, cs) + rest + data
    ip = ipv4_header(protocol=1, total_length=20 + len(icmp), src=IP_A, dst=IP_B) + icmp
    return ethernet_header(0x0800, DST_MAC, SRC_MAC) + ip


def build_ethernet_ipv4_tcp_http() -> bytes:
    payload = b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n"
    tcp = tcp_header(51000, 80, 20 + len(payload), IP_A, IP_B) + payload
    ip = ipv4_header(protocol=6, total_length=20 + len(tcp), src=IP_A, dst=IP_B) + tcp
    return ethernet_header(0x0800, DST_MAC, SRC_MAC) + ip


def build_ethernet_ipv4_tcp_tls() -> bytes:
    # Single TLS 1.2 handshake record (type=22, version=0x0303), opaque body.
    body = bytes(range(32))
    record = struct.pack("!BHH", 22, 0x0303, len(body)) + body
    tcp = tcp_header(51000, 443, 20 + len(record), IP_A, IP_B) + record
    ip = ipv4_header(protocol=6, total_length=20 + len(tcp), src=IP_A, dst=IP_B) + tcp
    return ethernet_header(0x0800, DST_MAC, SRC_MAC) + ip


def vlan_tci(pcp: int, dei: int, vid: int) -> bytes:
    return struct.pack("!H", ((pcp & 7) << 13) | ((dei & 1) << 12) | (vid & 0x0FFF))


def build_ethernet_vlan_ipv4_tcp() -> bytes:
    # 802.1Q: TPID 0x8100, VID 100, then normal IPv4/TCP HTTP.
    payload = b"GET / HTTP/1.0\r\n\r\n"
    tcp = tcp_header(51000, 80, 20 + len(payload), IP_A, IP_B) + payload
    ip = ipv4_header(protocol=6, total_length=20 + len(tcp), src=IP_A, dst=IP_B) + tcp
    return (
        ethernet_header(0x8100, DST_MAC, SRC_MAC)
        + vlan_tci(pcp=0, dei=0, vid=100)
        + struct.pack("!H", 0x0800)
        + ip
    )


def build_ethernet_qinq_ipv4_udp() -> bytes:
    # 802.1ad outer (0x88a8) + 802.1Q inner (0x8100) stacked tags, then IPv4/UDP.
    payload = b"hello-qinq"
    udp = udp_header(12345, 9999, payload) + payload
    ip = ipv4_header(protocol=17, total_length=20 + len(udp), src=IP_A, dst=IP_B) + udp
    return (
        ethernet_header(0x88A8, DST_MAC, SRC_MAC)
        + vlan_tci(pcp=5, dei=0, vid=10)
        + struct.pack("!H", 0x8100)
        + vlan_tci(pcp=3, dei=1, vid=200)
        + struct.pack("!H", 0x0800)
        + ip
    )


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
    body = struct.pack("<H", 36)  # body structure_size (MS-SMB2 request)
    body += struct.pack("<H", len(dialects))  # dialect_count
    body += struct.pack("<H", 0x01)  # security_mode (signing_enabled)
    body += struct.pack("<H", 0)  # reserved
    body += struct.pack("<I", 0x00000001)  # capabilities (dfs)
    body += bytes(range(16))  # client_guid
    body += struct.pack("<Q", 0)  # client_start_time
    body += b"".join(struct.pack("<H", d) for d in dialects)
    return smb2_header(0x0, is_response=False) + body


def build_smb2_negotiate_response() -> bytes:
    security_buffer = b"\x60\x28\x06\x06"  # arbitrary opaque GSS token bytes
    body = struct.pack("<H", 65)  # body structure_size (MS-SMB2 response)
    body += struct.pack("<H", 0x01)  # security_mode
    body += struct.pack("<H", 0x0311)  # dialect_revision: 3.1.1
    body += struct.pack("<H", 0)  # reserved/negotiate context count
    body += bytes(range(16, 32))  # server_guid
    body += struct.pack("<I", 0x00000001)  # capabilities
    body += struct.pack("<I", 0x00800000)  # max_transact_size
    body += struct.pack("<I", 0x00800000)  # max_read_size
    body += struct.pack("<I", 0x00800000)  # max_write_size
    body += struct.pack("<Q", 0)  # system_time
    body += struct.pack("<Q", 0)  # server_start_time
    # Absolute offset from SMB2 header start to the security buffer (after fixed fields).
    body += struct.pack("<H", 64 + 64)  # security_buffer_offset
    body += struct.pack("<H", len(security_buffer))  # security_buffer_length
    body += struct.pack("<I", 0)  # reserved2
    body += security_buffer
    return smb2_header(0x0, is_response=True) + body


def build_smb2_tree_connect_request() -> bytes:
    path = "\\\\server\\share".encode("utf-16-le")
    body = struct.pack("<H", 9)  # body structure_size (MS-SMB2 TREE_CONNECT)
    body += struct.pack("<H", 0)  # reserved/flags
    body += struct.pack("<H", 64 + 8)  # path_offset (absolute from SMB2 header start)
    body += struct.pack("<H", len(path))  # path_length
    body += path
    return smb2_header(0x3, is_response=False, tree_id=0) + body


FIXTURES = {
    "ethernet_ipv4_tcp.bin": build_ethernet_ipv4_tcp,
    "ethernet_ipv4_tcp_options.bin": build_ethernet_ipv4_tcp_options,
    "ethernet_ipv4_udp.bin": build_ethernet_ipv4_udp,
    "ethernet_ipv4_udp_dns.bin": build_ethernet_ipv4_udp_dns,
    "ethernet_ipv4_tcp_smb.bin": build_ethernet_ipv4_tcp_smb,
    "ethernet_ipv4_tcp_bad_checksum.bin": build_ethernet_ipv4_tcp_bad_checksum,
    "ethernet_ipv6_udp.bin": build_ethernet_ipv6_udp,
    "ethernet_arp_request.bin": build_ethernet_arp_request,
    "ethernet_ipv4_udp_dhcp.bin": build_dhcp_discover,
    "ethernet_ipv6_dhcpv6.bin": build_ethernet_ipv6_dhcpv6_solicit,
    "ethernet_ipv4_icmp_echo.bin": build_ethernet_ipv4_icmp_echo,
    "ethernet_ipv4_tcp_http.bin": build_ethernet_ipv4_tcp_http,
    "ethernet_ipv4_tcp_tls.bin": build_ethernet_ipv4_tcp_tls,
    "ethernet_vlan_ipv4_tcp.bin": build_ethernet_vlan_ipv4_tcp,
    "ethernet_qinq_ipv4_udp.bin": build_ethernet_qinq_ipv4_udp,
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
