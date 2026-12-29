"""Collector tests: packet parsing and flow grouping (FR04).

Run from the project root:  pytest -v
Packets are built by hand with struct, so no network or root is needed.
"""
import socket
import struct

import agent

OUT, IN = agent.PACKET_OUTGOING, agent.PACKET_HOST


def ipv4(proto, payload, src="100.64.0.1", dst="100.64.0.2", version=4, frag=0):
    total = 20 + len(payload)
    header = struct.pack("!BBHHHBBH4s4s", (version << 4) | 5, 0, total, 1, frag, 64,
                         proto, 0, socket.inet_aton(src), socket.inet_aton(dst))
    return header + payload


def udp(sport, dport, size=8):
    return struct.pack("!HHHH", sport, dport, size, 0) + b"x" * (size - 8)


def tcp(sport, dport, flags):
    return struct.pack("!HHIIBBHHH", sport, dport, 0, 0, 5 << 4, flags, 1000, 0, 0)


def test_udp_packet():
    p = agent.parse_ipv4(ipv4(17, udp(4000, 9000, 108)), OUT)
    assert (p["protocol"], p["src_port"], p["dst_port"]) == ("UDP", 4000, 9000)
    assert (p["direction"], p["length"], p["src_ip"], p["dst_ip"]) == ("out", 128, "100.64.0.1", "100.64.0.2")


def test_incoming_direction():
    assert agent.parse_ipv4(ipv4(17, udp(1, 2)), IN)["direction"] == "in"


def test_tcp_syn_and_synack_and_rst():
    assert agent.parse_ipv4(ipv4(6, tcp(5000, 80, 0x02)), OUT)["syn"] is True
    assert agent.parse_ipv4(ipv4(6, tcp(80, 5000, 0x12)), IN)["syn"] is False   # SYN+ACK
    assert agent.parse_ipv4(ipv4(6, tcp(80, 5000, 0x04)), IN)["rst"] is True


def test_icmp_has_no_ports():
    p = agent.parse_ipv4(ipv4(1, b"\x08\x00\x00\x00\x00\x00\x00\x00"), OUT)
    assert (p["protocol"], p["src_port"], p["dst_port"]) == ("ICMP", 0, 0)


def test_other_protocol():
    assert agent.parse_ipv4(ipv4(47, b"12345678"), OUT)["protocol"] == "OTHER"


def test_non_fragment_zero_has_no_ports():
    assert agent.parse_ipv4(ipv4(17, udp(1, 2), frag=100), OUT)["src_port"] == 0


def test_ignored_packets():
    assert agent.parse_ipv4(ipv4(17, udp(1, 2), src="192.168.1.5"), OUT) is None   # not mesh
    assert agent.parse_ipv4(ipv4(17, udp(1, 2), dst="8.8.8.8"), OUT) is None       # public
    assert agent.parse_ipv4(ipv4(17, udp(1, 2)), 1) is None                        # broadcast
    assert agent.parse_ipv4(b"\x60" + b"\x00" * 39, OUT) is None                   # IPv6
    assert agent.parse_ipv4(b"\x45\x00", OUT) is None                              # truncated


def test_flow_table_aggregates_and_resets():
    t = agent.FlowTable()
    pkt = agent.parse_ipv4(ipv4(17, udp(4000, 9000, 108)), OUT)
    for i in range(5):
        t.add(pkt, 100.0 + i)
    t.add(agent.parse_ipv4(ipv4(17, udp(4001, 9000, 108)), OUT), 100.0)   # different flow
    records = sorted(t.flush(), key=lambda r: r["src_port"])
    assert len(records) == 2
    assert (records[0]["packet_count"], records[0]["byte_count"]) == (5, 640)
    assert records[0]["flow_duration"] == 4.0
    assert t.flush() == []


def test_flow_table_counts_syns_and_reset_status():
    t = agent.FlowTable()
    for flags in (0x02, 0x02, 0x04):
        t.add(agent.parse_ipv4(ipv4(6, tcp(5000, 80, flags)), OUT), 1.0)
    rec = t.flush()[0]
    assert rec["connection_frequency"] == 2 and rec["status"] == "reset"


def test_lan_ips_keeps_only_private_lab_addresses():
    addrs = ["161.142.145.142:29969", "192.168.75.134:41641", "192.168.75.134:41642",
             "100.64.0.1:41641", "[fd7a::1]:41641", "garbage"]
    assert agent.lan_ips(addrs) == ["192.168.75.134"]
    assert agent.lan_ips(None) == []


def test_heartbeat_includes_lan_ips():
    status = {"Version": "1.104.7", "Self": {"HostName": "node-a", "OS": "linux",
              "TailscaleIPs": ["100.64.0.1"], "Addrs": ["192.168.75.134:41641"]}}
    assert agent.build_heartbeat(status)["lan_ips"] == ["192.168.75.134"]
