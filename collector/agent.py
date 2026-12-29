#!/usr/bin/env python3
"""Collector agent - Phase 2: heartbeat + flow telemetry.

Runs on every mesh node, as root (raw sockets need it). It
  1. sends a heartbeat every few seconds (Phase 1, FR03), and
  2. captures packets on the mesh interface, groups them into flows and
     sends a batch of flow records to the backend every few seconds (FR04).

Only packets between mesh addresses (100.64.0.0/10) are recorded, and only
header fields are read: packet payloads are never stored or sent.

Usage:  sudo python3 agent.py [path/to/config.yaml]
"""
import ipaddress
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time

import requests
import yaml

ETH_P_ALL = 0x0003
PACKET_HOST = 0        # packet arrived at this machine
PACKET_OUTGOING = 4    # packet leaving this machine
MESH_NET = ipaddress.ip_network("100.64.0.0/10")   # Tailscale/Headscale range
PROTOCOLS = {1: "ICMP", 6: "TCP", 17: "UDP"}


# ------------------------------------------------------------ packet parsing

def parse_ipv4(data: bytes, pkttype: int):
    """Extract flow fields from one raw IPv4 packet (header only).

    Returns a dict, or None if the packet should be ignored (not IPv4,
    truncated, broadcast/multicast, or not between two mesh addresses).
    """
    if pkttype == PACKET_OUTGOING:
        direction = "out"
    elif pkttype == PACKET_HOST:
        direction = "in"
    else:
        return None
    if len(data) < 20 or data[0] >> 4 != 4:
        return None

    header_len = (data[0] & 0x0F) * 4
    total_len = struct.unpack("!H", data[2:4])[0]
    frag_offset = struct.unpack("!H", data[6:8])[0] & 0x1FFF
    proto_num = data[9]
    src = socket.inet_ntoa(data[12:16])
    dst = socket.inet_ntoa(data[16:20])
    if (ipaddress.ip_address(src) not in MESH_NET
            or ipaddress.ip_address(dst) not in MESH_NET):
        return None

    protocol = PROTOCOLS.get(proto_num, "OTHER")
    sport = dport = 0
    syn = rst = False
    transport = data[header_len:]
    # Ports exist only in the first fragment of a TCP/UDP packet.
    if protocol in ("TCP", "UDP") and frag_offset == 0 and len(transport) >= 8:
        sport, dport = struct.unpack("!HH", transport[:4])
        if protocol == "TCP" and len(transport) >= 14:
            flags = transport[13]
            syn = bool(flags & 0x02) and not flags & 0x10   # SYN without ACK
            rst = bool(flags & 0x04)

    return {"direction": direction, "src_ip": src, "dst_ip": dst,
            "protocol": protocol, "src_port": sport, "dst_port": dport,
            "length": total_len, "syn": syn, "rst": rst}


# ------------------------------------------------------------- flow grouping

class FlowTable:
    """Groups packets into flows for one aggregation window.

    A flow is identified by (direction, src, dst, protocol, src port,
    dst port). flush() turns the table into records and starts a new window.
    """

    def __init__(self):
        self._lock = threading.Lock()
        self._flows = {}

    def add(self, pkt: dict, now: float):
        key = (pkt["direction"], pkt["src_ip"], pkt["dst_ip"],
               pkt["protocol"], pkt["src_port"], pkt["dst_port"])
        with self._lock:
            flow = self._flows.get(key)
            if flow is None:
                flow = self._flows[key] = {"packets": 0, "bytes": 0, "first": now,
                                           "last": now, "syns": 0, "rsts": 0}
            flow["packets"] += 1
            flow["bytes"] += pkt["length"]
            flow["last"] = now
            flow["syns"] += pkt["syn"]
            flow["rsts"] += pkt["rst"]

    def flush(self) -> list:
        with self._lock:
            flows, self._flows = self._flows, {}
        records = []
        for (direction, src, dst, proto, sport, dport), f in flows.items():
            records.append({
                "direction": direction, "src_ip": src, "dst_ip": dst,
                "protocol": proto, "src_port": sport, "dst_port": dport,
                "packet_count": f["packets"], "byte_count": f["bytes"],
                "flow_duration": round(f["last"] - f["first"], 3),
                "connection_frequency": f["syns"],
                "status": "reset" if f["rsts"] else "ok",
            })
        return records


def open_capture_socket(interface: str) -> socket.socket:
    """Open a raw packet socket on the mesh interface.

    SOCK_DGRAM makes the kernel strip any link-layer header, so packets
    arrive as plain IP whether the interface is a TUN device such as
    tailscale0 (no Ethernet header) or an ordinary one.
    """
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(ETH_P_ALL))
    sock.bind((interface, 0))
    return sock


def sniff_forever(sock: socket.socket, table: FlowTable):
    """Capture loop (runs in a background thread)."""
    try:
        while True:
            data, addr = sock.recvfrom(65535)
            pkt = parse_ipv4(data, addr[2])
            if pkt:
                table.add(pkt, time.time())
    except Exception as error:
        # Never keep sending heartbeats while blind: stop the whole agent.
        print(f"Capture stopped: {error}", file=sys.stderr)
        os._exit(1)


# ------------------------------------------------- heartbeat (from Phase 1)

def read_tailscale_status() -> dict:
    """Return the output of 'tailscale status --json' as a dictionary."""
    result = subprocess.run(["tailscale", "status", "--json"],
                            capture_output=True, text=True, timeout=10, check=True)
    return json.loads(result.stdout)


def first_ip(ips) -> str:
    """Tailscale lists the IPv4 mesh address first."""
    return ips[0] if ips else ""


def build_heartbeat(status: dict) -> dict:
    me = status["Self"]
    peers = []
    for peer in (status.get("Peer") or {}).values():
        peers.append({"hostname": peer.get("HostName", ""),
                      "mesh_ip": first_ip(peer.get("TailscaleIPs")),
                      "online": bool(peer.get("Online", False))})
    return {"hostname": me["HostName"], "mesh_ip": first_ip(me.get("TailscaleIPs")),
            "os": me.get("OS", ""), "tailscale_version": status.get("Version", ""),
            "peers": peers, "lan_ips": lan_ips(me.get("Addrs"))}


def lan_ips(addrs) -> list:
    """This node's private lab-LAN addresses, from entries like "192.168.75.134:41641".
    Public addresses and mesh (100.64.0.0/10) addresses are left out."""
    result = []
    for addr in addrs or []:
        host = addr.rsplit(":", 1)[0].strip("[]")
        try:
            ip = ipaddress.ip_address(host)
        except ValueError:
            continue
        if ip.version == 4 and ip.is_private and ip not in MESH_NET and str(ip) not in result:
            result.append(str(ip))
    return result


# ----------------------------------------------------------------- main loop

def main():
    config_path = sys.argv[1] if len(sys.argv) > 1 else "config.yaml"
    with open(config_path) as f:
        config = yaml.safe_load(f)

    base = config["backend_url"].rstrip("/")
    headers = {"X-API-Key": config["api_key"]}
    hb_interval = config.get("heartbeat_interval_seconds", 10)
    tel_interval = config.get("telemetry_interval_seconds", 5)
    interface = config.get("interface", "tailscale0")

    # Open the socket here so a mistake (wrong interface, not root) stops the
    # agent immediately instead of failing silently in the background.
    try:
        sock = open_capture_socket(interface)
    except PermissionError:
        sys.exit("Cannot open raw socket: run the agent with sudo.")
    except OSError as error:
        sys.exit(f"Cannot capture on '{interface}': {error}. "
                 "Check the interface name in config.yaml (see: ls /sys/class/net).")

    table = FlowTable()
    threading.Thread(target=sniff_forever, args=(sock, table), daemon=True).start()
    print(f"Agent started. Capturing on {interface}; backend {base}")
    print(f"Heartbeat every {hb_interval}s, telemetry every {tel_interval}s")

    hostname = None
    next_hb = time.monotonic()
    next_flush = time.monotonic() + tel_interval
    while True:
        now = time.monotonic()
        stamp = time.strftime("%H:%M:%S")

        if now >= next_hb:
            next_hb = now + hb_interval
            try:
                heartbeat = build_heartbeat(read_tailscale_status())
                hostname = heartbeat["hostname"]
                r = requests.post(base + "/api/heartbeat", json=heartbeat,
                                  headers=headers, timeout=5)
                print(f"{stamp} heartbeat {hostname} -> HTTP {r.status_code}")
            except Exception as error:
                print(f"{stamp} heartbeat failed: {error}")

        if now >= next_flush:
            next_flush = now + tel_interval
            records = table.flush()
            if records and hostname:
                # If the backend is unreachable this batch is dropped (the
                # prototype has no retry buffer).
                try:
                    r = requests.post(base + "/api/telemetry",
                                      json={"hostname": hostname, "records": records},
                                      headers=headers, timeout=5)
                    print(f"{stamp} telemetry {len(records)} flows -> HTTP {r.status_code}")
                except Exception as error:
                    print(f"{stamp} telemetry failed ({len(records)} flows dropped): {error}")
        time.sleep(0.5)


if __name__ == "__main__":
    main()
