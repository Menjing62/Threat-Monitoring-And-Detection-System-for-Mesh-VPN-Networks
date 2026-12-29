"""Simulator safety checks (FR19, FR20). Nothing here sends traffic."""
import pytest

import safety
from safety import SafetyError

ALLOW = {"targets": {"node-a": "100.64.0.1", "node-b": "100.64.0.2"}}
NODES = [{"hostname": "node-b", "mesh_ip": "100.64.0.2", "status": "online"},
         {"hostname": "node-c", "mesh_ip": "100.64.0.3", "status": "offline"}]


@pytest.mark.parametrize("ip", ["100.64.0.2", "100.127.255.254"])
def test_mesh_ips_accepted(ip):
    assert safety.check_mesh_ip(ip) == ip


@pytest.mark.parametrize("ip", [
    "8.8.8.8",            # public internet
    "1.1.1.1",
    "192.168.75.136",     # lab LAN, but not a mesh address
    "10.0.0.5",
    "127.0.0.1",
    "100.128.0.1",        # just outside 100.64.0.0/10
    "100.100.100.100",    # Tailscale's own service address
    "fd7a:115c:a1e0::2",  # IPv6 not allowed
    "node-b.example.com",
    "",
])
def test_non_lab_addresses_rejected(ip):
    with pytest.raises(SafetyError):
        safety.check_mesh_ip(ip)


def test_allowlist_loaded_and_validated():
    assert safety.load_allowlist(ALLOW) == {"node-a": "100.64.0.1", "node-b": "100.64.0.2"}
    with pytest.raises(SafetyError):
        safety.load_allowlist({"targets": {"google": "8.8.8.8"}})
    with pytest.raises(SafetyError):
        safety.load_allowlist({})


def test_only_allowlisted_names():
    allow = safety.load_allowlist(ALLOW)
    assert safety.resolve_target("node-b", allow) == "100.64.0.2"
    for bad in ("node-c", "100.64.0.2", "8.8.8.8"):
        with pytest.raises(SafetyError):
            safety.resolve_target(bad, allow)


@pytest.mark.parametrize("rate, duration", [(1, 1), (2000, 30), (1000, 15)])
def test_limits_ok(rate, duration):
    safety.check_limits(rate, duration)


@pytest.mark.parametrize("rate, duration", [(0, 10), (2001, 10), (100, 0), (100, 31), (-5, 10)])
def test_limits_rejected(rate, duration):
    with pytest.raises(SafetyError):
        safety.check_limits(rate, duration)


def test_not_self():
    safety.check_not_self("100.64.0.2", ["100.64.0.4"])
    with pytest.raises(SafetyError):
        safety.check_not_self("100.64.0.4", ["100.64.0.4", "fd7a::4"])


def test_registered_online():
    safety.check_registered_online(NODES, "node-b", "100.64.0.2")
    with pytest.raises(SafetyError, match="not registered"):
        safety.check_registered_online(NODES, "node-a", "100.64.0.1")
    with pytest.raises(SafetyError, match="offline"):
        safety.check_registered_online(NODES, "node-c", "100.64.0.3")
    with pytest.raises(SafetyError, match="backend says"):
        safety.check_registered_online(NODES, "node-b", "100.64.0.9")


def test_direct_path():
    out = "pong from node-b (100.64.0.2) via 192.168.75.136:41641 in 1ms\n"
    assert safety.check_direct_path(out) == "192.168.75.136"


@pytest.mark.parametrize("out", [
    "pong from node-b (100.64.0.2) via DERP(sin) in 40ms",
    "pong from node-b (100.64.0.2) via DERP(lab) in 4ms\npong ... via 192.168.75.136:41641 in 1ms",
    "pong from node-b (100.64.0.2) via 161.142.145.142:41641 in 9ms",   # public endpoint
    "ping \"100.64.0.2\" timed out",
    "",
])
def test_not_direct_rejected(out):
    with pytest.raises(SafetyError):
        safety.check_direct_path(out)


def peer_status(cur_addr):
    return {"Peer": {"k": {"TailscaleIPs": ["100.64.0.2"], "CurAddr": cur_addr}}}


def test_is_direct_now():
    assert safety.is_direct_now(peer_status("192.168.75.136:41641"), "100.64.0.2")
    assert not safety.is_direct_now(peer_status(""), "100.64.0.2")                     # relayed
    assert not safety.is_direct_now(peer_status("161.142.145.142:41641"), "100.64.0.2")  # public
    assert not safety.is_direct_now(peer_status("192.168.75.136:41641"), "100.64.0.3")   # unknown peer


def test_payload_is_labelled_and_fixed_size():
    payload = safety.make_payload()
    assert len(payload) == safety.PAYLOAD_SIZE and payload.startswith(b"LAB SIMULATION")


# ---------------------------------------------- failed authentication (FR21)

def test_auth_limits():
    safety.check_auth_limits(1, 5)
    safety.check_auth_limits(3, 20)
    for attempts, timeout in ((0, 10), (4, 10), (1, 4), (1, 21)):
        with pytest.raises(safety.SafetyError):
            safety.check_auth_limits(attempts, timeout)


def test_login_server_must_be_the_monitor():
    backend = "http://192.168.75.132:8000"
    assert safety.check_login_server("http://192.168.75.132:8080", backend) == "http://192.168.75.132:8080"
    for bad in ("http://192.168.75.99:8080",          # not the monitor
                "https://controlplane.tailscale.com",  # a name / public service
                "http://8.8.8.8:8080",                 # public address
                "http://100.64.0.2:8080",              # a mesh address
                "ftp://192.168.75.132", "", None):
        with pytest.raises(safety.SafetyError):
            safety.check_login_server(bad, backend)


def test_invalid_key_is_not_a_real_key_format():
    assert not safety.INVALID_LAB_KEY.startswith(("hskey-", "tskey-"))
