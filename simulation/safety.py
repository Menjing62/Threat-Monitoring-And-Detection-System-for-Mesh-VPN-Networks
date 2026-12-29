"""Safety checks for LABORATORY simulations (FR19, FR20).

Every check either returns normally or raises SafetyError with the reason.
simulate.py runs all of them BEFORE any packet is sent, and refuses to run
if one fails. These are pure functions so they can be unit tested.
"""
import ipaddress
import re

MESH_NET = ipaddress.ip_network("100.64.0.0/10")         # Tailscale/Headscale range
TAILSCALE_SERVICE_IP = ipaddress.ip_address("100.100.100.100")  # Tailscale's own DNS
MAX_RATE_PPS = 2000          # hard upper limit, packets per second
MAX_DURATION_SECONDS = 30    # hard upper limit
PAYLOAD_SIZE = 100           # bytes per packet (fixed)
TARGET_PORT = 9999           # fixed UDP destination port
MARKER = b"LAB SIMULATION - FYP mesh VPN threat monitor - authorised testbed only - "


class SafetyError(Exception):
    """A safety rule was broken; the simulation must not run."""


def check_mesh_ip(ip: str) -> str:
    """The address must be an IPv4 address inside the lab mesh."""
    try:
        address = ipaddress.ip_address(str(ip).strip())
    except ValueError:
        raise SafetyError(f"{ip!r} is not an IP address") from None
    if address.version != 4 or address not in MESH_NET:
        raise SafetyError(f"{address} is outside the lab mesh range {MESH_NET}")
    if address == TAILSCALE_SERVICE_IP:
        raise SafetyError(f"{address} is Tailscale's internal service address, not a lab node")
    return str(address)


def load_allowlist(data) -> dict:
    """Read allowed_targets.yaml: {"targets": {"node-b": "100.64.0.2", ...}}."""
    targets = (data or {}).get("targets") or {}
    if not targets:
        raise SafetyError("allowed_targets.yaml lists no targets")
    return {str(name): check_mesh_ip(ip) for name, ip in targets.items()}


def resolve_target(name: str, allowlist: dict) -> str:
    """Only node NAMES from the allowlist are accepted, never typed-in IPs."""
    if name not in allowlist:
        raise SafetyError(f"'{name}' is not in allowed_targets.yaml "
                          f"(allowed: {', '.join(sorted(allowlist))})")
    return allowlist[name]


def check_limits(rate: int, duration: int) -> None:
    if not 1 <= rate <= MAX_RATE_PPS:
        raise SafetyError(f"rate must be 1-{MAX_RATE_PPS} packets/s (got {rate})")
    if not 1 <= duration <= MAX_DURATION_SECONDS:
        raise SafetyError(f"duration must be 1-{MAX_DURATION_SECONDS} s (got {duration})")


def check_not_self(target_ip: str, own_ips) -> None:
    if target_ip in own_ips:
        raise SafetyError("the target is this node itself")


def check_registered_online(nodes: list, name: str, ip: str) -> None:
    """The backend must know the target, with the same IP, and see it online."""
    node = next((n for n in nodes if n.get("hostname") == name), None)
    if node is None:
        raise SafetyError(f"'{name}' is not registered with the monitoring backend")
    if node.get("mesh_ip") != ip:
        raise SafetyError(f"allowlist says {name} is {ip}, backend says {node.get('mesh_ip')}")
    if node.get("status") != "online":
        raise SafetyError(f"'{name}' is {node.get('status')} according to the backend")


_DIRECT = re.compile(r"via (\d{1,3}(?:\.\d{1,3}){3}):\d+")


def check_direct_path(ping_output: str) -> str:
    """Read `tailscale ping` output. The path must be direct to a PRIVATE
    (lab LAN) address, never through a relay server. Returns that address."""
    if "DERP" in ping_output:
        raise SafetyError("the path to the target goes through a relay server, not direct")
    match = _DIRECT.search(ping_output)
    if not match:
        raise SafetyError("could not confirm a direct path (no 'pong ... via <ip>:<port>')")
    endpoint = ipaddress.ip_address(match.group(1))
    if not endpoint.is_private:
        raise SafetyError(f"direct path uses public address {endpoint}, not the lab LAN")
    return str(endpoint)


def is_direct_now(status: dict, target_ip: str) -> bool:
    """During a run: does `tailscale status --json` still show a direct path?"""
    for peer in (status.get("Peer") or {}).values():
        if target_ip in (peer.get("TailscaleIPs") or []):
            current = peer.get("CurAddr") or ""
            if not current:
                return False
            host = current.rsplit(":", 1)[0].strip("[]")
            try:
                return ipaddress.ip_address(host).is_private
            except ValueError:
                return False
    return False


def make_payload() -> bytes:
    """Fixed-size packet content, clearly labelled as a lab simulation."""
    return (MARKER * (PAYLOAD_SIZE // len(MARKER) + 1))[:PAYLOAD_SIZE]


# ---------------------------------------- peer behaviour (FR11, Stage 8)

MAX_CONNECTION_RATE = 10     # TCP connection attempts per second (connection_flood)


def check_connection_limits(rate: int, duration: int) -> None:
    if not 1 <= rate <= MAX_CONNECTION_RATE:
        raise SafetyError(f"rate must be 1-{MAX_CONNECTION_RATE} connection attempts/s (got {rate})")
    if not 1 <= duration <= MAX_DURATION_SECONDS:
        raise SafetyError(f"duration must be 1-{MAX_DURATION_SECONDS} s (got {duration})")


def sweep_targets(peers: int, allowlist: dict) -> list:
    """peer_sweep contacts the first `peers` names of THIS node's allowlist
    (sorted), never names or addresses sent by the backend."""
    names = sorted(allowlist)
    if not 1 <= peers <= len(names):
        raise SafetyError(f"peers must be 1-{len(names)} (the allowlist has {len(names)}; got {peers})")
    return names[:peers]


# ------------------------------------------ failed authentication (FR21)

MAX_AUTH_ATTEMPTS = 3          # join attempts per run
MAX_AUTH_TIMEOUT_SECONDS = 20  # time limit of each attempt
INVALID_LAB_KEY = "lab-simulation-invalid-key"   # never a real key


def check_auth_limits(attempts: int, timeout: int) -> None:
    if not 1 <= attempts <= MAX_AUTH_ATTEMPTS:
        raise SafetyError(f"attempts must be 1-{MAX_AUTH_ATTEMPTS} (got {attempts})")
    if not 5 <= timeout <= MAX_AUTH_TIMEOUT_SECONDS:
        raise SafetyError(f"timeout must be 5-{MAX_AUTH_TIMEOUT_SECONDS} s (got {timeout})")


def check_login_server(login_server: str, backend_url: str) -> str:
    """The join attempts may only go to the lab's own Headscale, which runs on
    the monitor: a private LAN IP address, the same host as the backend."""
    from urllib.parse import urlparse
    url, backend = urlparse(str(login_server or "")), urlparse(str(backend_url or ""))
    if url.scheme not in ("http", "https") or not url.hostname:
        raise SafetyError(f"login_server {login_server!r} is not an http(s) URL")
    try:
        host = ipaddress.ip_address(url.hostname)
    except ValueError:
        raise SafetyError("login_server must use the monitor's IP address, not a name") from None
    if host.version != 4 or not host.is_private or host in MESH_NET:
        raise SafetyError(f"login_server {host} is not a private lab-LAN address")
    if url.hostname != backend.hostname:
        raise SafetyError(f"login_server {host} is not the monitor ({backend.hostname})")
    return f"{url.scheme}://{url.hostname}:{url.port or (443 if url.scheme == 'https' else 80)}"
