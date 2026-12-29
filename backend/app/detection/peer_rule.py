"""Rules: abnormal peer behaviour (FR11, Stage 8).

Both rules look at what ONE source did during the rolling peer window:

  UNUSUAL_PEER_FANOUT        - how many DIFFERENT mesh peers it sent traffic to
                               (a node suddenly talking to many peers, e.g. a
                               sweep looking for other machines).
  HIGH_CONNECTION_FREQUENCY  - how many new TCP connection attempts it made
                               (SYN without ACK, counted by the agents in
                               telemetry.connection_frequency).

Thresholds over a fixed window, like the other rules; no learning.
"""
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import config, models
from .udp_rule import Finding, severity_for

FANOUT_ALERT_TYPE = "UNUSUAL_PEER_FANOUT"
CONNECTION_ALERT_TYPE = "HIGH_CONNECTION_FREQUENCY"

# Tailscale's own service address (MagicDNS) is inside the mesh range but is
# not a peer, so traffic to it is never counted.
TAILSCALE_SERVICE_IP = "100.100.100.100"


def _window_rows(db: Session, source_ip: str, now: datetime):
    window = config.PEER_WINDOW_SECONDS
    since = now - timedelta(seconds=window - config.WINDOW_EDGE_TOLERANCE_SECONDS)
    return db.execute(
        select(models.Telemetry.source_node_id, models.Telemetry.destination_ip,
               models.Telemetry.protocol, models.Telemetry.destination_port,
               models.Telemetry.packet_count, models.Telemetry.connection_frequency)
        .where(models.Telemetry.source_ip == source_ip,
               models.Telemetry.destination_ip != source_ip,
               models.Telemetry.destination_ip != TAILSCALE_SERVICE_IP,
               models.Telemetry.timestamp > since,
               models.Telemetry.timestamp <= now)
    ).all()


def _names(db: Session) -> dict:
    return {n.vpn_ip: n.node_name for n in db.scalars(select(models.Node))}


def _label(names: dict, ip: str) -> str:
    return f"{names.get(ip, 'unregistered')} ({ip})"


def check_peer_fanout(db: Session, source_ip: str, now: datetime) -> Finding | None:
    rows = _window_rows(db, source_ip, now)
    peers: dict[str, int] = {}
    for r in rows:
        peers[r.destination_ip] = peers.get(r.destination_ip, 0) + r.packet_count
    threshold = config.PEER_FANOUT_THRESHOLD
    if len(peers) < threshold:
        return None

    names = _names(db)
    source_node_id = next((r.source_node_id for r in rows if r.source_node_id), None)
    ratio = len(peers) / threshold
    listed = ", ".join(f"{_label(names, ip)}: {peers[ip]} packets" for ip in sorted(peers))
    description = (
        f"{names.get(source_ip, 'Unregistered IP')} ({source_ip}) sent traffic to "
        f"{len(peers)} different mesh peers in the last {config.PEER_WINDOW_SECONDS} s, "
        f"at or above the threshold of {threshold} ({ratio:.1f}x). "
        f"Peers: {listed}. A node contacting many peers at once can mean it is "
        f"looking for other machines in the mesh.")
    return Finding(FANOUT_ALERT_TYPE, source_node_id, source_node_id, source_ip,
                   float(len(peers)), severity_for(ratio), description)


def check_connection_frequency(db: Session, source_ip: str, now: datetime) -> Finding | None:
    rows = [r for r in _window_rows(db, source_ip, now) if r.protocol == "TCP"]
    attempts = sum(r.connection_frequency for r in rows)
    threshold = config.CONNECTION_ATTEMPT_THRESHOLD
    if attempts < threshold:
        return None

    names = _names(db)
    source_node_id = next((r.source_node_id for r in rows if r.source_node_id), None)
    per_target: dict[tuple, int] = {}
    for r in rows:
        if r.connection_frequency:
            key = (r.destination_ip, r.destination_port)
            per_target[key] = per_target.get(key, 0) + r.connection_frequency
    ratio = attempts / threshold
    listed = ", ".join(f"{_label(names, ip)} port {port}: {count}"
                       for (ip, port), count in sorted(per_target.items(),
                                                       key=lambda item: -item[1]))
    description = (
        f"{attempts} new TCP connection attempts from {names.get(source_ip, 'unregistered IP')} "
        f"({source_ip}) in the last {config.PEER_WINDOW_SECONDS} s, at or above the "
        f"threshold of {threshold} ({ratio:.1f}x). Targets: {listed}. A normal login or "
        f"file copy makes 1-2; many repeated attempts can mean scanning or a misbehaving peer.")
    return Finding(CONNECTION_ALERT_TYPE, source_node_id, source_node_id, source_ip,
                   float(attempts), severity_for(ratio), description)


def peer_activity(db: Session, now: datetime, seconds: int) -> list[dict]:
    """Per source: distinct peers and connection attempts in the last `seconds`
    (shown on the Network Activity page, so normal behaviour can be seen)."""
    since = now - timedelta(seconds=seconds)
    rows = db.execute(
        select(models.Telemetry.source_ip, models.Telemetry.destination_ip,
               models.Telemetry.protocol, models.Telemetry.connection_frequency)
        .where(models.Telemetry.timestamp > since, models.Telemetry.timestamp <= now,
               models.Telemetry.destination_ip != models.Telemetry.source_ip,
               models.Telemetry.destination_ip != TAILSCALE_SERVICE_IP)
    ).all()
    names = _names(db)
    result: dict[str, dict] = {}
    for r in rows:
        entry = result.setdefault(r.source_ip, {"peers": set(), "attempts": 0})
        entry["peers"].add(r.destination_ip)
        if r.protocol == "TCP":
            entry["attempts"] += r.connection_frequency
    out = [{"source_ip": ip, "node_name": names.get(ip),
            "distinct_peers": len(e["peers"]),
            "peers": [{"ip": p, "node_name": names.get(p)} for p in sorted(e["peers"])],
            "connection_attempts": e["attempts"]}
           for ip, e in result.items()]
    return sorted(out, key=lambda e: (-e["distinct_peers"], -e["connection_attempts"], e["source_ip"]))
