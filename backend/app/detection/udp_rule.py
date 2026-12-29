"""Rule: abnormal UDP traffic volume (FR09).

For one source IP, add up the UDP packets it sent during the rolling window,
divide by the window length to get packets per second, and compare that rate
with the configured threshold.
"""
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import config, models

ALERT_TYPE = "ABNORMAL_UDP_TRAFFIC"


@dataclass
class Finding:
    """Something the rule detected, before it is stored as an alert."""
    alert_type: str
    node_id: int | None          # node the alert is about (None: no registered node)
    source_node_id: int | None   # None if the source is not a registered node
    source_ip: str               # address that caused it
    observed_value: float        # packets per second, or attempts in the window
    severity: str
    description: str


def severity_for(ratio: float) -> str:
    """FR14: map 'times over the threshold' to a severity level."""
    for minimum, severity in config.SEVERITY_BY_RATIO:
        if ratio >= minimum:
            return severity
    return "low"


def check_udp_rate(db: Session, source_ip: str, now: datetime) -> Finding | None:
    window = config.DETECTION_WINDOW_SECONDS
    since = now - timedelta(seconds=window - config.WINDOW_EDGE_TOLERANCE_SECONDS)
    rows = db.execute(
        select(models.Telemetry.source_node_id, models.Telemetry.destination_node_id,
               models.Telemetry.destination_ip, models.Telemetry.packet_count,
               models.Telemetry.byte_count)
        .where(models.Telemetry.protocol == "UDP",
               models.Telemetry.source_ip == source_ip,
               models.Telemetry.timestamp > since,
               models.Telemetry.timestamp <= now)
    ).all()
    packets = sum(r.packet_count for r in rows)
    rate = packets / window
    threshold = config.UDP_RATE_THRESHOLD_PPS
    if rate <= threshold:
        return None

    # Who is the alert about? The sender if it is a registered node.
    # Otherwise (an unknown IP) the registered node that received the most.
    source_node_id = next((r.source_node_id for r in rows if r.source_node_id), None)
    per_destination: dict[str, int] = {}
    per_destination_node: dict[int, int] = {}
    for r in rows:
        per_destination[r.destination_ip] = per_destination.get(r.destination_ip, 0) + r.packet_count
        if r.destination_node_id:
            per_destination_node[r.destination_node_id] = (
                per_destination_node.get(r.destination_node_id, 0) + r.packet_count)
    node_id = source_node_id or max(per_destination_node, key=per_destination_node.get, default=None)
    if node_id is None:
        return None   # nothing registered to attach the alert to

    ratio = rate / threshold
    names = {n.vpn_ip: n.node_name for n in db.scalars(select(models.Node))}
    sender = names.get(source_ip, "unregistered IP")
    targets = ", ".join(f"{names.get(ip, 'unregistered')} ({ip})"
                        for ip in sorted(per_destination, key=per_destination.get, reverse=True))
    description = (
        f"UDP rate {rate:.0f} packets/s from {sender} ({source_ip}) over the last "
        f"{window} s exceeded the threshold of {threshold:.0f} packets/s "
        f"({ratio:.1f}x). Packets: {packets}, bytes: {sum(r.byte_count for r in rows)}. "
        f"Destinations: {targets}.")
    return Finding(ALERT_TYPE, node_id, source_node_id, source_ip, round(rate, 1),
                   severity_for(ratio), description)
