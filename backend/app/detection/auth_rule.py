"""Rule: repeated registration attempts (FR10).

Headscale does not log whether a join was refused, only that a registration
request arrived and from which LAN address. A refused client retries many
times, so: count one address's registration requests in the rolling window
and alert when the count reaches the threshold.
"""
from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import config, models
from .udp_rule import Finding, severity_for

ALERT_TYPE = "REPEATED_REGISTRATION_ATTEMPTS"


def node_for_lan_ip(db: Session, ip: str):
    """The registered node whose agent reported this LAN address, if any."""
    for node in db.scalars(select(models.Node)):
        if ip in (node.lan_ips or []):
            return node
    return None


def check_registration_attempts(db: Session, source_ip: str, now: datetime) -> Finding | None:
    window = config.AUTH_WINDOW_SECONDS
    threshold = config.AUTH_ATTEMPT_THRESHOLD
    count = db.scalar(
        select(func.count(models.AuthEvent.auth_event_id))
        .where(models.AuthEvent.source_ip == source_ip,
               models.AuthEvent.event_type == "registration_request",
               models.AuthEvent.timestamp > now - timedelta(seconds=window),
               models.AuthEvent.timestamp <= now))
    if count < threshold:
        return None

    node = node_for_lan_ip(db, source_ip)
    who = f"{node.node_name} ({source_ip})" if node else f"unregistered machine {source_ip}"
    ratio = count / threshold
    description = (
        f"{count} registration (join) requests from {who} to the Headscale control server "
        f"in the last {window} s, at or above the threshold of {threshold} "
        f"({ratio:.1f}x). A normal reconnection makes about 1. Repeated requests usually "
        f"mean the client's key is being refused (invalid, expired or unauthorised).")
    return Finding(ALERT_TYPE, node.node_id if node else None, node.node_id if node else None,
                   source_ip, float(count), severity_for(ratio), description)
