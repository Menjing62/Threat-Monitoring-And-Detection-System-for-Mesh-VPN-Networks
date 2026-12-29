"""Database tables: Node, Telemetry, Alert, ThreatSimulation.

Column names follow the FYP database design. Columns marked "EXTRA" are
not in that design; each is kept for a reason given next to it.
All timestamps are UTC.
"""
from datetime import datetime, timezone

from sqlalchemy import (JSON, CheckConstraint, DateTime, Float, ForeignKey,
                        Integer, String, Text)
from sqlalchemy.orm import Mapped, mapped_column

from .database import Base

# Allowed values. The database itself rejects anything else (CHECK constraints).
NODE_STATUSES = ("online", "offline")
PROTOCOLS = ("TCP", "UDP", "ICMP", "OTHER")
SEVERITIES = ("low", "medium", "high", "critical")
ALERT_STATUSES = ("open", "acknowledged", "resolved")
SIMULATION_STATUSES = ("pending", "running", "completed", "failed", "rejected")


def utcnow() -> datetime:
    """Current time in UTC, stored without timezone info (all times are UTC)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _one_of(column: str, values: tuple) -> str:
    """Build the text of a CHECK constraint: column IN ('a', 'b', ...)."""
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


class Node(Base):
    """A mesh VPN node that runs a collector agent."""
    __tablename__ = "nodes"
    __table_args__ = (CheckConstraint(_one_of("status", NODE_STATUSES), name="ck_node_status"),)

    node_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    node_name: Mapped[str] = mapped_column(String(100), unique=True, index=True)
    vpn_ip: Mapped[str] = mapped_column(String(45), index=True)
    status: Mapped[str] = mapped_column(String(10), default="offline")
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    # EXTRA (kept so the working Node Details view still shows them):
    os: Mapped[str] = mapped_column(String(50), default="")
    tailscale_version: Mapped[str] = mapped_column(String(100), default="")
    # Peers as reported by "tailscale status --json":
    # [{"hostname": "node-b", "mesh_ip": "100.64.0.2", "online": true}, ...]
    peers: Mapped[list] = mapped_column(JSON, default=list)
    # EXTRA (Stage 6): the node's lab-LAN addresses, reported by its agent, so a
    # registration attempt seen by Headscale (which logs only the LAN IP) can be
    # attributed to a node.
    lan_ips: Mapped[list] = mapped_column(JSON, default=list)


class Telemetry(Base):
    """One flow record: traffic between two mesh IPs during one aggregation
    window (default 5 seconds), as measured by a collector agent."""
    __tablename__ = "telemetry"
    __table_args__ = (CheckConstraint(_one_of("protocol", PROTOCOLS), name="ck_telemetry_protocol"),)

    telemetry_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # NULL when the IP does not belong to a registered node.
    source_node_id: Mapped[int | None] = mapped_column(
        ForeignKey("nodes.node_id"), nullable=True, index=True)
    destination_node_id: Mapped[int | None] = mapped_column(
        ForeignKey("nodes.node_id"), nullable=True, index=True)
    protocol: Mapped[str] = mapped_column(String(10), index=True)
    source_port: Mapped[int] = mapped_column(Integer, default=0)
    destination_port: Mapped[int] = mapped_column(Integer, default=0)
    packet_count: Mapped[int] = mapped_column(Integer)
    byte_count: Mapped[int] = mapped_column(Integer)
    flow_duration: Mapped[float] = mapped_column(Float, default=0.0)  # seconds
    # New TCP connection attempts (SYN without ACK) in the window; 0 for UDP/ICMP.
    connection_frequency: Mapped[int] = mapped_column(Integer, default=0)
    # Time the backend received the record. The backend clock is used (not the
    # agent's) so VM clock drift cannot distort rolling-window detection.
    timestamp: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    # EXTRA: the raw IPs, so traffic from/to an IP that is not a registered
    # node (a possible rogue peer, FR11) is not lost when the node id is NULL.
    source_ip: Mapped[str] = mapped_column(String(45), default="")
    destination_ip: Mapped[str] = mapped_column(String(45), default="")


class ThreatSimulation(Base):
    """One run of a laboratory threat simulation (FR19, FR22)."""
    __tablename__ = "threat_simulations"
    __table_args__ = (CheckConstraint(_one_of("status", SIMULATION_STATUSES),
                                      name="ck_simulation_status"),)

    simulation_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    simulation_type: Mapped[str] = mapped_column(String(50))      # e.g. "udp_burst"
    source_node_id: Mapped[int] = mapped_column(ForeignKey("nodes.node_id"), index=True)
    # NULL for a failed-authentication run: its target is the control server.
    target_node_id: Mapped[int | None] = mapped_column(
        ForeignKey("nodes.node_id"), nullable=True, index=True)
    start_time: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    end_time: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)  # NULL while running
    expected_event: Mapped[str] = mapped_column(String(100))      # alert_type the run should trigger
    status: Mapped[str] = mapped_column(String(20), default="running")
    # EXTRA (Stage 5): what was requested on the dashboard and what happened.
    rate_pps: Mapped[int] = mapped_column(Integer, default=0)
    duration_seconds: Mapped[int] = mapped_column(Integer, default=0)
    attempts: Mapped[int] = mapped_column(Integer, default=0)       # failed_auth only
    requested_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    packets_sent: Mapped[int | None] = mapped_column(Integer, nullable=True)
    result_message: Mapped[str] = mapped_column(Text, default="")   # FR22 result


class Alert(Base):
    """A detected suspicious event (FR13-FR18)."""
    __tablename__ = "alerts"
    __table_args__ = (
        CheckConstraint(_one_of("severity", SEVERITIES), name="ck_alert_severity"),
        CheckConstraint(_one_of("status", ALERT_STATUSES), name="ck_alert_status"),
    )

    alert_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    # NULL when the source is not a registered node (e.g. a machine that
    # failed to join the mesh); source_ip then identifies it.
    node_id: Mapped[int | None] = mapped_column(ForeignKey("nodes.node_id"), nullable=True, index=True)
    # Set only when the alert was caused by a laboratory simulation.
    simulation_id: Mapped[int | None] = mapped_column(
        ForeignKey("threat_simulations.simulation_id"), nullable=True, index=True)
    alert_type: Mapped[str] = mapped_column(String(50), index=True)   # e.g. "ABNORMAL_UDP_TRAFFIC"
    severity: Mapped[str] = mapped_column(String(10), index=True)
    observed_value: Mapped[float] = mapped_column(Float)              # e.g. packets per second
    description: Mapped[str] = mapped_column(Text, default="")
    status: Mapped[str] = mapped_column(String(20), default="open")
    detected_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    # EXTRA (Stage 6): the address that caused the alert (mesh IP or lab-LAN IP).
    source_ip: Mapped[str] = mapped_column(String(45), default="", index=True)


class AuthEvent(Base):
    """EXTRA entity (Stage 6, FR10): one registration request seen in the
    Headscale log. Headscale logs the request and the client's LAN address,
    but not whether the key was accepted, so each row is an attempt."""
    __tablename__ = "auth_events"

    auth_event_id: Mapped[int] = mapped_column(Integer, primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime, default=utcnow, index=True)
    source_ip: Mapped[str] = mapped_column(String(45), index=True)   # client's LAN address
    node_id: Mapped[int | None] = mapped_column(ForeignKey("nodes.node_id"), nullable=True)
    event_type: Mapped[str] = mapped_column(String(40), default="registration_request")
    http_status: Mapped[int] = mapped_column(Integer, default=0)
