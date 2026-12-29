"""Detection engine: runs the rules on new telemetry and stores alerts.

Called by the telemetry endpoint right after each batch is stored (FR08).
"""
from datetime import datetime, timedelta

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from .. import config, models
from . import auth_rule, peer_rule, udp_rule

# FR12: every alert type belongs to a category shown on the dashboard.
CATEGORIES = {
    udp_rule.ALERT_TYPE: "Traffic volume anomaly",
    auth_rule.ALERT_TYPE: "Authentication anomaly",
    peer_rule.FANOUT_ALERT_TYPE: "Peer behaviour anomaly",
    peer_rule.CONNECTION_ALERT_TYPE: "Peer behaviour anomaly",
}

# Which kind of lab simulation is expected to cause which alert type.
SIMULATION_TYPE_FOR = {
    udp_rule.ALERT_TYPE: "udp_burst",
    auth_rule.ALERT_TYPE: "failed_auth",
    peer_rule.FANOUT_ALERT_TYPE: "peer_sweep",
    peer_rule.CONNECTION_ALERT_TYPE: "connection_flood",
}

# Rules run on every telemetry batch, for every source IP in it (FR08).
TELEMETRY_RULES = (udp_rule.check_udp_rate,
                   peer_rule.check_peer_fanout,
                   peer_rule.check_connection_frequency)


def evidence_window(alert_type: str) -> int:
    """How long a rule keeps "seeing" a run after it ended: its rolling window.
    An alert raised within this time after a run is still linked to that run."""
    if alert_type == auth_rule.ALERT_TYPE:
        return max(config.DETECTION_WINDOW_SECONDS, config.AUTH_WINDOW_SECONDS)
    if alert_type in (peer_rule.FANOUT_ALERT_TYPE, peer_rule.CONNECTION_ALERT_TYPE):
        return max(config.DETECTION_WINDOW_SECONDS, config.PEER_WINDOW_SECONDS)
    return config.DETECTION_WINDOW_SECONDS


def category_of(alert_type: str) -> str:
    return CATEGORIES.get(alert_type, "Other")


def find_simulation(db: Session, finding: udp_rule.Finding, now: datetime):
    """Link the alert to the lab simulation that caused it: one of the matching
    type that is running or ended within that rule's window, from the same
    source node. A failed-authentication run whose source address could not
    be matched to a node is still linked (only one run happens at a time)."""
    simulation_type = SIMULATION_TYPE_FOR.get(finding.alert_type)
    if simulation_type is None:
        return None
    if finding.source_node_id is None and simulation_type != "failed_auth":
        return None
    window = evidence_window(finding.alert_type)
    query = (select(models.ThreatSimulation)
             .where(models.ThreatSimulation.simulation_type == simulation_type,
                    models.ThreatSimulation.status.in_(("running", "completed", "failed")),
                    models.ThreatSimulation.start_time <= now,
                    or_(models.ThreatSimulation.end_time.is_(None),
                        models.ThreatSimulation.end_time >= now - timedelta(seconds=window)))
             .order_by(models.ThreatSimulation.start_time.desc()))
    if finding.source_node_id is not None:
        query = query.where(models.ThreatSimulation.source_node_id == finding.source_node_id)
    return db.scalar(query)


def record_alert(db: Session, finding: udp_rule.Finding, now: datetime) -> str:
    """Store a finding as an alert (FR13, FR15).
    Returns "created", "updated" or "unchanged".

    Cooldown: if the same node already has an alert of the same type from
    the last ALERT_COOLDOWN_SECONDS, no new alert is made. If the new rate is
    higher, that alert is updated to the new peak value and severity.
    The cooldown only applies within the same context: a new laboratory
    simulation run always gets its own alert, so every run can be checked.
    """
    simulation = find_simulation(db, finding, now)
    simulation_id = simulation.simulation_id if simulation else None
    same_source = (models.Alert.node_id == finding.node_id if finding.node_id is not None
                   else models.Alert.source_ip == finding.source_ip)
    recent = db.scalar(
        select(models.Alert)
        .where(same_source,
               models.Alert.alert_type == finding.alert_type,
               models.Alert.detected_at >= now - timedelta(seconds=config.ALERT_COOLDOWN_SECONDS))
        .order_by(models.Alert.detected_at.desc()))
    if recent is not None and recent.simulation_id == simulation_id:
        if finding.observed_value > recent.observed_value:
            recent.observed_value = finding.observed_value
            recent.severity = finding.severity
            recent.description = finding.description
            return "updated"
        return "unchanged"

    db.add(models.Alert(
        node_id=finding.node_id,
        simulation_id=simulation_id,
        alert_type=finding.alert_type,
        severity=finding.severity,
        observed_value=finding.observed_value,
        description=finding.description,
        status="open",
        detected_at=now,
        source_ip=finding.source_ip,
    ))
    return "created"


def run_detection(db: Session, source_ips, now: datetime | None = None) -> dict:
    """Check every source IP that appeared in the new telemetry."""
    now = now or models.utcnow()
    counts = {"created": 0, "updated": 0, "unchanged": 0}
    for ip in sorted(set(source_ips)):
        for rule in TELEMETRY_RULES:
            finding = rule(db, ip, now)
            if finding:
                counts[record_alert(db, finding, now)] += 1
    db.commit()
    return counts


def run_auth_detection(db: Session, source_ips, now: datetime | None = None) -> dict:
    """Check every address that just made registration requests (FR10)."""
    now = now or models.utcnow()
    counts = {"created": 0, "updated": 0, "unchanged": 0}
    for ip in sorted(set(source_ips)):
        finding = auth_rule.check_registration_attempts(db, ip, now)
        if finding:
            counts[record_alert(db, finding, now)] += 1
    db.commit()
    return counts
