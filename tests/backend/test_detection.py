"""Detection engine: abnormal UDP traffic rule (FR08, FR09, FR12, FR13, FR14).

Threshold 500 packets/s over a 10 s window, so more than 5000 UDP packets
from one source inside the window raises an alert.
"""
from datetime import timedelta

import pytest
from sqlalchemy import func, select

from app import models
from app.detection import engine, udp_rule

A, B, C, UNKNOWN = "100.64.0.1", "100.64.0.2", "100.64.0.3", "100.64.0.77"


@pytest.fixture()
def lab(db_session):
    for name, ip in (("node-a", A), ("node-b", B), ("node-c", C)):
        db_session.add(models.Node(node_name=name, vpn_ip=ip))
    db_session.commit()
    ids = {n.vpn_ip: n.node_id for n in db_session.scalars(select(models.Node))}
    return db_session, ids


def add_flow(db, ids, now, seconds_ago, packets, src=A, dst=B, proto="UDP"):
    db.add(models.Telemetry(
        timestamp=now - timedelta(seconds=seconds_ago),
        source_node_id=ids.get(src), destination_node_id=ids.get(dst),
        source_ip=src, destination_ip=dst, protocol=proto, source_port=4000,
        destination_port=9000, packet_count=packets, byte_count=packets * 1000))
    db.commit()


def alerts(db):
    return db.scalars(select(models.Alert).order_by(models.Alert.alert_id)).all()


@pytest.mark.parametrize("ratio, expected", [
    (1.0, "low"), (1.49, "low"), (1.5, "medium"), (2.9, "medium"),
    (3.0, "high"), (4.9, "high"), (5.0, "critical"), (20, "critical")])
def test_severity_levels(ratio, expected):
    assert udp_rule.severity_for(ratio) == expected


def test_normal_traffic_no_alert(lab):
    db, ids = lab
    now = models.utcnow()
    add_flow(db, ids, now, 0, 2000)
    add_flow(db, ids, now, 5, 2000)             # 4000 packets / 10 s = 400 pps
    assert engine.run_detection(db, [A], now)["created"] == 0
    assert alerts(db) == []


def test_exactly_at_threshold_no_alert(lab):
    db, ids = lab
    now = models.utcnow()
    add_flow(db, ids, now, 0, 5000)             # 500 pps is not ABOVE 500
    assert engine.run_detection(db, [A], now)["created"] == 0


def test_abnormal_udp_creates_alert(lab):
    db, ids = lab
    now = models.utcnow()
    add_flow(db, ids, now, 0, 4500)
    add_flow(db, ids, now, 5, 4500)             # 9000 / 10 s = 900 pps = 1.8x
    assert engine.run_detection(db, [A], now)["created"] == 1
    alert = alerts(db)[0]
    assert alert.node_id == ids[A]
    assert (alert.alert_type, alert.severity, alert.observed_value) == ("ABNORMAL_UDP_TRAFFIC", "medium", 900.0)
    assert alert.status == "open" and alert.simulation_id is None
    assert "900 packets/s" in alert.description and "node-b (100.64.0.2)" in alert.description


def test_old_traffic_outside_window_ignored(lab):
    db, ids = lab
    now = models.utcnow()
    add_flow(db, ids, now, 20, 50000)           # a big burst, but 20 s ago
    add_flow(db, ids, now, 0, 100)
    assert engine.run_detection(db, [A], now)["created"] == 0


def test_third_report_at_window_edge_not_counted(lab):
    db, ids = lab
    now = models.utcnow()
    for ago in (0, 5, 9.6):                     # 9.6 s ago is inside the 1 s tolerance
        add_flow(db, ids, now, ago, 2600)
    # counted: 2 x 2600 = 5200 -> 520 pps (low); with the 3rd it would be 780 pps (medium)
    engine.run_detection(db, [A], now)
    assert alerts(db)[0].observed_value == 520.0 and alerts(db)[0].severity == "low"


def test_tcp_and_icmp_not_checked_by_udp_rule(lab):
    db, ids = lab
    now = models.utcnow()
    add_flow(db, ids, now, 0, 50000, proto="TCP")
    add_flow(db, ids, now, 0, 50000, proto="ICMP")
    assert engine.run_detection(db, [A], now)["created"] == 0


def test_traffic_to_several_destinations_is_added_up(lab):
    db, ids = lab
    now = models.utcnow()
    add_flow(db, ids, now, 0, 3000, dst=B)
    add_flow(db, ids, now, 0, 3000, dst=C)      # 6000 / 10 = 600 pps = 1.2x
    engine.run_detection(db, [A], now)
    alert = alerts(db)[0]
    assert alert.severity == "low" and "node-b" in alert.description and "node-c" in alert.description


def test_cooldown_and_escalation(lab):
    db, ids = lab
    now = models.utcnow()
    add_flow(db, ids, now, 0, 6000)             # 600 pps, low
    engine.run_detection(db, [A], now)
    later = now + timedelta(seconds=5)
    add_flow(db, ids, later, 0, 12000)          # (6000+12000)/10 = 1800 pps = 3.6x, high
    result = engine.run_detection(db, [A], later)
    assert result == {"created": 0, "updated": 1, "unchanged": 0}
    assert len(alerts(db)) == 1
    assert (alerts(db)[0].severity, alerts(db)[0].observed_value) == ("high", 1800.0)

    even_later = later + timedelta(seconds=5)
    add_flow(db, ids, even_later, 0, 6000)      # lower again: alert unchanged
    assert engine.run_detection(db, [A], even_later)["unchanged"] == 1

    after_cooldown = now + timedelta(seconds=61)
    add_flow(db, ids, after_cooldown, 0, 6000)
    assert engine.run_detection(db, [A], after_cooldown)["created"] == 1
    assert len(alerts(db)) == 2


def test_unregistered_source_alert_goes_to_receiving_node(lab):
    db, ids = lab
    now = models.utcnow()
    add_flow(db, ids, now, 0, 9000, src=UNKNOWN, dst=B)
    engine.run_detection(db, [UNKNOWN], now)
    alert = alerts(db)[0]
    assert alert.node_id == ids[B]
    assert "unregistered IP (100.64.0.77)" in alert.description


def test_alert_linked_to_running_simulation(lab):
    db, ids = lab
    now = models.utcnow()
    db.add(models.ThreatSimulation(simulation_type="udp_burst", source_node_id=ids[A],
                                   target_node_id=ids[B], start_time=now - timedelta(seconds=8),
                                   expected_event="ABNORMAL_UDP_TRAFFIC"))
    db.commit()
    add_flow(db, ids, now, 0, 9000)
    engine.run_detection(db, [A], now)
    assert alerts(db)[0].simulation_id == 1


def test_alert_not_linked_to_old_simulation(lab):
    db, ids = lab
    now = models.utcnow()
    db.add(models.ThreatSimulation(simulation_type="udp_burst", source_node_id=ids[A],
                                   target_node_id=ids[B], start_time=now - timedelta(minutes=10),
                                   end_time=now - timedelta(minutes=9), status="completed",
                                   expected_event="ABNORMAL_UDP_TRAFFIC"))
    db.commit()
    add_flow(db, ids, now, 0, 9000)
    engine.run_detection(db, [A], now)
    assert alerts(db)[0].simulation_id is None


def test_category(lab):
    assert engine.category_of("ABNORMAL_UDP_TRAFFIC") == "Traffic volume anomaly"
    assert engine.category_of("SOMETHING_ELSE") == "Other"
