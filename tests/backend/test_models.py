"""Database layer (Prompt 3): tables, primary keys, foreign keys, constraints."""
from datetime import timedelta

import pytest
from sqlalchemy import inspect
from sqlalchemy.exc import IntegrityError

from app import models
from app.database import engine

SPEC = {  # column names required by the FYP database design
    "nodes": {"node_id", "node_name", "vpn_ip", "status", "last_seen", "created_at"},
    "telemetry": {"telemetry_id", "source_node_id", "destination_node_id", "protocol",
                  "source_port", "destination_port", "packet_count", "byte_count",
                  "flow_duration", "connection_frequency", "timestamp"},
    "alerts": {"alert_id", "node_id", "simulation_id", "alert_type", "severity",
               "observed_value", "description", "status", "detected_at"},
    "threat_simulations": {"simulation_id", "simulation_type", "source_node_id",
                           "target_node_id", "start_time", "end_time",
                           "expected_event", "status"},
}


def add_node(db, name="node-a", ip="100.64.0.1"):
    node = models.Node(node_name=name, vpn_ip=ip)
    db.add(node)
    db.commit()
    return node


def flow(**over):
    row = dict(protocol="UDP", source_port=1, destination_port=2, packet_count=1, byte_count=60)
    row.update(over)
    return models.Telemetry(**row)


def test_tables_and_columns_match_design(db_session):
    inspector = inspect(engine)
    for table, expected in SPEC.items():
        assert table in inspector.get_table_names()
        assert expected <= {c["name"] for c in inspector.get_columns(table)}, table


def test_primary_keys_are_generated(db_session):
    a, b = add_node(db_session, "node-a", "100.64.0.1"), add_node(db_session, "node-b", "100.64.0.2")
    assert (a.node_id, b.node_id) == (1, 2)


def test_node_defaults(db_session):
    node = add_node(db_session)
    assert node.status == "offline" and node.created_at is not None and node.last_seen is not None


def test_node_name_must_be_unique(db_session):
    add_node(db_session, "node-a")
    db_session.add(models.Node(node_name="node-a", vpn_ip="100.64.0.9"))
    with pytest.raises(IntegrityError):
        db_session.commit()


def test_node_status_constraint(db_session):
    db_session.add(models.Node(node_name="x", vpn_ip="100.64.0.9", status="sleeping"))
    with pytest.raises(IntegrityError):
        db_session.commit()


def test_telemetry_links_to_nodes(db_session):
    a, b = add_node(db_session, "node-a", "100.64.0.1"), add_node(db_session, "node-b", "100.64.0.2")
    row = flow(source_node_id=a.node_id, destination_node_id=b.node_id)
    db_session.add(row)
    db_session.commit()
    assert (row.telemetry_id, row.source_node_id, row.destination_node_id) == (1, 1, 2)
    assert row.connection_frequency == 0 and row.timestamp is not None


def test_telemetry_allows_unknown_destination(db_session):
    a = add_node(db_session)
    db_session.add(flow(source_node_id=a.node_id, destination_node_id=None, destination_ip="100.64.0.77"))
    db_session.commit()


def test_foreign_key_rejects_missing_node(db_session):
    db_session.add(flow(source_node_id=999))
    with pytest.raises(IntegrityError):
        db_session.commit()


def test_telemetry_protocol_constraint(db_session):
    db_session.add(flow(protocol="FTP"))
    with pytest.raises(IntegrityError):
        db_session.commit()


def test_simulation_end_time_optional_and_defaults(db_session):
    a, b = add_node(db_session, "sim-node", "100.64.0.4"), add_node(db_session, "node-b", "100.64.0.2")
    sim = models.ThreatSimulation(simulation_type="udp_burst", source_node_id=a.node_id,
                                  target_node_id=b.node_id, expected_event="ABNORMAL_UDP_TRAFFIC")
    db_session.add(sim)
    db_session.commit()
    assert sim.end_time is None and sim.status == "running" and sim.start_time is not None
    sim.end_time = sim.start_time + timedelta(seconds=10)
    sim.status = "completed"
    db_session.commit()


def test_simulation_needs_real_nodes(db_session):
    db_session.add(models.ThreatSimulation(simulation_type="udp_burst", source_node_id=1,
                                           target_node_id=2, expected_event="x"))
    with pytest.raises(IntegrityError):
        db_session.commit()


def test_alert_with_and_without_simulation(db_session):
    a, b = add_node(db_session, "sim-node", "100.64.0.4"), add_node(db_session, "node-b", "100.64.0.2")
    sim = models.ThreatSimulation(simulation_type="udp_burst", source_node_id=a.node_id,
                                  target_node_id=b.node_id, expected_event="ABNORMAL_UDP_TRAFFIC")
    db_session.add(sim)
    db_session.commit()
    linked = models.Alert(node_id=a.node_id, simulation_id=sim.simulation_id,
                          alert_type="ABNORMAL_UDP_TRAFFIC", severity="high", observed_value=900.0)
    organic = models.Alert(node_id=b.node_id, alert_type="ABNORMAL_UDP_TRAFFIC",
                           severity="low", observed_value=510.0)
    db_session.add_all([linked, organic])
    db_session.commit()
    assert linked.simulation_id == sim.simulation_id and organic.simulation_id is None
    assert organic.status == "open" and organic.detected_at is not None


def test_alert_constraints(db_session):
    node = add_node(db_session)
    db_session.add(models.Alert(node_id=node.node_id, alert_type="X", severity="extreme", observed_value=1))
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()
    db_session.add(models.Alert(node_id=node.node_id, alert_type="X", severity="low",
                                observed_value=1, status="deleted"))
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()
    db_session.add(models.Alert(node_id=999, alert_type="X", severity="low", observed_value=1))
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()
    db_session.add(models.Alert(node_id=node.node_id, simulation_id=999, alert_type="X",
                                severity="low", observed_value=1))
    with pytest.raises(IntegrityError):
        db_session.commit()


def test_cannot_delete_node_that_has_telemetry(db_session):
    a = add_node(db_session)
    db_session.add(flow(source_node_id=a.node_id))
    db_session.commit()
    db_session.delete(a)
    with pytest.raises(IntegrityError):
        db_session.commit()
