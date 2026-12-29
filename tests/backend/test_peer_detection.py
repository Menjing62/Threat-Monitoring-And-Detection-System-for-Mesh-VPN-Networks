"""Peer-behaviour rules (FR11, Stage 8): distinct-peer fan-out and TCP
connection frequency over the 60 s peer window. Thresholds: 3 peers, 60 attempts."""
from datetime import timedelta

import pytest
from sqlalchemy import select

from app import models
from app.detection import engine, peer_rule
from conftest import KEY

A, B, C, SIM, UNKNOWN = "100.64.0.1", "100.64.0.2", "100.64.0.3", "100.64.0.4", "100.64.0.77"


@pytest.fixture()
def lab(db_session):
    for name, ip in (("node-a", A), ("node-b", B), ("node-c", C), ("sim-node", SIM)):
        db_session.add(models.Node(node_name=name, vpn_ip=ip))
    db_session.commit()
    ids = {n.vpn_ip: n.node_id for n in db_session.scalars(select(models.Node))}
    return db_session, ids


def add_flow(db, ids, now, seconds_ago=0, src=SIM, dst=B, proto="UDP", packets=5, port=9999, syns=0):
    db.add(models.Telemetry(
        timestamp=now - timedelta(seconds=seconds_ago),
        source_node_id=ids.get(src), destination_node_id=ids.get(dst),
        source_ip=src, destination_ip=dst, protocol=proto, source_port=40000,
        destination_port=port, packet_count=packets, byte_count=packets * 100,
        connection_frequency=syns))
    db.commit()


def alerts(db, alert_type=None):
    query = select(models.Alert).order_by(models.Alert.alert_id)
    if alert_type:
        query = query.where(models.Alert.alert_type == alert_type)
    return db.scalars(query).all()


# ----------------------------------------------------------------- fan-out

def test_two_peers_no_alert(lab):
    db, ids = lab
    now = models.utcnow()
    for dst in (A, B):
        add_flow(db, ids, now, dst=dst)
    assert engine.run_detection(db, [SIM], now)["created"] == 0
    assert alerts(db) == []


def test_three_peers_alert(lab):
    db, ids = lab
    now = models.utcnow()
    for dst in (A, B, C):
        add_flow(db, ids, now, dst=dst)
    assert engine.run_detection(db, [SIM], now)["created"] == 1
    a = alerts(db)[0]
    assert (a.alert_type, a.severity, a.observed_value, a.node_id, a.source_ip) == (
        "UNUSUAL_PEER_FANOUT", "low", 3.0, ids[SIM], SIM)
    assert engine.category_of(a.alert_type) == "Peer behaviour anomaly"
    assert "3 different mesh peers" in a.description
    assert "node-a (100.64.0.1)" in a.description and "node-c (100.64.0.3)" in a.description


def test_unregistered_peer_counts(lab):
    db, ids = lab
    now = models.utcnow()
    for dst in (A, B, UNKNOWN):
        add_flow(db, ids, now, dst=dst)
    engine.run_detection(db, [SIM], now)
    assert "unregistered (100.64.0.77)" in alerts(db)[0].description


def test_tailscale_service_ip_and_self_not_counted(lab):
    db, ids = lab
    now = models.utcnow()
    for dst in (A, B, "100.100.100.100", SIM):
        add_flow(db, ids, now, dst=dst)
    assert engine.run_detection(db, [SIM], now)["created"] == 0


def test_peers_outside_window_not_counted(lab):
    db, ids = lab
    now = models.utcnow()
    add_flow(db, ids, now, seconds_ago=70, dst=A)       # older than 60 s
    add_flow(db, ids, now, seconds_ago=30, dst=B)
    add_flow(db, ids, now, dst=C)
    assert engine.run_detection(db, [SIM], now)["created"] == 0


def test_peers_spread_over_the_window_add_up(lab):
    db, ids = lab
    now = models.utcnow()
    for ago, dst in ((50, A), (25, B), (0, C)):
        add_flow(db, ids, now, seconds_ago=ago, dst=dst)
    assert engine.run_detection(db, [SIM], now)["created"] == 1


def test_more_peers_escalates_existing_alert(lab):
    db, ids = lab
    now = models.utcnow()
    for dst in (A, B, C):
        add_flow(db, ids, now, dst=dst)
    engine.run_detection(db, [SIM], now)
    later = now + timedelta(seconds=5)
    add_flow(db, ids, later, dst=UNKNOWN)
    assert engine.run_detection(db, [SIM], later) == {"created": 0, "updated": 1, "unchanged": 0}
    assert [a.observed_value for a in alerts(db)] == [4.0]


def test_heavy_traffic_to_one_peer_is_not_fanout(lab):
    db, ids = lab
    now = models.utcnow()
    add_flow(db, ids, now, dst=B, packets=9000)        # a UDP flood: other rule
    engine.run_detection(db, [SIM], now)
    assert [a.alert_type for a in alerts(db)] == ["ABNORMAL_UDP_TRAFFIC"]


def test_unregistered_source_alert_has_no_node(lab):
    db, ids = lab
    now = models.utcnow()
    for dst in (A, B, C):
        add_flow(db, ids, now, src=UNKNOWN, dst=dst)
    engine.run_detection(db, [UNKNOWN], now)
    a = alerts(db)[0]
    assert a.node_id is None and a.source_ip == UNKNOWN
    assert a.description.startswith("Unregistered IP (100.64.0.77)")


# ---------------------------------------------------- connection frequency

def test_few_connection_attempts_no_alert(lab):
    db, ids = lab
    now = models.utcnow()
    add_flow(db, ids, now, src=A, dst=B, proto="TCP", port=22, syns=59)
    assert engine.run_detection(db, [A], now)["created"] == 0


@pytest.mark.parametrize("syns, severity", [(60, "low"), (90, "medium"), (300, "critical")])
def test_connection_attempts_alert(lab, syns, severity):
    db, ids = lab
    now = models.utcnow()
    add_flow(db, ids, now, src=A, dst=B, proto="TCP", port=22, syns=syns)
    engine.run_detection(db, [A], now)
    a = alerts(db)[0]
    assert (a.alert_type, a.severity, a.observed_value, a.node_id) == (
        "HIGH_CONNECTION_FREQUENCY", severity, float(syns), ids[A])
    assert "node-b (100.64.0.2) port 22" in a.description


def test_connection_attempts_add_up_across_reports(lab):
    db, ids = lab
    now = models.utcnow()
    for ago in (50, 35, 20, 5):
        add_flow(db, ids, now, seconds_ago=ago, src=A, dst=B, proto="TCP", syns=15)
    engine.run_detection(db, [A], now)
    assert alerts(db)[0].observed_value == 60.0


def test_only_tcp_attempts_counted(lab):
    db, ids = lab
    now = models.utcnow()
    add_flow(db, ids, now, src=A, dst=B, proto="UDP", syns=100)   # not possible from the agent
    assert engine.run_detection(db, [A], now)["created"] == 0


# -------------------------------------------------------------- end to end

def report(client, receiver, src, dst, proto="ICMP", syns=0, packets=4, direction="in"):
    return client.post("/api/telemetry", headers=KEY, json={"hostname": receiver, "records": [{
        "direction": direction, "src_ip": src, "dst_ip": dst, "protocol": proto,
        "dst_port": 9999 if proto != "ICMP" else 0, "packet_count": packets,
        "byte_count": packets * 100, "connection_frequency": syns}]})


@pytest.fixture()
def api(client):
    for name, ip in (("node-a", A), ("node-b", B), ("node-c", C), ("sim-node", SIM)):
        client.post("/api/heartbeat", headers=KEY, json={"hostname": name, "mesh_ip": ip})
    return client


def test_ingest_from_three_receivers_raises_fanout(api):
    assert report(api, "node-a", SIM, A).json()["alerts_created"] == 0
    assert report(api, "node-b", SIM, B).json()["alerts_created"] == 0
    assert report(api, "node-c", SIM, C).json()["alerts_created"] == 1
    a = api.get("/api/alerts").json()[0]
    assert (a["alert_type"], a["category"], a["node_name"]) == (
        "UNUSUAL_PEER_FANOUT", "Peer behaviour anomaly", "sim-node")


def test_ingest_connection_attempts(api):
    assert report(api, "node-b", A, B, proto="TCP", syns=75, packets=75).json()["alerts_created"] == 1
    assert api.get("/api/alerts?alert_type=HIGH_CONNECTION_FREQUENCY").json()[0]["severity"] == "low"


def test_peer_activity_endpoint(api):
    report(api, "node-a", SIM, A)
    report(api, "node-b", SIM, B)
    report(api, "node-b", A, B, proto="TCP", syns=2, packets=2)
    r = api.get("/api/telemetry/peer-activity").json()
    assert (r["window_seconds"], r["fanout_threshold"], r["connection_threshold"]) == (60, 3, 60)
    first, second = r["sources"]
    assert (first["node_name"], first["distinct_peers"], first["connection_attempts"]) == ("sim-node", 2, 0)
    assert [p["node_name"] for p in first["peers"]] == ["node-a", "node-b"]
    assert (second["node_name"], second["distinct_peers"], second["connection_attempts"]) == ("node-a", 1, 2)


def test_peer_activity_window_limits(api):
    assert api.get("/api/telemetry/peer-activity?seconds=5").status_code == 422
    assert api.get("/api/telemetry/peer-activity?seconds=3600").json()["window_seconds"] == 3600
