"""Peer-behaviour lab simulations (FR11 with FR19, FR20, FR22): peer_sweep and
connection_flood requests, the backend's checks, and linking to alerts."""
from datetime import timedelta

import pytest
from sqlalchemy import select

from app import models
from app.routers import simulations as sim_router
from conftest import KEY

OPERATOR = {"X-Operator-Key": "change-me-operator-key"}
NODES = (("node-a", "100.64.0.1"), ("node-b", "100.64.0.2"), ("node-c", "100.64.0.3"))
TARGETS = [{"name": n, "mesh_ip": ip} for n, ip in NODES]


@pytest.fixture(autouse=True)
def no_runners():
    sim_router.RUNNERS.clear()
    yield
    sim_router.RUNNERS.clear()


def runner_beat(client, max_connection_rate=10, targets=TARGETS):
    return client.post("/api/simulation-runner/heartbeat", headers=KEY, json={
        "node_name": "sim-node", "allowed_targets": targets,
        "max_rate_pps": 2000, "max_duration_seconds": 30,
        "max_connection_rate": max_connection_rate})


@pytest.fixture()
def lab(client):
    for name, ip in NODES + (("sim-node", "100.64.0.4"),):
        client.post("/api/heartbeat", headers=KEY, json={"hostname": name, "mesh_ip": ip})
    runner_beat(client)
    return client


def sweep(client, peers=3, duration=10, headers=OPERATOR):
    return client.post("/api/simulations", headers=headers, json={
        "source": "sim-node", "simulation_type": "peer_sweep", "peers": peers,
        "duration_seconds": duration, "confirm_lab": True})


def flood(client, rate=5, duration=20, target="node-b"):
    return client.post("/api/simulations", headers=OPERATOR, json={
        "source": "sim-node", "simulation_type": "connection_flood", "target": target,
        "rate_pps": rate, "duration_seconds": duration, "confirm_lab": True})


def claim(client):
    return client.post("/api/simulations/claim", headers=KEY, json={"node_name": "sim-node"})


def finish(client, sim_id, sent):
    return client.patch(f"/api/simulations/{sim_id}/result", headers=KEY,
                        json={"status": "completed", "packets_sent": sent, "message": "done"})


def received(client, receiver, dst, proto="UDP", syns=0, packets=10):
    return client.post("/api/telemetry", headers=KEY, json={"hostname": receiver, "records": [{
        "direction": "in", "src_ip": "100.64.0.4", "dst_ip": dst, "protocol": proto,
        "dst_port": 9999, "packet_count": packets, "byte_count": packets * 100,
        "connection_frequency": syns}]})


def test_runner_status_has_peer_thresholds(lab):
    s = lab.get("/api/simulation-runner").json()
    assert (s["peer_fanout_threshold"], s["connection_attempt_threshold"],
            s["peer_window_seconds"], s["max_connection_rate"]) == (3, 60, 60, 10)
    assert s["runners"][0]["max_connection_rate"] == 10


def test_peer_sweep_three_peers_expects_alert(lab):
    r = sweep(lab)
    assert r.status_code == 201
    body = r.json()
    assert (body["expected_event"], body["target_node"], body["rate_pps"]) == (
        "UNUSUAL_PEER_FANOUT", "3 allowlisted peer(s)", 3)
    job = claim(lab).json()
    assert (job["simulation_type"], job["target_node"], job["attempts"]) == ("peer_sweep", None, 3)


def test_peer_sweep_two_peers_expects_no_alert(lab):
    assert sweep(lab, peers=2).json()["expected_event"] == "NO_ALERT"


@pytest.mark.parametrize("peers, duration, code", [(0, 10, 422), (4, 10, 422), (3, 31, 422)])
def test_peer_sweep_limits(lab, peers, duration, code):
    assert sweep(lab, peers=peers, duration=duration).status_code == code


def test_peer_sweep_needs_every_peer_online(lab, db_session):
    node = db_session.scalar(select(models.Node).where(models.Node.node_name == "node-c"))
    node.last_seen = models.utcnow() - timedelta(seconds=60)
    db_session.commit()
    r = sweep(lab)
    assert r.status_code == 409 and "node-c" in r.json()["detail"]
    assert sweep(lab, peers=2).status_code == 201       # node-a, node-b only


def test_peer_sweep_operator_key(lab):
    assert sweep(lab, headers={"X-Operator-Key": "wrong"}).status_code == 403


def test_old_runner_without_peer_support_refused(lab):
    runner_beat(lab, max_connection_rate=0)
    assert sweep(lab).status_code == 409
    assert flood(lab).status_code == 409


@pytest.mark.parametrize("rate, duration, expected", [
    (5, 20, "HIGH_CONNECTION_FREQUENCY"),     # 100 attempts
    (3, 20, "HIGH_CONNECTION_FREQUENCY"),     # 60: exactly the threshold
    (2, 15, "NO_ALERT")])                     # 30
def test_connection_flood_expectation(lab, rate, duration, expected):
    r = flood(lab, rate, duration)
    assert r.status_code == 201
    assert (r.json()["expected_event"], r.json()["target_node"]) == (expected, "node-b")


@pytest.mark.parametrize("over, code", [
    ({"rate": 11}, 422), ({"rate": 0}, 422), ({"duration": 31}, 422),
    ({"target": "sim-node"}, 422), ({"target": "8.8.8.8"}, 422)])
def test_connection_flood_limits(lab, over, code):
    assert flood(lab, **over).status_code == code


def test_sweep_alert_linked_and_timed(lab):
    sim_id = sweep(lab).json()["simulation_id"]
    claim(lab)
    for receiver, ip in NODES:
        received(lab, receiver, ip)
    finish(lab, sim_id, 30)
    run = lab.get(f"/api/simulations/{sim_id}").json()
    assert run["detected"] and run["outcome"] == "as expected"
    assert run["alerts"][0]["alert_type"] == "UNUSUAL_PEER_FANOUT"
    assert run["time_to_detect_seconds"] is not None


def test_flood_alert_linked(lab):
    sim_id = flood(lab).json()["simulation_id"]
    claim(lab)
    received(lab, "node-b", "100.64.0.2", proto="TCP", syns=100, packets=100)
    finish(lab, sim_id, 100)
    run = lab.get(f"/api/simulations/{sim_id}").json()
    assert run["outcome"] == "as expected"
    assert run["alerts"][0]["alert_type"] == "HIGH_CONNECTION_FREQUENCY"


def test_late_report_inside_peer_window_still_linked(lab, db_session):
    """The peer rules keep seeing a run for 60 s, so a report arriving 30 s
    after the run ended is still linked to it (no stray unlinked alert)."""
    sim_id = sweep(lab).json()["simulation_id"]
    claim(lab)
    finish(lab, sim_id, 30)
    sim = db_session.get(models.ThreatSimulation, sim_id)
    sim.end_time = models.utcnow() - timedelta(seconds=30)
    db_session.commit()
    for receiver, ip in NODES:
        received(lab, receiver, ip)
    alerts = lab.get("/api/alerts").json()
    assert len(alerts) == 1 and alerts[0]["simulation_id"] == sim_id


def test_below_threshold_sweep_no_alert_is_as_expected(lab):
    sim_id = sweep(lab, peers=2).json()["simulation_id"]
    claim(lab)
    for receiver, ip in NODES[:2]:
        received(lab, receiver, ip)
    finish(lab, sim_id, 20)
    run = lab.get(f"/api/simulations/{sim_id}").json()
    assert (run["detected"], run["outcome"]) == (False, "as expected")
