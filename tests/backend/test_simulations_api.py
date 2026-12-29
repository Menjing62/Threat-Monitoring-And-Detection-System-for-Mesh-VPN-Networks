"""Simulation API (FR19, FR20, FR22): dashboard request -> runner claim -> result,
the backend's own safety checks, and the link to alerts."""
from datetime import timedelta

import pytest
from sqlalchemy import select

from app import models
from app.routers import simulations as sim_router
from conftest import KEY

OPERATOR = {"X-Operator-Key": "change-me-operator-key"}
TARGETS = [{"name": "node-a", "mesh_ip": "100.64.0.1"}, {"name": "node-b", "mesh_ip": "100.64.0.2"}]


@pytest.fixture(autouse=True)
def no_runners():
    sim_router.RUNNERS.clear()
    yield
    sim_router.RUNNERS.clear()


@pytest.fixture()
def lab(client):
    for name, ip in (("node-a", "100.64.0.1"), ("node-b", "100.64.0.2"), ("sim-node", "100.64.0.4")):
        client.post("/api/heartbeat", headers=KEY, json={"hostname": name, "mesh_ip": ip})
    runner_beat(client)
    return client


def runner_beat(client, targets=TARGETS, headers=KEY):
    return client.post("/api/simulation-runner/heartbeat", headers=headers, json={
        "node_name": "sim-node", "allowed_targets": targets,
        "max_rate_pps": 2000, "max_duration_seconds": 30,
        "login_server": "http://192.168.75.132:8080", "max_auth_attempts": 3})


def request_run(client, headers=OPERATOR, **over):
    body = {"source": "sim-node", "target": "node-b", "simulation_type": "udp_burst",
            "rate_pps": 1000, "duration_seconds": 15, "confirm_lab": True}
    body.update(over)
    return client.post("/api/simulations", headers=headers, json=body)


def claim(client):
    return client.post("/api/simulations/claim", headers=KEY, json={"node_name": "sim-node"})


def report(client, sim_id, status="completed", packets=15000, message="Sent 15000 packets"):
    return client.patch(f"/api/simulations/{sim_id}/result", headers=KEY,
                        json={"status": status, "packets_sent": packets, "message": message})


def burst_report(client, packets=9000):
    """node-b's agent reporting UDP received from sim-node."""
    return client.post("/api/telemetry", headers=KEY, json={"hostname": "node-b", "records": [{
        "direction": "in", "src_ip": "100.64.0.4", "dst_ip": "100.64.0.2", "protocol": "UDP",
        "src_port": 40000, "dst_port": 9999, "packet_count": packets, "byte_count": packets * 100}]})


# ------------------------------------------------------------ runner status

def test_runner_heartbeat_needs_api_key(lab):
    assert runner_beat(lab, headers={}).status_code == 401


def test_runner_status_listed(lab):
    s = lab.get("/api/simulation-runner").json()
    assert s["udp_threshold_pps"] == 500 and s["max_rate_pps"] == 2000
    r = s["runners"][0]
    assert r["node_name"] == "sim-node" and r["online"] is True
    assert [t["name"] for t in r["allowed_targets"]] == ["node-a", "node-b"]


def test_runner_goes_offline(lab):
    sim_router.RUNNERS["sim-node"]["last_seen"] -= timedelta(seconds=60)
    assert lab.get("/api/simulation-runner").json()["runners"][0]["online"] is False
    assert request_run(lab).status_code == 409


# --------------------------------------------------- backend safety checks

def test_operator_key_required(lab):
    assert request_run(lab, headers={}).status_code == 403
    assert request_run(lab, headers={"X-Operator-Key": "guess"}).status_code == 403
    assert request_run(lab, headers=KEY).status_code == 403      # the agent API key is not enough


def test_lab_confirmation_required(lab):
    assert request_run(lab, confirm_lab=False).status_code == 422


@pytest.mark.parametrize("over, code", [
    ({"target": "node-c"}, 422),          # not in the runner's allowlist
    ({"target": "8.8.8.8"}, 422),
    ({"rate_pps": 2001}, 422), ({"rate_pps": 0}, 422),
    ({"duration_seconds": 31}, 422), ({"duration_seconds": 0}, 422),
    ({"simulation_type": "port_scan"}, 422),
    ({"source": "node-a"}, 409),          # no runner on node-a
])
def test_unsafe_requests_refused(lab, over, code):
    assert request_run(lab, **over).status_code == code
    assert lab.get("/api/simulations").json() == []


def test_target_must_be_online(lab, db_session):
    node_b = db_session.scalar(select(models.Node).where(models.Node.node_name == "node-b"))
    node_b.last_seen = models.utcnow() - timedelta(minutes=5)
    db_session.commit()
    assert request_run(lab).status_code == 409


def test_allowlist_ip_must_match_registered_ip(lab):
    runner_beat(lab, targets=[{"name": "node-b", "mesh_ip": "100.64.0.9"}])
    assert request_run(lab).status_code == 409


def test_runner_limits_apply(lab):
    lab.post("/api/simulation-runner/heartbeat", headers=KEY, json={
        "node_name": "sim-node", "allowed_targets": TARGETS,
        "max_rate_pps": 100, "max_duration_seconds": 5})
    assert request_run(lab, rate_pps=500).status_code == 422
    assert request_run(lab, rate_pps=100, duration_seconds=6).status_code == 422
    assert request_run(lab, rate_pps=100, duration_seconds=5).status_code == 201


def test_one_run_at_a_time(lab):
    assert request_run(lab).status_code == 201
    assert request_run(lab).status_code == 409


# ------------------------------------------------------- the whole lifecycle

def test_request_claim_report(lab):
    r = request_run(lab)
    assert r.status_code == 201
    sim = r.json()
    assert (sim["status"], sim["start_time"], sim["expected_event"]) == ("pending", None, "ABNORMAL_UDP_TRAFFIC")

    job = claim(lab).json()
    assert job == {"simulation_id": 1, "simulation_type": "udp_burst", "target_node": "node-b",
                   "rate_pps": 1000, "duration_seconds": 15, "attempts": 0}
    assert lab.get("/api/simulations/1").json()["status"] == "running"
    assert claim(lab).status_code == 204          # nothing else waiting

    assert report(lab, 1).status_code == 200
    done = lab.get("/api/simulations/1").json()
    assert done["status"] == "completed" and done["packets_sent"] == 15000
    assert done["end_time"].endswith("Z") and done["result_message"] == "Sent 15000 packets"
    assert report(lab, 1).status_code == 409      # cannot report twice


def test_claim_needs_api_key(lab):
    request_run(lab)
    assert lab.post("/api/simulations/claim", json={"node_name": "sim-node"}).status_code == 401


def test_rejected_by_runner(lab):
    request_run(lab)
    claim(lab)
    report(lab, 1, status="rejected", packets=0, message="Refused by the runner: relayed path")
    s = lab.get("/api/simulations/1").json()
    assert (s["status"], s["outcome"]) == ("rejected", "not run")


def test_alert_during_run_is_linked_and_timed(lab):
    request_run(lab)
    claim(lab)
    burst_report(lab)                             # 900 packets/s from sim-node
    report(lab, 1)
    s = lab.get("/api/simulations/1").json()
    assert s["detected"] is True and s["alert_ids"] == [1] and s["outcome"] == "as expected"
    assert s["time_to_detect_seconds"] is not None and s["time_to_detect_seconds"] >= 0
    detail = lab.get("/api/simulations/1").json()
    assert lab.get("/api/alerts/1").json()["simulation"]["simulation_id"] == 1
    assert detail["simulation_id"] == 1


def test_pending_run_does_not_capture_alerts(lab):
    request_run(lab)                              # requested but not started yet
    burst_report(lab)
    assert lab.get("/api/alerts/1").json()["simulation_id"] is None


def test_completed_without_alert_is_missed(lab):
    request_run(lab)
    claim(lab)
    report(lab, 1)
    assert lab.get("/api/simulations/1").json()["outcome"] == "missed"


def test_below_threshold_run_expects_no_alert(lab):
    request_run(lab, rate_pps=200)
    claim(lab)
    report(lab, 1, packets=3000)
    s = lab.get("/api/simulations/1").json()
    assert s["expected_event"] == "NO_ALERT" and s["outcome"] == "as expected"


def test_unclaimed_request_expires(lab, db_session):
    request_run(lab)
    sim = db_session.get(models.ThreatSimulation, 1)
    sim.requested_at -= timedelta(seconds=120)
    db_session.commit()
    s = lab.get("/api/simulations/1").json()
    assert s["status"] == "failed" and "did not start" in s["result_message"]
    assert request_run(lab).status_code == 201    # the slot is free again


def test_runner_that_never_reports_back(lab, db_session):
    request_run(lab, duration_seconds=10)
    claim(lab)
    sim = db_session.get(models.ThreatSimulation, 1)
    sim.start_time -= timedelta(seconds=60)
    db_session.commit()
    assert lab.get("/api/simulations/1").json()["status"] == "failed"


def test_not_found(lab):
    assert lab.get("/api/simulations/99").status_code == 404
    assert report(lab, 99).status_code == 404


# ------------------------------------------- failed authentication (FR21)

def request_auth_run(client, attempts=2, timeout=10, headers=OPERATOR):
    return client.post("/api/simulations", headers=headers, json={
        "source": "sim-node", "simulation_type": "failed_auth", "attempts": attempts,
        "duration_seconds": timeout, "confirm_lab": True})


def test_failed_auth_request_and_claim(lab):
    r = request_auth_run(lab)
    assert r.status_code == 201
    sim = r.json()
    assert (sim["target_node"], sim["expected_event"], sim["attempts"]) == (
        "control server", "REPEATED_REGISTRATION_ATTEMPTS", 2)
    job = claim(lab).json()
    assert job["simulation_type"] == "failed_auth" and job["target_node"] is None
    assert (job["attempts"], job["duration_seconds"]) == (2, 10)


@pytest.mark.parametrize("attempts, timeout", [(0, 10), (4, 10), (1, 4), (1, 21)])
def test_failed_auth_limits(lab, attempts, timeout):
    assert request_auth_run(lab, attempts, timeout).status_code == 422


def test_failed_auth_needs_runner_support(lab):
    lab.post("/api/simulation-runner/heartbeat", headers=KEY, json={
        "node_name": "sim-node", "allowed_targets": TARGETS,
        "max_rate_pps": 2000, "max_duration_seconds": 30})   # older runner: no login server
    assert request_auth_run(lab).status_code == 409


def test_failed_auth_operator_key(lab):
    assert request_auth_run(lab, headers={}).status_code == 403
