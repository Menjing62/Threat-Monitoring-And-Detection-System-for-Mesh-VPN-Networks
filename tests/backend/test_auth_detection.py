"""Authentication events and the repeated-registration rule (FR10, FR12, FR21 link)."""
import pytest

from app.routers import simulations as sim_router
from conftest import KEY

SIM_LAN = "192.168.75.138"


@pytest.fixture(autouse=True)
def no_runners():
    sim_router.RUNNERS.clear()
    yield
    sim_router.RUNNERS.clear()


@pytest.fixture()
def lab(client):
    for name, ip, lan in (("node-a", "100.64.0.1", "192.168.75.134"),
                          ("sim-node", "100.64.0.4", SIM_LAN)):
        client.post("/api/heartbeat", headers=KEY,
                    json={"hostname": name, "mesh_ip": ip, "lan_ips": [lan]})
    return client


def requests_from(client, ip, n, headers=KEY):
    return client.post("/api/auth-events", headers=headers, json={
        "events": [{"source_ip": ip, "http_status": 200}] * n})


def test_needs_api_key(lab):
    assert requests_from(lab, SIM_LAN, 1, headers={}).status_code == 401


def test_normal_reconnection_no_alert(lab):
    r = requests_from(lab, SIM_LAN, 1)                  # lab baseline: 1 request
    assert r.json() == {"status": "ok", "stored": 1, "alerts_created": 0}
    assert lab.get("/api/alerts").json() == []


def test_below_threshold_no_alert(lab):
    assert requests_from(lab, SIM_LAN, 9).json()["alerts_created"] == 0


def test_repeated_attempts_from_registered_node(lab):
    assert requests_from(lab, SIM_LAN, 20).json()["alerts_created"] == 1
    a = lab.get("/api/alerts").json()[0]
    assert (a["alert_type"], a["category"], a["node_name"], a["source_ip"]) == (
        "REPEATED_REGISTRATION_ATTEMPTS", "Authentication anomaly", "sim-node", SIM_LAN)
    assert (a["severity"], a["observed_value"]) == ("medium", 20.0)    # 2x the threshold
    assert "sim-node (192.168.75.138)" in a["description"]


def test_unregistered_machine_alert_has_no_node(lab):
    requests_from(lab, "192.168.75.200", 12)
    a = lab.get("/api/alerts").json()[0]
    assert a["node_id"] is None and a["node_name"] is None and a["source_ip"] == "192.168.75.200"
    assert "unregistered machine" in a["description"]
    d = lab.get(f"/api/alerts/{a['alert_id']}").json()
    assert d["node_vpn_ip"] is None
    assert lab.get("/api/dashboard/summary").json()["recent_alerts"][0]["node_name"] is None


def test_attempts_in_batches_add_up_and_cooldown(lab):
    for _ in range(5):
        requests_from(lab, "192.168.75.200", 4)          # 20 in total, 4 at a time
    alerts = lab.get("/api/alerts").json()
    assert len(alerts) == 1 and alerts[0]["observed_value"] == 20.0   # escalated, not duplicated


def test_summary(lab):
    requests_from(lab, SIM_LAN, 3)
    requests_from(lab, "192.168.75.200", 1)
    s = lab.get("/api/auth-events/summary?minutes=5").json()
    assert [(x["source_ip"], x["node_name"], x["requests"]) for x in s] == [
        (SIM_LAN, "sim-node", 3), ("192.168.75.200", None, 1)]


def test_linked_to_failed_auth_simulation(lab):
    lab.post("/api/simulation-runner/heartbeat", headers=KEY, json={
        "node_name": "sim-node", "allowed_targets": [{"name": "node-a", "mesh_ip": "100.64.0.1"}],
        "max_rate_pps": 2000, "max_duration_seconds": 30,
        "login_server": "http://192.168.75.132:8080", "max_auth_attempts": 3})
    lab.post("/api/simulations", headers={"X-Operator-Key": "change-me-operator-key"}, json={
        "source": "sim-node", "simulation_type": "failed_auth", "attempts": 1,
        "duration_seconds": 20, "confirm_lab": True})
    lab.post("/api/simulations/claim", headers=KEY, json={"node_name": "sim-node"})
    requests_from(lab, SIM_LAN, 20)
    lab.patch("/api/simulations/1/result", headers=KEY,
              json={"status": "completed", "packets_sent": 0, "message": "1 attempt refused"})
    s = lab.get("/api/simulations/1").json()
    assert s["detected"] is True and s["outcome"] == "as expected" and s["alert_ids"] == [1]


def test_udp_alert_not_linked_to_auth_run(lab, db_session):
    """An alert of the other type must not be credited to a failed_auth run."""
    lab.post("/api/simulation-runner/heartbeat", headers=KEY, json={
        "node_name": "sim-node", "allowed_targets": [], "max_rate_pps": 2000,
        "max_duration_seconds": 30, "login_server": "http://x:8080", "max_auth_attempts": 3})
    lab.post("/api/simulations", headers={"X-Operator-Key": "change-me-operator-key"}, json={
        "source": "sim-node", "simulation_type": "failed_auth", "attempts": 1,
        "duration_seconds": 20, "confirm_lab": True})
    lab.post("/api/simulations/claim", headers=KEY, json={"node_name": "sim-node"})
    lab.post("/api/telemetry", headers=KEY, json={"hostname": "node-a", "records": [{
        "direction": "in", "src_ip": "100.64.0.4", "dst_ip": "100.64.0.1", "protocol": "UDP",
        "packet_count": 9000, "byte_count": 900000}]})
    assert lab.get("/api/alerts").json()[0]["simulation_id"] is None
