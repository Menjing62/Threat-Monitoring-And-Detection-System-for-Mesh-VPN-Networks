"""Alert API (FR13-FR18, FR28) and the full path: telemetry -> detection -> alert."""
import pytest

from conftest import KEY


@pytest.fixture()
def lab(client):
    for name, ip in (("node-a", "100.64.0.1"), ("node-b", "100.64.0.2"), ("node-c", "100.64.0.3")):
        client.post("/api/heartbeat", headers=KEY, json={"hostname": name, "mesh_ip": ip})
    return client


def udp_burst(client, packets, src="100.64.0.1", receiver=("node-b", "100.64.0.2")):
    """What the receiving node's agent would report for one 5-second window."""
    return client.post("/api/telemetry", headers=KEY, json={
        "hostname": receiver[0], "records": [{
            "direction": "in", "src_ip": src, "dst_ip": receiver[1], "protocol": "UDP",
            "src_port": 40000, "dst_port": 9000, "packet_count": packets,
            "byte_count": packets * 1200, "flow_duration": 4.9}]})


def test_ingest_triggers_alert(lab):
    r = udp_burst(lab, 9000)                      # 900 pps
    assert r.json()["alerts_created"] == 1
    alerts = lab.get("/api/alerts").json()
    assert len(alerts) == 1
    a = alerts[0]
    assert (a["node_name"], a["alert_type"], a["category"], a["severity"], a["status"]) == (
        "node-a", "ABNORMAL_UDP_TRAFFIC", "Traffic volume anomaly", "medium", "open")
    assert a["detected_at"].endswith("Z")


def test_normal_ingest_no_alert(lab):
    assert udp_burst(lab, 100).json()["alerts_created"] == 0
    assert lab.get("/api/alerts").json() == []


def test_repeated_batches_do_not_duplicate(lab):
    udp_burst(lab, 9000)
    assert udp_burst(lab, 9000).json()["alerts_created"] == 0
    assert len(lab.get("/api/alerts").json()) == 1


def test_alert_details(lab):
    udp_burst(lab, 9000)
    d = lab.get("/api/alerts/1").json()
    assert d["node_vpn_ip"] == "100.64.0.1" and d["simulation"] is None
    assert lab.get("/api/alerts/99").status_code == 404


def test_filters(lab):
    udp_burst(lab, 9000)                                          # node-a, medium
    udp_burst(lab, 30000, src="100.64.0.3")                       # node-c, critical (6x)
    assert len(lab.get("/api/alerts").json()) == 2
    assert [a["node_name"] for a in lab.get("/api/alerts?severity=critical").json()] == ["node-c"]
    assert [a["node_name"] for a in lab.get("/api/alerts?node=node-a").json()] == ["node-a"]
    assert len(lab.get("/api/alerts?alert_type=abnormal_udp_traffic").json()) == 2
    assert len(lab.get("/api/alerts?minutes=5").json()) == 2
    assert len(lab.get("/api/alerts?limit=1").json()) == 1
    assert lab.get("/api/alerts?status=resolved").json() == []


def test_status_update(lab):
    udp_burst(lab, 9000)
    r = lab.patch("/api/alerts/1", json={"status": "acknowledged"})
    assert r.status_code == 200 and r.json()["status"] == "acknowledged"
    assert lab.get("/api/alerts?status=acknowledged").json()[0]["alert_id"] == 1
    assert lab.patch("/api/alerts/1", json={"status": "deleted"}).status_code == 422
    assert lab.patch("/api/alerts/99", json={"status": "resolved"}).status_code == 404


def test_node_times_have_utc_marker(lab):
    assert lab.get("/api/nodes").json()[0]["last_seen"].endswith("Z")
