"""Telemetry ingest and query (FR05, FR06, FR07)."""
import pytest

from conftest import KEY


@pytest.fixture()
def lab(client):
    """Client with node-a and node-b registered."""
    for name, ip in (("node-a", "100.64.0.1"), ("node-b", "100.64.0.2")):
        client.post("/api/heartbeat", headers=KEY, json={"hostname": name, "mesh_ip": ip})
    return client


def flow(**over):
    # Default: node-b's agent reporting packets it received from node-a.
    rec = {"direction": "in", "src_ip": "100.64.0.1", "dst_ip": "100.64.0.2",
           "protocol": "UDP", "src_port": 4000, "dst_port": 9000,
           "packet_count": 10, "byte_count": 1400, "flow_duration": 1.5}
    rec.update(over)
    return rec


def post(client, records, hostname="node-b", headers=KEY):
    return client.post("/api/telemetry", headers=headers,
                       json={"hostname": hostname, "records": records})


def test_ingest_requires_api_key(lab):
    assert post(lab, [flow()], headers={}).status_code == 401


def test_ingest_unknown_node_rejected(lab):
    assert post(lab, [flow()], hostname="ghost").status_code == 404


def test_ingest_stores_and_resolves_node_names(lab):
    r = post(lab, [flow(), flow(protocol="ICMP", src_port=0, dst_port=0)])
    assert r.json() == {"status": "ok", "stored": 2, "skipped_duplicates": 0, "alerts_created": 0}
    rows = lab.get("/api/telemetry").json()
    assert len(rows) == 2
    assert rows[0]["source_node"] == "node-a" and rows[0]["destination_node"] == "node-b"
    assert rows[0]["source_port"] == 0 and rows[1]["destination_port"] == 9000


def test_outgoing_to_unregistered_ip_is_kept(lab):
    r = post(lab, [flow(direction="out", dst_ip="100.100.100.100")], hostname="node-a")
    assert r.json()["stored"] == 1
    row = lab.get("/api/telemetry").json()[0]
    assert row["destination_node"] is None and row["destination_ip"] == "100.100.100.100"


def test_same_traffic_seen_at_both_ends_is_stored_once(lab):
    r = post(lab, [flow(direction="out")], hostname="node-a")   # sender's copy: skipped
    assert r.json() == {"status": "ok", "stored": 0, "skipped_duplicates": 1, "alerts_created": 0}
    r = post(lab, [flow(direction="in")], hostname="node-b")    # receiver's copy: kept
    assert r.json()["stored"] == 1
    assert lab.get("/api/telemetry/summary").json() == [
        {"protocol": "UDP", "flows": 1, "packets": 10, "bytes": 1400}]


def test_sender_with_stopped_agent_is_still_recorded(lab):
    """node-a sends but reports nothing; node-b's agent still records it."""
    post(lab, [flow(direction="in")], hostname="node-b")
    row = lab.get("/api/telemetry").json()[0]
    assert (row["source_node"], row["destination_node"]) == ("node-a", "node-b")


def test_incoming_traffic_from_unregistered_ip_is_kept(lab):
    r = post(lab, [flow(direction="in", src_ip="100.64.0.77")], hostname="node-b")
    assert r.json()["stored"] == 1
    assert lab.get("/api/telemetry").json()[0]["source_node"] is None


@pytest.mark.parametrize("bad", [
    {"dst_port": 70000}, {"protocol": "FTP"}, {"packet_count": 0},
    {"byte_count": -5}, {"src_ip": "not-an-ip"}, {"direction": "sideways"},
])
def test_invalid_records_rejected(lab, bad):
    assert post(lab, [flow(**bad)]).status_code == 422
    assert lab.get("/api/telemetry").json() == []


def test_filters(lab):
    post(lab, [flow(), flow(protocol="TCP")])
    assert len(lab.get("/api/telemetry?protocol=udp").json()) == 1
    assert len(lab.get("/api/telemetry?node=node-b").json()) == 2
    assert lab.get("/api/telemetry?node=nobody").json() == []
    assert len(lab.get("/api/telemetry?limit=1").json()) == 1
    assert len(lab.get("/api/telemetry?minutes=5").json()) == 2
