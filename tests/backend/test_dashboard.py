"""Dashboard summary and traffic time series (FR23, FR24, FR25)."""
from datetime import timedelta

from sqlalchemy import select

from app import models
from conftest import KEY


def setup_lab(client, db):
    for name, ip in (("node-a", "100.64.0.1"), ("node-b", "100.64.0.2"), ("node-c", "100.64.0.3")):
        client.post("/api/heartbeat", headers=KEY, json={"hostname": name, "mesh_ip": ip})
    node_c = db.scalar(select(models.Node).where(models.Node.node_name == "node-c"))
    node_c.last_seen = models.utcnow() - timedelta(minutes=5)      # node-c offline
    db.commit()


def report(client, packets, proto="UDP", src="100.64.0.1"):
    return client.post("/api/telemetry", headers=KEY, json={"hostname": "node-b", "records": [{
        "direction": "in", "src_ip": src, "dst_ip": "100.64.0.2", "protocol": proto,
        "src_port": 1, "dst_port": 2, "packet_count": packets, "byte_count": packets * 100}]})


def test_summary_empty(client):
    s = client.get("/api/dashboard/summary").json()
    assert s["nodes"] == {"total": 0, "online": 0, "offline": 0}
    assert s["traffic_last_5_min"] == {"flows": 0, "packets": 0, "bytes": 0}
    assert s["alerts"]["open"] == 0 and s["recent_alerts"] == []
    assert s["generated_at"].endswith("Z")


def test_summary_counts(client, db_session):
    setup_lab(client, db_session)
    report(client, 100, proto="ICMP")
    report(client, 9000)                                   # 900 pps -> medium alert
    s = client.get("/api/dashboard/summary").json()
    assert s["nodes"] == {"total": 3, "online": 2, "offline": 1}
    assert s["traffic_last_5_min"] == {"flows": 2, "packets": 9100, "bytes": 910000}
    assert s["alerts"]["open"] == 1 and s["alerts"]["last_24h"] == 1
    assert s["alerts"]["open_by_severity"] == {"low": 0, "medium": 1, "high": 0, "critical": 0}
    assert s["recent_alerts"][0]["node_name"] == "node-a"

    client.patch("/api/alerts/1", json={"status": "resolved"})
    s = client.get("/api/dashboard/summary").json()
    assert s["alerts"]["open"] == 0 and s["alerts"]["last_24h"] == 1


def test_timeseries_buckets_and_rates(client, db_session):
    setup_lab(client, db_session)
    report(client, 300)                                     # UDP
    report(client, 60, proto="TCP")
    points = client.get("/api/telemetry/timeseries?minutes=5&bucket=30").json()
    assert len(points) == 10                                # 5 min / 30 s
    assert points[-1]["UDP"] == 10.0 and points[-1]["TCP"] == 2.0   # 300/30, 60/30
    assert sum(p["ICMP"] for p in points) == 0
    assert points[0]["time"].endswith("Z")


def test_timeseries_node_filter(client, db_session):
    setup_lab(client, db_session)
    report(client, 300)
    assert client.get("/api/telemetry/timeseries?minutes=1&bucket=60&node=node-a").json()[0]["UDP"] == 5.0
    assert client.get("/api/telemetry/timeseries?minutes=1&bucket=60&node=node-c").json()[0]["UDP"] == 0.0
    assert client.get("/api/telemetry/timeseries?minutes=1&bucket=60&node=ghost").json()[0]["UDP"] == 0.0
