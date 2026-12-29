"""Historical data: date ranges, filters and paging (FR27, FR28, FR29)."""
from datetime import timedelta

import pytest
from sqlalchemy import select

from app import models
from conftest import KEY


@pytest.fixture()
def history(client, db_session):
    """Two nodes, 30 telemetry rows one hour apart, 6 alerts one day apart."""
    for name, ip in (("node-a", "100.64.0.1"), ("node-b", "100.64.0.2")):
        client.post("/api/heartbeat", headers=KEY, json={"hostname": name, "mesh_ip": ip})
    ids = {n.node_name: n.node_id for n in db_session.scalars(select(models.Node))}
    now = models.utcnow().replace(microsecond=0)
    for h in range(30):
        db_session.add(models.Telemetry(
            timestamp=now - timedelta(hours=h), source_node_id=ids["node-a"],
            destination_node_id=ids["node-b"], source_ip="100.64.0.1", destination_ip="100.64.0.2",
            protocol="UDP" if h % 2 else "TCP", packet_count=10 + h, byte_count=1000))
    for d, sev in enumerate(["low", "medium", "high", "critical", "low", "medium"]):
        db_session.add(models.Alert(node_id=ids["node-a"] if d < 4 else ids["node-b"],
                                    alert_type="ABNORMAL_UDP_TRAFFIC", severity=sev,
                                    observed_value=600, detected_at=now - timedelta(days=d)))
    db_session.commit()
    return client, now


def iso(t):
    return t.isoformat() + "Z"


def test_telemetry_total_and_paging(history):
    client, _ = history
    first = client.get("/api/telemetry?limit=10")
    assert first.headers["X-Total-Count"] == "30" and len(first.json()) == 10
    page3 = client.get("/api/telemetry?limit=10&offset=20").json()
    assert len(page3) == 10 and page3[-1]["packet_count"] == 39      # the oldest row
    ids = {r["telemetry_id"] for r in first.json()} | {r["telemetry_id"] for r in page3}
    assert len(ids) == 20                                             # no overlap


def test_telemetry_date_range(history):
    client, now = history
    r = client.get(f"/api/telemetry?start={iso(now - timedelta(hours=5, minutes=30))}&end={iso(now)}")
    # rows at 1..5 hours ago; "end" excludes the row at exactly now
    assert r.headers["X-Total-Count"] == "5"
    assert sorted(x["packet_count"] for x in r.json()) == [11, 12, 13, 14, 15]


def test_local_time_with_offset_is_converted(history):
    client, now = history
    local = (now + timedelta(hours=8) - timedelta(hours=2, minutes=30)).isoformat() + "+08:00"
    r = client.get("/api/telemetry", params={"start": local})
    assert r.headers["X-Total-Count"] == "3"                          # 0, 1 and 2 hours ago


def test_telemetry_range_and_filter_combined(history):
    client, now = history
    r = client.get(f"/api/telemetry?protocol=UDP&start={iso(now - timedelta(hours=10, minutes=30))}")
    assert r.headers["X-Total-Count"] == "5"                          # 1,3,5,7,9 hours ago


def test_bad_range_rejected(history):
    client, now = history
    assert client.get(f"/api/telemetry?start={iso(now)}&end={iso(now - timedelta(hours=1))}").status_code == 422
    assert client.get("/api/alerts?start=yesterday").status_code == 422


def test_alert_history(history):
    client, now = history
    r = client.get(f"/api/alerts?start={iso(now - timedelta(days=2, hours=12))}")
    assert r.headers["X-Total-Count"] == "3"
    assert client.get("/api/alerts?node=node-b").headers["X-Total-Count"] == "2"
    r = client.get(f"/api/alerts?severity=low&end={iso(now - timedelta(hours=1))}")
    assert [a["severity"] for a in r.json()] == ["low"]               # only the one 4 days ago
    page2 = client.get("/api/alerts?limit=4&offset=4").json()
    assert len(page2) == 2


def test_timeseries_history_range(history):
    client, now = history
    points = client.get(f"/api/telemetry/timeseries?start={iso(now - timedelta(days=1))}"
                        f"&end={iso(now)}&bucket=3600").json()
    assert len(points) == 24
    assert sum(p["UDP"] + p["TCP"] for p in points) > 0


def test_timeseries_long_range_is_capped(history):
    client, now = history
    points = client.get(f"/api/telemetry/timeseries?start={iso(now - timedelta(days=30))}"
                        f"&end={iso(now)}&bucket=30").json()
    assert len(points) <= 500
