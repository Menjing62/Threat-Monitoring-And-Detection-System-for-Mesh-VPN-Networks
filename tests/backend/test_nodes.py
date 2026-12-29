"""Node monitoring API (FR01, FR02, FR03) - automated versions of T1.1-T1.8."""
from datetime import timedelta

from sqlalchemy import func, select

from app import models
from conftest import KEY


def beat(client, name="node-a", ip="100.64.0.1", **extra):
    return client.post("/api/heartbeat", headers=KEY,
                       json={"hostname": name, "mesh_ip": ip, **extra})


def test_heartbeat_requires_api_key(client):
    r = client.post("/api/heartbeat", json={"hostname": "node-a", "mesh_ip": "100.64.0.1"})
    assert r.status_code == 401                                     # T1.7


def test_heartbeat_rejects_invalid_ip(client):
    assert beat(client, ip="not-an-ip").status_code == 422


def test_heartbeat_registers_node_once(client, db_session):
    first = beat(client).json()["node_id"]
    second = beat(client).json()["node_id"]
    assert first == second                                          # same id on repeat (T1.6)
    assert db_session.scalar(select(func.count(models.Node.node_id))) == 1


def test_list_nodes_online(client):                                 # T1.3
    beat(client, "node-a", "100.64.0.1")
    beat(client, "node-b", "100.64.0.2")
    nodes = client.get("/api/nodes").json()
    assert [(n["hostname"], n["mesh_ip"], n["status"]) for n in nodes] == [
        ("node-a", "100.64.0.1", "online"), ("node-b", "100.64.0.2", "online")]


def test_node_details_include_peers(client):                        # T1.4
    node_id = beat(client, os="linux", tailscale_version="1.104.7", peers=[
        {"hostname": "node-b", "mesh_ip": "100.64.0.2", "online": True}]).json()["node_id"]
    d = client.get(f"/api/nodes/{node_id}").json()
    assert d["os"] == "linux" and d["tailscale_version"] == "1.104.7"
    assert d["peers"][0]["hostname"] == "node-b" and d["peer_count"] == 1


def test_unknown_node_404(client):                                  # T1.8
    assert client.get("/api/nodes/99").status_code == 404


def test_node_goes_offline_then_recovers(client, db_session):       # T1.5, T1.6
    beat(client)
    node = db_session.scalar(select(models.Node))
    node.last_seen = models.utcnow() - timedelta(seconds=60)
    db_session.commit()

    assert client.get("/api/nodes").json()[0]["status"] == "offline"
    db_session.expire_all()
    assert db_session.scalar(select(models.Node.status)) == "offline"   # stored in the database too

    beat(client)
    assert client.get("/api/nodes").json()[0]["status"] == "online"


def test_recent_node_stays_online(client, db_session):
    beat(client)
    node = db_session.scalar(select(models.Node))
    node.last_seen = models.utcnow() - timedelta(seconds=20)         # inside the 30 s timeout
    db_session.commit()
    assert client.get("/api/nodes").json()[0]["status"] == "online"
