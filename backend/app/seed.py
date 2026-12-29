"""Insert SAMPLE development data (Node, Telemetry, ThreatSimulation, Alert).

Everything inserted here is invented, for developing the dashboard and for
screenshots. It is NOT real telemetry. Use a separate database file so the
sample rows never mix with the data collected from your lab:

    DATABASE_URL=sqlite:///./sample.db python -m app.seed

The seed does nothing if the nodes table already contains rows.
"""
import random
from datetime import timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import models
from .database import Base, SessionLocal, engine
from .models import utcnow

NODES = [("node-a", "100.64.0.1", "online"), ("node-b", "100.64.0.2", "online"),
         ("node-c", "100.64.0.3", "online"), ("sim-node", "100.64.0.4", "offline")]


def seed(db: Session):
    """Insert the sample data. Returns row counts, or None if skipped."""
    if db.scalar(select(func.count(models.Node.node_id))):
        return None
    rng = random.Random(42)            # fixed seed: same sample data every time
    now = utcnow()

    nodes = {}
    for name, ip, status in NODES:
        nodes[name] = models.Node(node_name=name, vpn_ip=ip, status=status, os="linux",
                                  tailscale_version="1.104.7", peers=[],
                                  created_at=now - timedelta(days=2),
                                  last_seen=now if status == "online" else now - timedelta(minutes=10))
        db.add(nodes[name])
    db.flush()                          # assigns node_id values
    ip = {name: n.vpn_ip for name, n in nodes.items()}
    nid = {name: n.node_id for name, n in nodes.items()}

    def flow(window, src, dst, proto, sport, dport, packets, size, freq=0):
        db.add(models.Telemetry(
            timestamp=now - timedelta(seconds=5 * window),
            source_node_id=nid[src], destination_node_id=nid[dst],
            source_ip=ip[src], destination_ip=ip[dst], protocol=proto,
            source_port=sport, destination_port=dport, packet_count=packets,
            byte_count=packets * size, flow_duration=round(rng.uniform(3.5, 5.0), 3),
            connection_frequency=freq))

    for w in range(12, 0, -1):          # 12 windows of 5 seconds, oldest first
        flow(w, "node-a", "node-b", "UDP", 40000 + w, 5001, rng.randint(30, 60), 150)
        flow(w, "node-b", "node-c", "TCP", 50000 + w, 22, rng.randint(20, 80), 90, freq=rng.randint(0, 2))
        flow(w, "node-a", "node-c", "ICMP", 0, 0, rng.randint(4, 6), 84)
    for w in (4, 3, 2):                 # the sample "UDP burst" from sim-node
        flow(w, "sim-node", "node-b", "UDP", 41000, 9000, rng.randint(4000, 5000), 1200)

    sim = models.ThreatSimulation(
        simulation_type="udp_burst", source_node_id=nid["sim-node"],
        target_node_id=nid["node-b"], start_time=now - timedelta(seconds=22),
        end_time=now - timedelta(seconds=8), expected_event="ABNORMAL_UDP_TRAFFIC",
        status="completed", rate_pps=900, duration_seconds=14,
        requested_at=now - timedelta(seconds=25), packets_sent=12600,
        result_message="SAMPLE: sent 12600 packets to node-b (100.64.0.2)")
    db.add(sim)
    db.flush()

    db.add_all([
        models.Alert(node_id=nid["sim-node"], simulation_id=sim.simulation_id,
                     alert_type="ABNORMAL_UDP_TRAFFIC", severity="high", observed_value=900.0,
                     description="SAMPLE: UDP rate 900 packets/s from sim-node exceeded the 500 packets/s threshold.",
                     status="open", detected_at=now - timedelta(seconds=12)),
        models.Alert(node_id=nid["node-a"], simulation_id=None,
                     alert_type="ABNORMAL_UDP_TRAFFIC", severity="medium", observed_value=620.0,
                     description="SAMPLE: UDP rate 620 packets/s from node-a exceeded the 500 packets/s threshold.",
                     status="acknowledged", detected_at=now - timedelta(hours=2)),
        models.Alert(node_id=nid["node-c"], simulation_id=None,
                     alert_type="REPEATED_AUTH_FAILURE", severity="low", observed_value=3.0,
                     description="SAMPLE: 3 failed authentication events for node-c within 60 seconds.",
                     status="resolved", detected_at=now - timedelta(days=1)),
    ])
    db.commit()
    return {name: db.scalar(select(func.count()).select_from(table)) for name, table in
            (("nodes", models.Node), ("telemetry", models.Telemetry),
             ("threat_simulations", models.ThreatSimulation), ("alerts", models.Alert))}


def main():
    Base.metadata.create_all(bind=engine)
    with SessionLocal() as db:
        counts = seed(db)
    print("Nodes table is not empty - nothing inserted." if counts is None
          else f"Sample data inserted: {counts}")


if __name__ == "__main__":
    main()
