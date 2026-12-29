"""Node monitoring endpoints: heartbeat, node list, node details."""
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import config, models, schemas
from ..database import get_db
from ..security import require_api_key

router = APIRouter(prefix="/api", tags=["nodes"])


def refresh_statuses(db: Session) -> None:
    """Set every node's stored status from its last heartbeat (FR03).

    A node is "online" if its last heartbeat is newer than the timeout,
    otherwise "offline". Called whenever nodes are read, so the status
    column in the database always matches what the API reports.
    """
    cutoff = models.utcnow() - timedelta(seconds=config.HEARTBEAT_TIMEOUT_SECONDS)
    changed = False
    for node in db.scalars(select(models.Node)):
        status = "online" if node.last_seen >= cutoff else "offline"
        if node.status != status:
            node.status = status
            changed = True
    if changed:
        db.commit()


def to_summary(node: models.Node) -> dict:
    # The API keeps the field names the agent and the tested Stage 1 views
    # already use (id, hostname, mesh_ip); the database uses the FYP names.
    return {
        "id": node.node_id,
        "hostname": node.node_name,
        "mesh_ip": node.vpn_ip,
        "status": node.status,
        "last_seen": node.last_seen,
        "peer_count": len(node.peers or []),
    }


@router.post("/heartbeat", dependencies=[Depends(require_api_key)])
def receive_heartbeat(data: schemas.HeartbeatIn, db: Session = Depends(get_db)):
    """Register a new node, or refresh a known node."""
    node = db.scalar(select(models.Node).where(models.Node.node_name == data.hostname))
    if node is None:
        node = models.Node(node_name=data.hostname)
        db.add(node)

    node.vpn_ip = str(data.mesh_ip)
    node.os = data.os
    node.tailscale_version = data.tailscale_version
    node.peers = [p.model_dump() for p in data.peers]
    if data.lan_ips:
        node.lan_ips = data.lan_ips
    node.status = "online"
    node.last_seen = models.utcnow()
    db.commit()
    return {"status": "ok", "node_id": node.node_id}


@router.get("/nodes", response_model=list[schemas.NodeSummary])
def list_nodes(db: Session = Depends(get_db)):
    """FR01: view all mesh nodes with their online/offline status."""
    refresh_statuses(db)
    nodes = db.scalars(select(models.Node).order_by(models.Node.node_name)).all()
    return [to_summary(n) for n in nodes]


@router.get("/nodes/{node_id}", response_model=schemas.NodeDetail)
def get_node(node_id: int, db: Session = Depends(get_db)):
    """FR02: view the details of one node."""
    refresh_statuses(db)
    node = db.get(models.Node, node_id)
    if node is None:
        raise HTTPException(status_code=404, detail="Node not found")
    age = models.utcnow() - node.last_seen
    return {
        **to_summary(node),
        "os": node.os,
        "tailscale_version": node.tailscale_version,
        "first_seen": node.created_at,
        "seconds_since_last_seen": int(age.total_seconds()),
        "peers": node.peers or [],
    }
