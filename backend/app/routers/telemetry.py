"""Telemetry endpoints: ingest from agents (FR05, FR06) and query (FR07)."""
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, aliased

from .. import config, models, schemas
from ..database import get_db
from ..detection import peer_rule
from ..detection.engine import run_detection
from ..history import set_total, time_range
from ..security import require_api_key

router = APIRouter(prefix="/api", tags=["telemetry"])


@router.post("/telemetry", dependencies=[Depends(require_api_key)])
def ingest_telemetry(batch: schemas.TelemetryBatch, db: Session = Depends(get_db)):
    """Receive one batch of flow records from an agent and store it.

    Processing steps: (1) the reporting node must already be registered,
    (2) IPs are mapped to node ids, (3) duplicates are dropped, (4) the
    backend stamps its own receive time, (5) rows are inserted in one
    transaction.

    Duplicates: a packet between two registered nodes is seen twice, as
    "out" at the sender and as "in" at the receiver. The RECEIVER's "in"
    record is kept, because the receiver's agent is not controlled by the
    sender: a compromised node that stops its own agent still has its
    traffic recorded by the nodes it sends to. An "out" record is kept
    only when the destination is NOT a registered node, because no agent
    exists there to report it as "in".
    """
    reporter = db.scalar(select(models.Node).where(models.Node.node_name == batch.hostname))
    if reporter is None:
        raise HTTPException(status_code=404,
                            detail="Unknown node: send a heartbeat first")

    ip_to_id = {n.vpn_ip: n.node_id for n in db.scalars(select(models.Node))}
    now = models.utcnow()

    rows, skipped = [], 0
    for rec in batch.records:
        src, dst = str(rec.src_ip), str(rec.dst_ip)
        src_id, dst_id = ip_to_id.get(src), ip_to_id.get(dst)
        if rec.direction == "out" and dst_id is not None:
            skipped += 1
            continue
        rows.append(models.Telemetry(
            timestamp=now,
            source_node_id=src_id,
            destination_node_id=dst_id,
            source_ip=src,
            destination_ip=dst,
            protocol=rec.protocol,
            source_port=rec.src_port,
            destination_port=rec.dst_port,
            packet_count=rec.packet_count,
            byte_count=rec.byte_count,
            flow_duration=rec.flow_duration,
            connection_frequency=rec.connection_frequency,
        ))
    db.add_all(rows)
    db.commit()

    # FR08: analyse the sources that just sent traffic.
    detection = run_detection(db, [r.source_ip for r in rows], now)
    return {"status": "ok", "stored": len(rows), "skipped_duplicates": skipped,
            "alerts_created": detection["created"]}


@router.get("/telemetry", response_model=list[schemas.TelemetryOut])
def list_telemetry(
    response: Response,
    node: str | None = Query(None, description="Hostname seen as source or destination"),
    protocol: str | None = Query(None, description="TCP, UDP, ICMP or OTHER"),
    minutes: int | None = Query(None, ge=1, description="Only the last N minutes"),
    start: datetime | None = Query(None, description="From this time (ISO 8601, e.g. 2026-12-08T09:00:00Z)"),
    end: datetime | None = Query(None, description="Up to (not including) this time"),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0, description="Skip this many rows (paging)"),
    db: Session = Depends(get_db),
):
    """Telemetry history, newest first, with filters (FR27, FR29).
    The X-Total-Count header gives the number of matching rows."""
    start, end = time_range(start, end)
    src = aliased(models.Node)
    dst = aliased(models.Node)
    conditions = []
    if node:
        conditions.append(or_(src.node_name == node, dst.node_name == node))
    if protocol:
        conditions.append(models.Telemetry.protocol == protocol.upper())
    if minutes:
        conditions.append(models.Telemetry.timestamp >= models.utcnow() - timedelta(minutes=minutes))
    if start:
        conditions.append(models.Telemetry.timestamp >= start)
    if end:
        conditions.append(models.Telemetry.timestamp < end)

    query = (select(models.Telemetry, src.node_name, dst.node_name)
             .outerjoin(src, src.node_id == models.Telemetry.source_node_id)
             .outerjoin(dst, dst.node_id == models.Telemetry.destination_node_id)
             .where(*conditions))
    set_total(response, db.scalar(select(func.count()).select_from(query.subquery())))

    result = []
    for row, src_name, dst_name in db.execute(
            query.order_by(models.Telemetry.timestamp.desc(), models.Telemetry.telemetry_id.desc())
                 .limit(limit).offset(offset)):
        data = {c.name: getattr(row, c.name) for c in row.__table__.columns}
        data["source_node"], data["destination_node"] = src_name, dst_name
        result.append(data)
    return result


@router.get("/telemetry/summary", response_model=list[schemas.ProtocolSummary])
def telemetry_summary(minutes: int = Query(5, ge=1), db: Session = Depends(get_db)):
    """Totals per protocol over the last N minutes (FR07, FR24)."""
    since = models.utcnow() - timedelta(minutes=minutes)
    query = (select(models.Telemetry.protocol,
                    func.count(models.Telemetry.telemetry_id),
                    func.sum(models.Telemetry.packet_count),
                    func.sum(models.Telemetry.byte_count))
             .where(models.Telemetry.timestamp >= since)
             .group_by(models.Telemetry.protocol)
             .order_by(models.Telemetry.protocol))
    return [{"protocol": p, "flows": f, "packets": int(pk), "bytes": int(b)}
            for p, f, pk, b in db.execute(query)]


@router.get("/telemetry/peer-activity", response_model=schemas.PeerActivity)
def telemetry_peer_activity(
    seconds: int | None = Query(None, ge=10, le=86400,
                                description="Look-back; default = the peer rules' window"),
    db: Session = Depends(get_db),
):
    """FR11: for every source, how many different peers it contacted and how
    many new TCP connection attempts it made, with the two thresholds."""
    seconds = seconds or config.PEER_WINDOW_SECONDS
    return {"window_seconds": seconds,
            "fanout_threshold": config.PEER_FANOUT_THRESHOLD,
            "connection_threshold": config.CONNECTION_ATTEMPT_THRESHOLD,
            "rule_window_seconds": config.PEER_WINDOW_SECONDS,
            "sources": peer_rule.peer_activity(db, models.utcnow(), seconds)}


@router.get("/telemetry/timeseries", response_model=list[schemas.TrafficPoint])
def telemetry_timeseries(
    minutes: int = Query(15, ge=1, le=1440, description="How far back to go"),
    bucket: int = Query(30, ge=5, le=86400, description="Bucket size in seconds"),
    node: str | None = Query(None, description="Only traffic to or from this hostname"),
    start: datetime | None = Query(None, description="History: from this time (instead of minutes)"),
    end: datetime | None = Query(None, description="History: up to this time (default now)"),
    db: Session = Depends(get_db),
):
    """Packets per second per protocol over time, for the traffic charts (FR24, FR27).

    Every bucket is returned, including empty ones, so the chart has no gaps.
    For a long history range the buckets are made larger (at most 500 points).
    """
    start, end = time_range(start, end)
    end = end or models.utcnow()
    start = start or end - timedelta(minutes=minutes)
    seconds = int((end - start).total_seconds())
    bucket = max(bucket, -(-seconds // 500))
    count = max(1, -(-seconds // bucket))       # ceiling division
    points = [{"time": start + timedelta(seconds=i * bucket),
               "TCP": 0.0, "UDP": 0.0, "ICMP": 0.0, "OTHER": 0.0} for i in range(count)]

    query = (select(models.Telemetry.timestamp, models.Telemetry.protocol,
                    models.Telemetry.packet_count)
             .where(models.Telemetry.timestamp >= start, models.Telemetry.timestamp < end))
    if node:
        node_id = db.scalar(select(models.Node.node_id).where(models.Node.node_name == node))
        if node_id is None:
            return points
        query = query.where(or_(models.Telemetry.source_node_id == node_id,
                                models.Telemetry.destination_node_id == node_id))

    for timestamp, protocol, packets in db.execute(query):
        index = min(int((timestamp - start).total_seconds() // bucket), count - 1)
        points[index][protocol] += packets
    for point in points:
        for protocol in ("TCP", "UDP", "ICMP", "OTHER"):
            point[protocol] = round(point[protocol] / bucket, 2)
    return points
