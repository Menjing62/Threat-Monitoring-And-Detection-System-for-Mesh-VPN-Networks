"""Authentication events from the Headscale log (FR10)."""
from datetime import timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import models, schemas
from ..database import get_db
from ..detection.auth_rule import node_for_lan_ip
from ..detection.engine import run_auth_detection
from ..security import require_api_key

router = APIRouter(prefix="/api", tags=["authentication"])


@router.post("/auth-events", dependencies=[Depends(require_api_key)])
def ingest_auth_events(batch: schemas.AuthEventBatch, db: Session = Depends(get_db)):
    """Store registration requests sent by the auth watcher, then check them."""
    now = models.utcnow()
    for event in batch.events:
        ip = str(event.source_ip)
        node = node_for_lan_ip(db, ip)
        db.add(models.AuthEvent(timestamp=now, source_ip=ip, event_type=event.event_type,
                                http_status=event.http_status,
                                node_id=node.node_id if node else None))
    db.commit()
    detection = run_auth_detection(db, [str(e.source_ip) for e in batch.events], now)
    return {"status": "ok", "stored": len(batch.events), "alerts_created": detection["created"]}


@router.get("/auth-events/summary", response_model=list[schemas.AuthSourceSummary])
def auth_event_summary(minutes: int = Query(15, ge=1, le=10080), db: Session = Depends(get_db)):
    """Registration requests per source address in the last N minutes."""
    since = models.utcnow() - timedelta(minutes=minutes)
    rows = db.execute(
        select(models.AuthEvent.source_ip, func.count(models.AuthEvent.auth_event_id),
               func.max(models.AuthEvent.timestamp))
        .where(models.AuthEvent.timestamp >= since)
        .group_by(models.AuthEvent.source_ip)
        .order_by(func.count(models.AuthEvent.auth_event_id).desc()))
    result = []
    for ip, count, last in rows:
        node = node_for_lan_ip(db, ip)
        result.append({"source_ip": ip, "node_name": node.node_name if node else None,
                       "requests": count, "last_seen": last})
    return result
