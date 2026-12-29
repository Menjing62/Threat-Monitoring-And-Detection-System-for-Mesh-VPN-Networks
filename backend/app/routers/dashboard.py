"""Dashboard summary endpoint (FR23, FR25)."""
from datetime import timedelta

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import models, schemas
from ..database import get_db
from .alerts import to_out
from .nodes import refresh_statuses

router = APIRouter(prefix="/api", tags=["dashboard"])


@router.get("/dashboard/summary", response_model=schemas.DashboardSummary)
def dashboard_summary(db: Session = Depends(get_db)):
    refresh_statuses(db)
    now = models.utcnow()

    statuses = db.scalars(select(models.Node.status)).all()
    online = statuses.count("online")

    flows, packets, byte_total = db.execute(
        select(func.count(models.Telemetry.telemetry_id),
               func.coalesce(func.sum(models.Telemetry.packet_count), 0),
               func.coalesce(func.sum(models.Telemetry.byte_count), 0))
        .where(models.Telemetry.timestamp >= now - timedelta(minutes=5))).one()

    open_by_severity = {s: 0 for s in models.SEVERITIES}
    for severity, n in db.execute(select(models.Alert.severity, func.count())
                                  .where(models.Alert.status == "open")
                                  .group_by(models.Alert.severity)):
        open_by_severity[severity] = n
    last_24h = db.scalar(select(func.count(models.Alert.alert_id))
                         .where(models.Alert.detected_at >= now - timedelta(hours=24)))

    recent = db.execute(select(models.Alert, models.Node)
                        .outerjoin(models.Node, models.Node.node_id == models.Alert.node_id)
                        .order_by(models.Alert.detected_at.desc(), models.Alert.alert_id.desc())
                        .limit(5))

    return {
        "generated_at": now,
        "nodes": {"total": len(statuses), "online": online, "offline": len(statuses) - online},
        "traffic_last_5_min": {"flows": flows, "packets": packets, "bytes": byte_total},
        "alerts": {"open": sum(open_by_severity.values()), "last_24h": last_24h,
                   "open_by_severity": open_by_severity},
        "recent_alerts": [to_out(alert, node) for alert, node in recent],
    }
