"""Alert endpoints: recent alerts, details, history with filters, status."""
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import models, schemas
from ..database import get_db
from ..detection.engine import category_of
from ..history import set_total, time_range

router = APIRouter(prefix="/api", tags=["alerts"])


def to_out(alert: models.Alert, node: models.Node | None) -> dict:
    return {
        "alert_id": alert.alert_id, "node_id": alert.node_id,
        "node_name": node.node_name if node else None, "source_ip": alert.source_ip,
        "simulation_id": alert.simulation_id, "alert_type": alert.alert_type,
        "category": category_of(alert.alert_type), "severity": alert.severity,
        "observed_value": alert.observed_value, "description": alert.description,
        "status": alert.status, "detected_at": alert.detected_at,
    }


@router.get("/alerts", response_model=list[schemas.AlertOut])
def list_alerts(
    response: Response,
    severity: str | None = Query(None, description="low, medium, high or critical"),
    status: str | None = Query(None, description="open, acknowledged or resolved"),
    node: str | None = Query(None, description="Node hostname"),
    alert_type: str | None = Query(None, description="e.g. ABNORMAL_UDP_TRAFFIC"),
    minutes: int | None = Query(None, ge=1, description="Only the last N minutes"),
    start: datetime | None = Query(None, description="From this time (ISO 8601)"),
    end: datetime | None = Query(None, description="Up to (not including) this time"),
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0, description="Skip this many rows (paging)"),
    db: Session = Depends(get_db),
):
    """FR16 recent alerts and FR18/FR28 alert history, newest first (FR29 filters).
    The X-Total-Count header gives the number of matching alerts."""
    start, end = time_range(start, end)
    conditions = []
    if severity:
        conditions.append(models.Alert.severity == severity.lower())
    if status:
        conditions.append(models.Alert.status == status.lower())
    if node:
        conditions.append(models.Node.node_name == node)
    if alert_type:
        conditions.append(models.Alert.alert_type == alert_type.upper())
    if minutes:
        conditions.append(models.Alert.detected_at >= models.utcnow() - timedelta(minutes=minutes))
    if start:
        conditions.append(models.Alert.detected_at >= start)
    if end:
        conditions.append(models.Alert.detected_at < end)

    query = (select(models.Alert, models.Node)
             .outerjoin(models.Node, models.Node.node_id == models.Alert.node_id)
             .where(*conditions))
    set_total(response, db.scalar(select(func.count()).select_from(query.subquery())))
    rows = db.execute(query.order_by(models.Alert.detected_at.desc(), models.Alert.alert_id.desc())
                           .limit(limit).offset(offset))
    return [to_out(alert, node) for alert, node in rows]


@router.get("/alerts/{alert_id}", response_model=schemas.AlertDetail)
def get_alert(alert_id: int, db: Session = Depends(get_db)):
    """FR17: details of one alert, with the simulation that caused it if any."""
    alert = db.get(models.Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    node = db.get(models.Node, alert.node_id) if alert.node_id else None
    simulation = None
    if alert.simulation_id:
        sim = db.get(models.ThreatSimulation, alert.simulation_id)
        simulation = {
            "simulation_id": sim.simulation_id, "simulation_type": sim.simulation_type,
            "source_node": db.get(models.Node, sim.source_node_id).node_name,
            "target_node": (db.get(models.Node, sim.target_node_id).node_name
                            if sim.target_node_id else "control server"),
            "start_time": sim.start_time, "end_time": sim.end_time,
            "expected_event": sim.expected_event, "status": sim.status,
        }
    return {**to_out(alert, node), "node_vpn_ip": node.vpn_ip if node else None,
            "simulation": simulation}


@router.patch("/alerts/{alert_id}", response_model=schemas.AlertOut)
def update_alert_status(alert_id: int, update: schemas.AlertStatusUpdate,
                        db: Session = Depends(get_db)):
    """Mark an alert acknowledged or resolved (alert management)."""
    alert = db.get(models.Alert, alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.status = update.status
    db.commit()
    return to_out(alert, db.get(models.Node, alert.node_id) if alert.node_id else None)
