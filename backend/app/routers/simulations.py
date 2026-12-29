"""Controlled laboratory threat simulations (FR19, FR20, FR22).

How a run works:
  1. The dashboard asks for a run (POST /api/simulations, needs the operator key).
     The backend checks it and stores it as "pending".
  2. The runner on sim-node polls POST /api/simulations/claim with the API key.
     It gets the pending run, which becomes "running".
  3. The runner re-checks every safety rule itself, generates the limited
     lab traffic (UDP burst, refused joins, peer sweep or connection attempts),
     then reports the result (PATCH /api/simulations/{id}/result).
The backend never connects to sim-node; sim-node only makes outgoing requests.
"""
from datetime import timedelta

from fastapi import APIRouter, Depends, Header, HTTPException, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import config, models, schemas
from ..database import get_db
from ..detection import auth_rule, peer_rule, udp_rule
from ..security import require_api_key
from .alerts import to_out as alert_to_out
from .nodes import refresh_statuses

router = APIRouter(prefix="/api", tags=["simulations"])

# Latest report from each runner, kept in memory. Runners report every 5 s,
# so after a backend restart this refills within seconds.
RUNNERS: dict[str, dict] = {}


def runner_online(runner: dict) -> bool:
    age = models.utcnow() - runner["last_seen"]
    return age <= timedelta(seconds=config.RUNNER_TIMEOUT_SECONDS)


def require_operator_key(x_operator_key: str = Header(default="")):
    if x_operator_key != config.SIMULATION_OPERATOR_KEY:
        raise HTTPException(status_code=403, detail="Wrong or missing operator key")


def refresh_simulations(db: Session) -> None:
    """Mark runs that were never picked up, or never reported back, as failed."""
    now = models.utcnow()
    changed = False
    for sim in db.scalars(select(models.ThreatSimulation)
                          .where(models.ThreatSimulation.status.in_(("pending", "running")))):
        if sim.status == "pending" and now - sim.requested_at > timedelta(seconds=config.PENDING_TIMEOUT_SECONDS):
            sim.status, sim.end_time = "failed", now
            sim.result_message = f"The runner did not start it within {config.PENDING_TIMEOUT_SECONDS} s."
            changed = True
        elif sim.status == "running" and now - sim.start_time > timedelta(
                seconds=planned_seconds(sim) + config.RESULT_GRACE_SECONDS):
            sim.status, sim.end_time = "failed", now
            sim.result_message = "No result was received from the runner."
            changed = True
    if changed:
        db.commit()


def planned_seconds(sim: models.ThreatSimulation) -> int:
    """How long a run should take at most."""
    if sim.simulation_type == "failed_auth":
        return sim.attempts * sim.duration_seconds + 15   # + starting the temporary client
    return sim.duration_seconds


def require_peer_support(runner: dict, source: str) -> None:
    if not runner.get("max_connection_rate"):
        raise HTTPException(409, f"The runner on {source} does not offer peer-behaviour "
                                 "simulations (update simulate.py on it)")


def check_allowlisted_target(db: Session, runner: dict, name: str, source: models.Node) -> models.Node:
    """The backend's own checks on one target: in the runner's allowlist, a
    registered online node, same mesh IP, not the source itself."""
    allowed = {t["name"]: t["mesh_ip"] for t in runner["allowed_targets"]}
    if name not in allowed:
        raise HTTPException(422, f"{name or 'No target'} is not in the runner's allowlist")
    target = db.scalar(select(models.Node).where(models.Node.node_name == name))
    if target is None or target.status != "online":
        raise HTTPException(409, f"{name} is not an online registered node")
    if target.vpn_ip != allowed[name]:
        raise HTTPException(409, f"Allowlist IP {allowed[name]} does not match "
                                 f"{name}'s mesh IP {target.vpn_ip}")
    if target.node_id == source.node_id:
        raise HTTPException(422, "Source and target must be different nodes")
    return target


def describe(db: Session, sim: models.ThreatSimulation, alerts: list) -> dict:
    """Turn a run and its linked alerts into the API shape, with the outcome."""
    source = db.get(models.Node, sim.source_node_id)
    target = db.get(models.Node, sim.target_node_id) if sim.target_node_id else None
    if target:
        target_name = target.node_name
    elif sim.simulation_type == "peer_sweep":
        target_name = f"{sim.attempts} allowlisted peer(s)"
    else:
        target_name = "control server"
    detected = bool(alerts)
    first = min((a.detected_at for a in alerts), default=None)
    if sim.status in ("pending", "running"):
        outcome = "in progress"
    elif sim.status != "completed":
        outcome = "not run"
    elif sim.expected_event == "NO_ALERT":
        outcome = "unexpected alert" if detected else "as expected"
    else:
        outcome = "as expected" if detected else "missed"
    return {
        "simulation_id": sim.simulation_id, "simulation_type": sim.simulation_type,
        "source_node": source.node_name,
        "target_node": target_name,
        "target_ip": target.vpn_ip if target else "", "rate_pps": sim.rate_pps,
        "duration_seconds": sim.duration_seconds, "attempts": sim.attempts,
        "requested_at": sim.requested_at,
        "start_time": None if sim.status == "pending" else sim.start_time,
        "end_time": sim.end_time, "status": sim.status,
        "expected_event": sim.expected_event, "packets_sent": sim.packets_sent,
        "result_message": sim.result_message,
        "alert_ids": [a.alert_id for a in alerts], "detected": detected,
        "time_to_detect_seconds": (round((first - sim.start_time).total_seconds(), 1)
                                   if first and sim.status != "pending" else None),
        "outcome": outcome,
    }


def linked_alerts(db: Session, simulation_ids: list[int]) -> dict[int, list]:
    result = {sid: [] for sid in simulation_ids}
    if simulation_ids:
        for alert in db.scalars(select(models.Alert)
                                .where(models.Alert.simulation_id.in_(simulation_ids))
                                .order_by(models.Alert.detected_at)):
            result[alert.simulation_id].append(alert)
    return result


# ------------------------------------------------------------- runner side

@router.post("/simulation-runner/heartbeat", dependencies=[Depends(require_api_key)])
def runner_heartbeat(data: schemas.RunnerHeartbeat):
    RUNNERS[data.node_name] = {
        "node_name": data.node_name, "last_seen": models.utcnow(),
        "allowed_targets": [{"name": t.name, "mesh_ip": str(t.mesh_ip)} for t in data.allowed_targets],
        "max_rate_pps": data.max_rate_pps, "max_duration_seconds": data.max_duration_seconds,
        "login_server": data.login_server, "max_auth_attempts": data.max_auth_attempts,
        "max_connection_rate": data.max_connection_rate,
    }
    return {"status": "ok"}


@router.post("/simulations/claim", dependencies=[Depends(require_api_key)],
             response_model=schemas.SimulationJob | None,
             responses={204: {"description": "Nothing waiting"}})
def claim_simulation(data: schemas.SimulationClaim, db: Session = Depends(get_db)):
    """The runner takes the oldest pending run for its own node."""
    refresh_simulations(db)
    sim = db.scalar(select(models.ThreatSimulation)
                    .join(models.Node, models.Node.node_id == models.ThreatSimulation.source_node_id)
                    .where(models.Node.node_name == data.node_name,
                           models.ThreatSimulation.status == "pending")
                    .order_by(models.ThreatSimulation.requested_at))
    if sim is None:
        return Response(status_code=204)
    sim.status = "running"
    sim.start_time = models.utcnow()
    db.commit()
    return {"simulation_id": sim.simulation_id, "simulation_type": sim.simulation_type,
            "target_node": (db.get(models.Node, sim.target_node_id).node_name
                            if sim.target_node_id else None),
            "rate_pps": sim.rate_pps, "duration_seconds": sim.duration_seconds,
            "attempts": sim.attempts}


@router.patch("/simulations/{simulation_id}/result", dependencies=[Depends(require_api_key)])
def report_result(simulation_id: int, result: schemas.SimulationResult, db: Session = Depends(get_db)):
    """FR22: record the end time and result of a run."""
    sim = db.get(models.ThreatSimulation, simulation_id)
    if sim is None:
        raise HTTPException(status_code=404, detail="Simulation not found")
    if sim.status != "running":
        raise HTTPException(status_code=409, detail=f"Simulation is {sim.status}, not running")
    sim.status = result.status
    sim.end_time = models.utcnow()
    sim.packets_sent = result.packets_sent
    sim.result_message = result.message
    db.commit()
    return {"status": "ok"}


# ---------------------------------------------------------- dashboard side

@router.get("/simulation-runner", response_model=schemas.RunnerStatus)
def runner_status():
    return {
        "runners": [{**r, "online": runner_online(r)} for r in RUNNERS.values()],
        "udp_threshold_pps": config.UDP_RATE_THRESHOLD_PPS,
        "max_rate_pps": config.SIM_MAX_RATE_PPS,
        "max_duration_seconds": config.SIM_MAX_DURATION_SECONDS,
        "peer_window_seconds": config.PEER_WINDOW_SECONDS,
        "peer_fanout_threshold": config.PEER_FANOUT_THRESHOLD,
        "connection_attempt_threshold": config.CONNECTION_ATTEMPT_THRESHOLD,
        "max_connection_rate": config.SIM_MAX_CONNECTION_RATE,
    }


@router.post("/simulations", response_model=schemas.SimulationOut, status_code=201,
             dependencies=[Depends(require_operator_key)])
def request_simulation(req: schemas.SimulationRequest, db: Session = Depends(get_db)):
    """FR19: ask the runner to execute a laboratory simulation."""
    refresh_statuses(db)
    refresh_simulations(db)

    runner = RUNNERS.get(req.source)
    if runner is None or not runner_online(runner):
        raise HTTPException(409, f"The simulation runner on {req.source} is offline")
    source = db.scalar(select(models.Node).where(models.Node.node_name == req.source))
    if source is None:
        raise HTTPException(409, f"{req.source} is not a registered node")

    max_duration = min(config.SIM_MAX_DURATION_SECONDS, runner["max_duration_seconds"])
    attempts = 0
    if req.simulation_type == "failed_auth":
        target, expected, rate = None, auth_rule.ALERT_TYPE, 0
        if not runner.get("login_server") or not runner.get("max_auth_attempts"):
            raise HTTPException(409, f"The runner on {req.source} is not set up for "
                                     "failed-authentication simulations")
        max_attempts = min(config.SIM_MAX_AUTH_ATTEMPTS, runner["max_auth_attempts"])
        if not 1 <= req.attempts <= max_attempts:
            raise HTTPException(422, f"Attempts must be 1-{max_attempts}")
        if not 5 <= req.duration_seconds <= config.SIM_MAX_AUTH_TIMEOUT_SECONDS:
            raise HTTPException(422, "Each attempt's timeout must be "
                                     f"5-{config.SIM_MAX_AUTH_TIMEOUT_SECONDS} s")
        attempts = req.attempts
    elif req.simulation_type == "peer_sweep":
        # FR11: contact the first `peers` nodes of the runner's allowlist.
        require_peer_support(runner, req.source)
        names = sorted(t["name"] for t in runner["allowed_targets"])
        if not 1 <= req.peers <= len(names):
            raise HTTPException(422, f"Peers must be 1-{len(names)} (the runner's allowlist)")
        if req.duration_seconds > max_duration:
            raise HTTPException(422, f"Duration is limited to {max_duration} s")
        for name in names[:req.peers]:
            check_allowlisted_target(db, runner, name, source)
        target, rate, attempts = None, req.peers, req.peers
        expected = (peer_rule.FANOUT_ALERT_TYPE if req.peers >= config.PEER_FANOUT_THRESHOLD
                    else "NO_ALERT")
    else:
        target = check_allowlisted_target(db, runner, req.target, source)
        if req.duration_seconds > max_duration:
            raise HTTPException(422, f"Duration is limited to {max_duration} s")
        rate = req.rate_pps
        if req.simulation_type == "connection_flood":
            require_peer_support(runner, req.source)
            max_rate = min(config.SIM_MAX_CONNECTION_RATE, runner["max_connection_rate"])
            if not 1 <= rate <= max_rate:
                raise HTTPException(422, f"Rate must be 1-{max_rate} connection attempts/s")
            # All attempts fall inside one peer window (duration <= window).
            expected = (peer_rule.CONNECTION_ALERT_TYPE
                        if rate * req.duration_seconds >= config.CONNECTION_ATTEMPT_THRESHOLD
                        else "NO_ALERT")
        else:
            max_rate = min(config.SIM_MAX_RATE_PPS, runner["max_rate_pps"])
            if not 1 <= rate <= max_rate:
                raise HTTPException(422, f"Rate must be 1-{max_rate} packets/s")
            expected = udp_rule.ALERT_TYPE if rate > config.UDP_RATE_THRESHOLD_PPS else "NO_ALERT"

    active = db.scalar(select(models.ThreatSimulation)
                       .where(models.ThreatSimulation.status.in_(("pending", "running"))))
    if active is not None:
        raise HTTPException(409, f"Simulation #{active.simulation_id} is still {active.status}")

    sim = models.ThreatSimulation(
        simulation_type=req.simulation_type, source_node_id=source.node_id,
        target_node_id=target.node_id if target else None, expected_event=expected,
        status="pending", rate_pps=rate, duration_seconds=req.duration_seconds,
        attempts=attempts)
    db.add(sim)
    db.commit()
    return describe(db, sim, [])


@router.get("/simulations", response_model=list[schemas.SimulationOut])
def list_simulations(limit: int = 50, db: Session = Depends(get_db)):
    """FR22: every run with its start, end, result and detection outcome."""
    refresh_simulations(db)
    sims = db.scalars(select(models.ThreatSimulation)
                      .order_by(models.ThreatSimulation.simulation_id.desc())
                      .limit(min(max(limit, 1), 500))).all()
    alerts = linked_alerts(db, [s.simulation_id for s in sims])
    return [describe(db, s, alerts[s.simulation_id]) for s in sims]


@router.get("/simulations/{simulation_id}", response_model=schemas.SimulationDetail)
def get_simulation(simulation_id: int, db: Session = Depends(get_db)):
    refresh_simulations(db)
    sim = db.get(models.ThreatSimulation, simulation_id)
    if sim is None:
        raise HTTPException(status_code=404, detail="Simulation not found")
    alerts = linked_alerts(db, [simulation_id])[simulation_id]
    return {**describe(db, sim, alerts),
            "alerts": [alert_to_out(a, db.get(models.Node, a.node_id) if a.node_id else None)
                       for a in alerts]}
