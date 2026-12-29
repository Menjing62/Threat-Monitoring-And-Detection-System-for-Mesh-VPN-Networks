"""Sample development data (Prompt 3)."""
from sqlalchemy import func, select

from app import models
from app.seed import seed


def test_seed_inserts_sample_data(db_session):
    counts = seed(db_session)
    assert counts["nodes"] == 4 and counts["threat_simulations"] == 1 and counts["alerts"] == 3
    assert counts["telemetry"] == 12 * 3 + 3
    alert = db_session.scalar(select(models.Alert).where(models.Alert.simulation_id.is_not(None)))
    assert alert.severity == "high" and alert.alert_type == "ABNORMAL_UDP_TRAFFIC"


def test_seed_does_not_duplicate(db_session):
    seed(db_session)
    assert seed(db_session) is None
    assert db_session.scalar(select(func.count(models.Node.node_id))) == 4
