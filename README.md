# Threat Monitoring and Detection System for Mesh VPN Networks

University FYP prototype. Defensive monitoring for an isolated, authorised
laboratory mesh VPN only. Not a production security product.

## Layout

| Folder | Purpose |
|---|---|
| `backend/` | FastAPI app, SQLAlchemy models, REST API (runs on the monitor VM) |
| `collector/` | Agent that runs on every mesh node: heartbeat + flow telemetry |
| `frontend/` | React dashboard (see `frontend/README.md`) |
| `simulation/` | Lab-only simulator, run on sim-node (see `simulation/README.md`) |
| `config/` | Example settings (`backend.env.example`) |
| `tests/` | Automated tests (`pytest` from the project root) |
| `docs/` | Lab setup guide and Chapter 5 notes |
| `deploy/` | systemd service files and their installer |

## Install and run

Monitor VM:

```bash
sudo apt install -y python3-venv sqlite3
cd mesh-threat-monitor/backend
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt
python -m app.init_db                       # create the tables
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

Mesh nodes (edit `collector/config.yaml` first; the agent needs root):

```bash
sudo apt install -y python3-requests python3-yaml
cd mesh-threat-monitor/collector
sudo python3 agent.py
```

Auth watcher (monitor, FR10) - reports Headscale join requests to the backend:

```bash
sudo usermod -aG systemd-journal $USER        # once, then log out and back in
python3 collector/auth_watcher.py --api-key <API_KEY>
```

## Start everything automatically

See `deploy/README.md`: one `sudo deploy/install-service.sh <name>` per service.

## Check that the backend is running

```bash
curl http://localhost:8000/api/health        # {"status":"ok"}
```

or open `http://<monitor-LAN-IP>:8000/docs` in a browser.

## Tests

```bash
cd mesh-threat-monitor
pip install -r backend/requirements.txt -r backend/requirements-dev.txt pyyaml requests
pytest -v
```

## Upgrading from the Stage 1 database

The table layout changed. Stop the backend, delete the old file, start again:

```bash
rm backend/meshmonitor.db
```

Nodes register themselves again on their next heartbeat.
