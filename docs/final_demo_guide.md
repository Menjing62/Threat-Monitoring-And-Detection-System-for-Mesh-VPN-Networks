# Final demo preparation

Do this once, after Stage 9 (the redesign) has passed. It replaces the default
keys, clears all test data and records one clean run of every simulation for
the Chapter 5 screenshots. Allow about 45 minutes.

Never copy `collector/config.yaml` or `simulation/config.yaml` from Windows over
the VM copies: edit them on each VM as below.

## 1. Make two new keys (on monitor)

```bash
openssl rand -hex 16    # first line  -> the new API key
openssl rand -hex 16    # second line -> the new operator key
```

Write both down. The API key goes into the backend and every node; the
operator key is only typed on the Threat Simulation page.

## 2. Backend settings (on monitor)

```bash
cd ~/mesh-threat-monitor
[ -f config/backend.env ] || cp config/backend.env.example config/backend.env
nano config/backend.env
```

Change these two lines (no comment at the end of a line; systemd would read it
as part of the value):

```
API_KEY=<new API key>
SIMULATION_OPERATOR_KEY=<new operator key>
```

## 3. Clear the database (on monitor)

Stop everything that writes to it, reset, then start again with the new keys:

```bash
sudo systemctl stop mesh-auth-watcher mesh-backend
cd ~/mesh-threat-monitor/backend
source venv/bin/activate
set -a; source ../config/backend.env; set +a
python -m app.init_db --reset --yes
deactivate
sudo systemctl start mesh-backend mesh-auth-watcher
```

From now on the nodes are refused (401) until step 4 gives them the new key.
That is expected.

## 4. Give every node the new key

On **node-a, node-b, node-c and sim-node**:

```bash
cd ~/mesh-threat-monitor/collector
nano config.yaml          # api_key: "<new API key>"
sudo systemctl restart mesh-agent
```

On **sim-node** also:

```bash
cd ~/mesh-threat-monitor/simulation
nano config.yaml          # api_key: "<new API key>"
sudo systemctl start mesh-sim-runner
```

## 5. Check (on monitor)

```bash
curl -s -o /dev/null -w "%{http_code}\n" -X POST http://localhost:8000/api/heartbeat \
  -H "X-API-Key: change-me-lab-key" -H "Content-Type: application/json" \
  -d '{"hostname":"test","mesh_ip":"100.64.0.99"}'
```

Expected `401`: the old key no longer works. Then on the dashboard:

- Dashboard: "4 of 4" nodes online, 0 open alerts, all four nodes green on the mesh map.
- Threat Simulation: the runner on sim-node is Online.
- A wrong operator key is refused with "403 Wrong or missing operator key".

Do not run the synthetic scripts in `tests/manual/` from now on; they would add
fake records to the clean data. (If you must, pass the new key as their last argument.)

## 6. Clean simulation runs

Run them in this order from the Threat Simulation page, with the new operator
key. **Wait at least 60 s between runs**, so each one starts with empty windows.

| Run | Settings | Expected |
|---|---|---|
| A | Abnormal UDP traffic, node-b, 1000 packets/s, 15 s | ABNORMAL_UDP_TRAFFIC (medium), as expected |
| B | Abnormal UDP traffic, node-b, 200 packets/s, 15 s | no alert, as expected |
| C | Failed authentication, 1 attempt, 20 s | REPEATED_REGISTRATION_ATTEMPTS, as expected |
| D | Many peers, 3 peers, 10 s | UNUSUAL_PEER_FANOUT (low), as expected |
| E | Frequent connections, node-b, 5/s, 20 s | HIGH_CONNECTION_FREQUENCY (medium), as expected |

The page header should end with "5 of 5 completed runs behaved as expected".

## 7. Screenshots

Take each in the dark theme; take the Dashboard and one table page in the
light theme too (it prints better). The light theme switch is at the bottom of
the sidebar.

1. Dashboard during run D: links from sim-node highlighted, red ring on sim-node.
2. Dashboard after all runs: summary strip, severity chart, recent alerts.
3. Nodes page, and one node's details page.
4. Network Activity: traffic chart with the run A spike; Peer activity during run D or E.
5. Alerts page with all four alert types; one Alert Details page per type.
6. Threat Simulation page with runs A-E, and one Simulation details page.
7. Historical Data: Alerts tab filtered by type; Telemetry tab with a custom time range.
8. Acknowledge and resolve one alert (status change, FR18).

## 8. Afterwards

```bash
sudo systemctl stop mesh-sim-runner     # on sim-node
```

Keep the two keys with your project notes. Do not put them in the report.
