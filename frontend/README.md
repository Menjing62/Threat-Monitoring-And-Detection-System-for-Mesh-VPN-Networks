# frontend/ - React dashboard

Pages: Dashboard, Nodes, Node Details, Network Activity, Alerts, Alert Details.
Threat Simulation and Historical Data pages are added in later stages.

The dashboard reads the backend REST API. Requests to `/api/...` are forwarded by
Vite to `http://localhost:8000` (change with `BACKEND_URL=...`), so it is normally
run on the monitor VM next to the backend.

## Install (monitor VM, once)

```bash
node -v                       # needs 18 or newer
# if missing or older:
curl -fsSL https://deb.nodesource.com/setup_20.x | sudo -E bash -
sudo apt install -y nodejs
cd ~/mesh-threat-monitor/frontend
npm install
```

## Run

```bash
npm run dev                   # http://<monitor-IP>:5173
```

Leave the backend (uvicorn, port 8000) running at the same time.
If ufw is enabled: `sudo ufw allow from 192.168.75.0/24 to any port 5173 proto tcp`.

| File | Purpose |
|---|---|
| `src/api.js` | every call to the backend |
| `src/refresh.jsx` | auto-refresh every 5 s, pause, refresh now (FR26) |
| `src/pages/*.jsx` | one file per page |
| `src/components/*.jsx` | tables, charts, badges shared by the pages |
