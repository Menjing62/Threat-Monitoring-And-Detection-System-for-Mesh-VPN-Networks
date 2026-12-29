# deploy/ - start everything automatically

One command per service. Run each from the project folder on the machine
it belongs to, as your normal user with sudo (the service then runs from
this folder, as you; only the agent runs as root because packet capture
needs it).

| Machine | Command | Starts at boot |
|---|---|---|
| monitor | `sudo deploy/install-service.sh mesh-backend` | yes |
| monitor | `sudo deploy/install-service.sh mesh-dashboard` (run `npm run build` in `frontend/` first) | yes |
| monitor | `sudo deploy/install-service.sh mesh-auth-watcher` | yes |
| node-a, node-b, node-c, sim-node | `sudo deploy/install-service.sh mesh-agent` | yes |
| sim-node | `sudo deploy/install-service.sh mesh-sim-runner` | **no** - start it only for a test or demo |

Stop the copies you started by hand first (Ctrl+C), or the ports will clash.

Useful commands:

```bash
systemctl status mesh-backend            # running? last log lines
journalctl -u mesh-agent -f              # follow a service's output
sudo systemctl restart mesh-backend      # after copying new backend code
sudo systemctl start mesh-sim-runner     # sim-node, before a simulation
sudo systemctl stop mesh-sim-runner      # and afterwards
```

Remove a service:

```bash
sudo systemctl disable --now mesh-agent
sudo rm /etc/systemd/system/mesh-agent.service && sudo systemctl daemon-reload
```

Settings (API key, operator key) go in `config/backend.env` on the monitor
(copy `config/backend.env.example`); `collector/config.yaml` and
`simulation/config.yaml` on the nodes. Restart the service after a change.
