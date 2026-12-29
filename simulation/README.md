# simulation/ - laboratory threat simulation runner

**For the authorised, isolated lab testbed only.** Runs on **sim-node**.
Simulations are started from the dashboard's **Threat Simulation** page; this
runner picks the request up, checks it, and sends the traffic.

```bash
cd ~/mesh-threat-monitor/simulation
nano config.yaml                      # backend_url and api_key, as in collector/config.yaml
python3 simulate.py check --target node-b   # safety checks only, sends nothing
python3 simulate.py runner                  # wait for requests from the dashboard
```

How a run works: dashboard (operator key) -> backend stores a *pending* request ->
this runner asks the backend every 3 s, takes it (*running*) -> runs every check
below -> sends the burst -> reports *completed* / *failed* / *rejected*.
The runner only makes outgoing requests; nothing can connect to sim-node.
The request only NAMES the target: its IP always comes from this node's own
`allowed_targets.yaml`.

Four simulation types:

- **udp_burst** (FR20): a limited burst of UDP packets to one allowlisted node.
- **failed_auth** (FR21): a temporary, separate Tailscale client (own folder,
  userspace mode, no root) tries to join the mesh with the fixed invalid key
  `lab-simulation-invalid-key`, then is deleted. This node's real Tailscale
  connection is not touched. Allowed only when `login_server` in `config.yaml`
  is the monitor's own Headscale (private LAN IP, same host as `backend_url`);
  at most 3 attempts of 5-20 s each. Stops at once if an attempt is not refused.
- **peer_sweep** (FR11, Stage 8): one labelled 100-byte UDP packet per second to
  each of the first N nodes of `allowed_targets.yaml` (sorted by name), port
  9999, for 1-30 s. Tests the UNUSUAL_PEER_FANOUT rule (>= 3 different peers in
  60 s). Every chosen peer must pass every check below, or nothing is sent.
- **connection_flood** (FR11, Stage 8): 1-10 TCP connection attempts per second
  to one allowlisted node, port 9999, for 1-30 s. Each attempt sends one SYN
  and no data (a SYN cannot carry the `LAB SIMULATION` label; the run is
  labelled in its record, the banner and the fixed lab port). Tests the
  HIGH_CONNECTION_FREQUENCY rule (>= 60 attempts in 60 s).

Before a udp_burst, peer_sweep or connection_flood sends anything, the run is
refused unless ALL of these pass for EVERY target (`safety.py`):

| Check | Rule |
|---|---|
| Allowlist | target name must be in `allowed_targets.yaml` |
| Address | target IP must be IPv4 inside 100.64.0.0/10, not Tailscale's 100.100.100.100 |
| Not itself | the target cannot be this node |
| Backend | this node and the target must be registered; target online, same IP |
| Direct path | `tailscale ping` must answer "via <private LAN IP>:<port>", never via a relay (DERP) |
| Limits | udp_burst: 1-2000 packets/s, 1-30 s, 100-byte packets, UDP port 9999 only. peer_sweep: 1 packet/s per peer, 1-30 s. connection_flood: 1-10 attempts/s, 1-30 s, TCP port 9999 only |

The backend checks the same things before it accepts a request (and needs the
operator key), but the runner's checks are the ones that decide.
During the run the path is re-checked every 5 s; two failed checks in a row stop it.
Every packet starts with `LAB SIMULATION`. Ctrl+C stops the runner; a run in
progress is recorded as failed.
