# Mesh VPN laboratory setup (VMware Workstation Pro)

Defensive, authorised, isolated lab only. No attacks or simulations are configured here.

## 1. Topology

| VM (hostname) | Role | Runs | Size |
|---|---|---|---|
| monitor (exists) | Control + monitoring server | Headscale, backend, SQLite, dashboard later | 2 vCPU, 2-4 GB |
| node-a (exists) | Mesh node A | Tailscale, collector agent | 1 vCPU, 1 GB |
| node-b (exists) | Mesh node B | Tailscale, collector agent | 1 vCPU, 1 GB |
| node-c (new) | Mesh node C | Tailscale, collector agent | 1 vCPU, 1 GB |
| sim-node (new) | Test/simulation node | Tailscale, collector agent, simulator later | 1 vCPU, 1 GB |

The monitor is a VM, not the host, and is not a mesh member: it controls the mesh and receives telemetry over the lab LAN.
sim-node is a normal mesh member so its traffic is measured like any other node's.

```
              VMware NAT network (VMnet8, 192.168.75.0/24)  <- lab LAN
   ┌──────────┬──────────┬──────────┬──────────┬──────────┐
 monitor     node-a     node-b     node-c    sim-node
 Headscale   100.64.0.1 100.64.0.2 100.64.0.3 100.64.0.4   <- mesh addresses
 backend :8000    └─────── WireGuard mesh (tailscale0) ───────┘
```

## 2. VM network adapters

Keep what already works: every VM has one adapter set to NAT (VMnet8). Do not use Bridged: it would put the VMs on your real network.
In Virtual Network Editor confirm VMnet8 has no port-forwarding rules.

- New VMs: Settings > Network Adapter > NAT.
- Cloning is the fast way to make node-c and sim-node, but a clone of an enrolled node copies its Tailscale identity. On each clone, before joining:

```bash
sudo systemctl stop tailscaled
sudo rm -f /var/lib/tailscale/tailscaled.state
sudo hostnamectl set-hostname node-c            # sim-node on the other clone
sudo rm -f /etc/machine-id && sudo systemd-machine-id-setup
sudo rm -f /etc/ssh/ssh_host_* && sudo dpkg-reconfigure openssh-server
sudo reboot
```

- Take a VMware snapshot of each VM after it works ("baseline"), and of sim-node before it joins (kept for the later failed-authentication test).

## 3. Private (lab LAN) addressing

Your screenshot showed the nodes on 192.168.75.0/24. The VMware NAT DHCP range normally starts at .128, so addresses below that are safe for fixed use. Only the monitor needs a fixed address, because `server_url` and the agents' `backend_url` point at it. Keep its current address and make it permanent in `/etc/netplan/*.yaml` (file name varies):

```yaml
network:
  version: 2
  ethernets:
    ens33:                          # your interface name: ip -br link
      dhcp4: false
      addresses: [<MONITOR_IP>/24]  # the address it has now
      routes: [{to: default, via: 192.168.75.2}]   # check: ip route
      nameservers: {addresses: [192.168.75.2]}
```

then `sudo netplan apply`. Nodes can stay on DHCP.

| Host | Lab LAN address | Mesh address (sequential allocation) |
|---|---|---|
| monitor | fixed, `<MONITOR_IP>` | none |
| node-a | DHCP | 100.64.0.1 |
| node-b | DHCP | 100.64.0.2 |
| node-c | DHCP | 100.64.0.3 (if enrolled third) |
| sim-node | DHCP | 100.64.0.4 (if enrolled fourth) |

## 4. Mesh VPN addressing

Headscale hands out addresses from 100.64.0.0/10 (IPv4) and fd7a:115c:a1e0::/48 (IPv6) in the order nodes join. The simulator's allowlist and the agent's capture filter both use 100.64.0.0/10.

## 5. Installation

Headscale and nodes a/b are done. On node-c and sim-node:

```bash
curl -fsSL https://tailscale.com/install.sh | sh
```

Harden Headscale. Final configuration, decided after testing in the lab:

```yaml
derp:
  urls:
    - https://controlplane.tailscale.com/derpmap/default   # kept: see below
  paths: []
  auto_update_enabled: false
disable_check_updates: true
logtail:
  enabled: false              # true would make clients send logs to Tailscale Inc.
dns:
  override_local_dns: false   # default true forwards node DNS to 1.1.1.1
```

Why the public relay list is kept (record of what was tested):

1. `urls: []` alone: Headscale v0.29.7 refuses to start
   ("initial DERPMap is empty, Headscale requires at least one entry").
2. A placeholder relay entry pointing at the monitor, where no relay runs
   (`derp-lab.yaml`): Headscale starts and `tailscale ping` is direct, but
   normal traffic loses 40-80% of packets. `tcpdump` showed nodes sending
   traffic to the unreachable relay (`192.168.75.132:443`, refused) each time
   Tailscale re-checked the direct path. Tailscale needs a reachable relay
   even when traffic flows directly.
3. Public relay list restored: `tailscale status` shows every peer `direct`,
   normal ping works. Nodes keep a standby connection to Tailscale's relay
   servers, but traffic between nodes flows directly over the lab LAN.

Safeguard: the simulation module will refuse to start unless the target is
reached directly (not through a relay), so simulated traffic can never leave
the lab. Future improvement for strict isolation: run a private relay
(`derper`) on the monitor.

```bash
sudo systemctl restart headscale && sudo journalctl -u headscale -n 15 --no-pager
```

On every node, stop the Tailscale client sending logs, then restart it:

```bash
echo 'TS_NO_LOGS_NO_SUPPORT=true' | sudo tee -a /etc/default/tailscaled
sudo systemctl restart tailscaled
```

## 6. Node registration (monitor, then the new nodes)

```bash
sudo headscale users list
sudo headscale preauthkeys create --user <ID> --reusable --expiration 24h   # same command as before
```

```bash
sudo tailscale up --login-server http://<MONITOR_IP>:8080 --authkey <KEY> --hostname node-c
sudo tailscale up --login-server http://<MONITOR_IP>:8080 --authkey <KEY> --hostname sim-node
```

(`node-c` on the first, `sim-node` on the second VM.) When all nodes have joined, expire the key: `sudo headscale preauthkeys list`, then `sudo headscale preauthkeys expire --help` for the exact syntax of your version.

Then install the collector on node-c and sim-node exactly as on node-a (copy `collector/`, edit `backend_url`, `sudo python3 agent.py`).

## 7. Verify peer connectivity

On each node (the loop pings every other node by name):

```bash
for p in node-a node-b node-c sim-node; do [ "$p" != "$(hostname)" ] && tailscale ping -c 3 $p; done
tailscale status
```

A direct path prints `via 192.168.75.x:41641`; a relayed one prints `via DERP(...)`. `tailscale status` shows `direct` or `relay` beside each peer.

## 8. Commands to view node and peer status

| Where | Command | Shows |
|---|---|---|
| monitor | `sudo headscale nodes list` | all nodes, mesh IPs, online/expired |
| monitor | `sudo headscale users list` / `preauthkeys list` | users, keys and expiry |
| node | `tailscale status` | peers, addresses, direct/relay |
| node | `tailscale status --json` | what the agent reads |
| node | `tailscale ip -4` | this node's mesh address |
| node | `tailscale ping <peer>` | path and latency |
| node | `tailscale netcheck` | connectivity report, relay regions |
| node | `ip addr show tailscale0` | the mesh interface the agent captures on |
| monitor | `curl http://localhost:8000/api/nodes` | the backend's view |

## 9. Security settings

1. Adapters: NAT only, never Bridged; no VMnet8 port forwarding.
2. Headscale: no public relay list, no update check, no logtail (section 5). Client: `TS_NO_LOGS_NO_SUPPORT=true`.
3. Pre-auth keys: 24 h expiry; expire them once all nodes have joined.
4. Monitor firewall, allowing only the lab subnet (add `22` first so you do not lock yourself out):

```bash
sudo ufw allow from 192.168.75.0/24 to any port 22 proto tcp
sudo ufw allow from 192.168.75.0/24 to any port 8080 proto tcp   # Headscale
sudo ufw allow from 192.168.75.0/24 to any port 8000 proto tcp   # backend API
sudo ufw enable
```

5. Change `API_KEY` from `change-me-lab-key` on the backend and in every `collector/config.yaml`.
6. Known limits to state in your report: Headscale and the API use plain HTTP (acceptable on an isolated lab, not for production); Headscale's default access policy is allow-all, which is intended here so the mesh traffic can be observed; the dashboard API has no login yet.
7. Snapshots before each stage.

## 10. Screenshots for Chapter 5

1. VMware library with all five VMs; Virtual Network Editor showing VMnet8 (NAT, 192.168.75.0/24).
2. One VM's network adapter settings (NAT).
3. Headscale `config.yaml` lines from section 5; the `initial DERPMap is empty` error; the `tcpdump` showing refused connections to the placeholder relay; `tailscale status` showing `direct` after the fix.
4. `sudo headscale nodes list` with all four nodes online.
5. `tailscale status` on one node showing 3 peers, all `direct`. Blur public IPs.
6. The ping loop with 0% loss.
7. `ip addr show tailscale0`.
8. `curl http://localhost:8000/api/nodes` (or the `/docs` response) listing four nodes.
9. `sudo ufw status`.

## Test cases

| # | Test | Expected | Result |
|---|---|---|---|
| T4.1 | `sudo headscale nodes list` | node-a, node-b, node-c, sim-node, all online | |
| T4.2 | `tailscale status` on each node | 3 peers listed | |
| T4.3 | Ping loop from each node | Replies from all 3 peers, 0% loss | |
| T4.4 | Check `tailscale status` for path type | Every peer `direct`, none `relay` | |
| T4.4b | `ping -c 20 <peer mesh IP>` from any node | 0% packet loss | |
| T4.5 | `curl http://<MONITOR_IP>:8000/api/health` from a node | `{"status":"ok"}` | |
| T4.6 | Agents running on all four nodes, `GET /api/nodes` | 4 nodes `online` | |
| T4.7 | Stop one agent for 35 s | That node `offline`, others `online` | |
