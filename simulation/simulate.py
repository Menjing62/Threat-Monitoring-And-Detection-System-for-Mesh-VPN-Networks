#!/usr/bin/env python3
"""LABORATORY THREAT SIMULATION RUNNER - authorised, isolated testbed only.

Runs on sim-node. It waits for simulation requests made on the dashboard's
Threat Simulation page, re-checks every safety rule in safety.py itself,
then generates limited lab traffic so the monitoring system's detection can
be tested (FR19, FR20). Every run's start, end and result is reported to the
backend (FR22). Types:
    udp_burst         UDP packets to ONE allowlisted node (FR09)
    failed_auth       refused join attempts to the lab's own Headscale (FR10)
    peer_sweep        a few UDP packets to SEVERAL allowlisted nodes (FR11)
    connection_flood  repeated TCP connection attempts to ONE node (FR11)

The runner only makes outgoing requests to the backend; it opens no port.

Usage (on sim-node):
    python3 simulate.py runner                   # wait for requests from the dashboard
    python3 simulate.py check --target node-b    # run the safety checks only, send nothing
"""
import argparse
import json
import os
import shutil
import tempfile
import socket
import subprocess
import sys
import time
from pathlib import Path

import requests
import yaml

import safety

HERE = Path(__file__).resolve().parent
POLL_SECONDS = 3         # how often the runner asks the backend for a request
HEARTBEAT_SECONDS = 5    # how often it tells the backend it is alive
BANNER = """
==================================================================
  LAB SIMULATION - authorised isolated testbed only
  Generates abnormal traffic or refused join attempts to test the
  threat detection system.
==================================================================
"""


class PathNotDirect(Exception):
    """The path to the target stopped being direct during the run."""

    def __init__(self, sent):
        super().__init__(f"path no longer direct after {sent} packets")
        self.sent = sent


# ----------------------------------------------------------- outside world

def tailscale_status() -> dict:
    out = subprocess.run(["tailscale", "status", "--json"], capture_output=True,
                         text=True, timeout=10, check=True)
    return json.loads(out.stdout)


def tailscale_ping(ip: str) -> str:
    out = subprocess.run(["tailscale", "ping", "-c", "5", ip], capture_output=True,
                         text=True, timeout=30)
    return out.stdout + out.stderr


class Backend:
    """The backend calls the runner makes (all outgoing, all with the API key)."""

    def __init__(self, url: str, api_key: str):
        self.url = url.rstrip("/")
        self.headers = {"X-API-Key": api_key}

    def nodes(self) -> list:
        r = requests.get(f"{self.url}/api/nodes", timeout=5)
        r.raise_for_status()
        return r.json()

    def heartbeat(self, payload: dict) -> None:
        r = requests.post(f"{self.url}/api/simulation-runner/heartbeat", headers=self.headers,
                          json=payload, timeout=5)
        r.raise_for_status()

    def claim(self, node_name: str):
        """The next run requested for this node, or None."""
        r = requests.post(f"{self.url}/api/simulations/claim", headers=self.headers,
                          json={"node_name": node_name}, timeout=5)
        r.raise_for_status()
        return None if r.status_code == 204 else r.json()

    def report(self, simulation_id: int, status: str, packets_sent: int, message: str) -> None:
        requests.patch(f"{self.url}/api/simulations/{simulation_id}/result", headers=self.headers,
                       timeout=5, json={"status": status, "packets_sent": packets_sent,
                                        "message": message[:500]})


# ---------------------------------------------------------------- the burst

def run_udp_burst(ip, rate, duration, path_ok=None, sock=None,
                  now=time.monotonic, sleep=time.sleep, check_every=5.0) -> int:
    """Send `rate` packets per second to ip:TARGET_PORT for `duration` seconds.

    Packets are spread evenly over time. Every `check_every` seconds
    path_ok() is asked whether the path is still direct; after two "no"
    answers in a row the burst stops (PathNotDirect). Returns packets sent.
    """
    payload = safety.make_payload()
    own_socket = sock is None
    sock = sock or socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    total = rate * duration
    start = now()
    next_check = start + check_every
    sent = bad_checks = 0
    try:
        while sent < total:
            elapsed = now() - start
            # Packets that should have gone by now; at the end, all of them.
            due = total if elapsed >= duration else min(total, int(rate * elapsed) + 1)
            while sent < due:
                sock.sendto(payload, (ip, safety.TARGET_PORT))
                sent += 1
            if elapsed >= duration:
                break
            if path_ok is not None and now() >= next_check:
                next_check += check_every
                bad_checks = 0 if path_ok() else bad_checks + 1
                if bad_checks >= 2:
                    raise PathNotDirect(sent)
            sleep(0.002)
    finally:
        if own_socket:
            sock.close()
    return sent


# ----------------------------------------------------------------- the run

def preflight(target, rate, duration, allowlist_data, backend, status, ping):
    """Run every safety check. Returns (source_name, target_ip, lan_endpoint)."""
    allowlist = safety.load_allowlist(allowlist_data)
    target_ip = safety.resolve_target(target, allowlist)
    safety.check_limits(rate, duration)
    try:
        me = status()["Self"]
    except (OSError, subprocess.SubprocessError, ValueError, KeyError) as error:
        raise safety.SafetyError(f"cannot read this node's Tailscale status ({error}); "
                                 "run the simulator on sim-node, with Tailscale running") from None
    safety.check_not_self(target_ip, me.get("TailscaleIPs") or [])
    try:
        nodes = backend.nodes()
    except requests.RequestException as error:
        raise safety.SafetyError(f"cannot reach the monitoring backend: {error}") from None
    if not any(n.get("hostname") == me["HostName"] for n in nodes):
        raise safety.SafetyError(f"this node ({me['HostName']}) is not registered with the backend")
    safety.check_registered_online(nodes, target, target_ip)
    endpoint = safety.check_direct_path(ping(target_ip))
    return me["HostName"], target_ip, endpoint


# ------------------------------------------- peer behaviour (FR11, Stage 8)

def paced(total, rate, duration, action, path_ok=None,
          now=time.monotonic, sleep=time.sleep, check_every=5.0) -> int:
    """Call action(i) `total` times, spread evenly at `rate` per second, never
    longer than `duration` s. Every `check_every` s path_ok() is asked whether
    every path is still direct; two "no" answers in a row stop the run
    (PathNotDirect). Returns how many actions were done."""
    start = now()
    next_check = start + check_every
    done = bad_checks = 0
    while done < total:
        elapsed = now() - start
        due = total if elapsed >= duration else min(total, int(rate * elapsed) + 1)
        while done < due:
            action(done)
            done += 1
        if elapsed >= duration:
            break
        if path_ok is not None and now() >= next_check:
            next_check += check_every
            bad_checks = 0 if path_ok() else bad_checks + 1
            if bad_checks >= 2:
                raise PathNotDirect(done)
        sleep(0.01)
    return done


def run_peer_sweep(ips, duration, path_ok=None, sock=None,
                   now=time.monotonic, sleep=time.sleep) -> int:
    """One labelled 100-byte UDP packet per second to EACH of `ips` (port
    TARGET_PORT), taking turns, for `duration` s. Returns packets sent."""
    payload = safety.make_payload()
    own_socket = sock is None
    sock = sock or socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        return paced(len(ips) * duration, len(ips), duration,
                     lambda i: sock.sendto(payload, (ips[i % len(ips)], safety.TARGET_PORT)),
                     path_ok, now, sleep)
    finally:
        if own_socket:
            sock.close()


def tcp_attempt(ip: str) -> None:
    """One TCP connection attempt to ip:TARGET_PORT. The socket is
    non-blocking and closed at once: exactly one SYN is sent, no data, and
    nothing waits for an answer (the target answers RST on a closed port)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setblocking(False)
        sock.connect_ex((ip, safety.TARGET_PORT))
    finally:
        sock.close()


def run_connection_flood(ip, rate, duration, path_ok=None, attempt=tcp_attempt,
                         now=time.monotonic, sleep=time.sleep) -> int:
    """`rate` TCP connection attempts per second to ip:TARGET_PORT for
    `duration` s. Returns attempts made."""
    return paced(rate * duration, rate, duration, lambda _: attempt(ip), path_ok, now, sleep)


def execute_peer_job(job, allowlist_data, backend, status=tailscale_status,
                     ping=tailscale_ping, sweep=run_peer_sweep, flood=run_connection_flood) -> str:
    """Run a peer_sweep or connection_flood request. Targets and their IPs come
    from this node's own allowlist; every target gets the full preflight."""
    sim_id, kind = job["simulation_id"], job["simulation_type"]
    duration = job["duration_seconds"]
    print(BANNER)
    try:
        allowlist = safety.load_allowlist(allowlist_data)
        if kind == "peer_sweep":
            names = safety.sweep_targets(job["attempts"], allowlist)
            safety.check_limits(len(names), duration)
            print(f"Simulation #{sim_id} requested from the dashboard: peer sweep to "
                  f"{len(names)} peer(s), {duration} s")
        else:
            names = [job["target_node"]]
            safety.check_connection_limits(job["rate_pps"], duration)
            print(f"Simulation #{sim_id} requested from the dashboard: {job['rate_pps']} "
                  f"TCP connection attempts/s to {job['target_node']} for {duration} s")
        checked = [preflight(name, 1, duration, allowlist_data, backend, status, ping)
                   for name in names]
    except safety.SafetyError as error:
        print(f"REFUSED: {error}. Nothing was sent.")
        backend.report(sim_id, "rejected", 0, f"Refused by the runner: {error}")
        return "rejected"

    source = checked[0][0]
    ips = [target_ip for _, target_ip, _ in checked]
    print(f"  Source  : {source}")
    for name, (_, target_ip, endpoint) in zip(names, checked):
        print(f"  Target  : {name} ({target_ip}), direct via {endpoint}")
    print("  Traffic : " + (f"UDP to port {safety.TARGET_PORT}, {safety.PAYLOAD_SIZE}-byte "
                             "labelled packets, 1 per peer per second\n" if kind == "peer_sweep"
                             else f"TCP connection attempts (SYN only, no data) to port "
                                  f"{safety.TARGET_PORT}\n"))

    def all_direct():
        current = status()
        return all(safety.is_direct_now(current, ip) for ip in ips)

    started = time.monotonic()
    status_text, sent, interrupted = "failed", 0, False
    unit = "packets" if kind == "peer_sweep" else "connection attempts"
    try:
        if kind == "peer_sweep":
            sent = sweep(ips, duration, path_ok=all_direct)
        else:
            sent = flood(ips[0], job["rate_pps"], duration, path_ok=all_direct)
        status_text = "completed"
        result = (f"Sent {sent} {unit} in {time.monotonic() - started:.1f} s to "
                  + ", ".join(f"{n} ({ip})" for n, ip in zip(names, ips)))
    except PathNotDirect as error:
        sent = error.sent
        result = f"Stopped after {sent} {unit}: a path was no longer direct"
    except KeyboardInterrupt:
        result, interrupted = "Stopped by the operator (Ctrl+C)", True
    except Exception as error:   # any other failure is recorded as "failed"
        result = f"Error: {error}"
    try:
        backend.report(sim_id, status_text, sent, result)
    except requests.RequestException as error:
        print(f"WARNING: could not record the end of the run: {error}")
    print(f"Simulation #{sim_id} {status_text}: {result}")
    if interrupted:
        raise KeyboardInterrupt
    return status_text


# ------------------------------------------- failed authentication (FR21)

class TempTailscaleClient:
    """A second, throw-away Tailscale client in its own folder, used only for
    refused join attempts. It never touches this node's real Tailscale
    connection, and everything it creates is deleted afterwards. Userspace
    networking needs no root and creates no network interface."""

    def __init__(self, start_timeout=15):
        self.start_timeout = start_timeout
        self.folder = self.process = None

    def __enter__(self) -> str:
        self.folder = tempfile.mkdtemp(prefix="ts-authsim-")
        socket_path = os.path.join(self.folder, "ts.sock")
        self.process = subprocess.Popen(
            ["tailscaled", "--tun=userspace-networking", f"--statedir={self.folder}",
             f"--socket={socket_path}", "--port=0"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + self.start_timeout
        while not os.path.exists(socket_path):
            if self.process.poll() is not None or time.monotonic() > deadline:
                self.__exit__(None, None, None)
                raise RuntimeError("the temporary Tailscale client did not start "
                                   "(is tailscaled installed and runnable without sudo?)")
            time.sleep(0.2)
        return socket_path

    def __exit__(self, *exc):
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
        if self.folder:
            shutil.rmtree(self.folder, ignore_errors=True)


def join_attempt(socket_path: str, login_server: str, timeout: int) -> str:
    """One join attempt with the invalid lab key. Returns tailscale's output."""
    out = subprocess.run(
        ["tailscale", f"--socket={socket_path}", "up", f"--login-server={login_server}",
         f"--authkey={safety.INVALID_LAB_KEY}", "--hostname=authsim", f"--timeout={timeout}s"],
        capture_output=True, text=True, timeout=timeout + 15)
    return (out.stdout + out.stderr).strip()


def run_failed_auth(login_server, attempts, timeout, client=TempTailscaleClient, join=join_attempt):
    """Make the join attempts. Returns how many the control server refused.
    Stops at once if an attempt was NOT refused (it must never succeed)."""
    refused = 0
    with client() as socket_path:
        for number in range(1, attempts + 1):
            output = join(socket_path, login_server, timeout)
            print(f"  attempt {number}: {output or '(no output)'}")
            if "invalid" in output.lower() or "expired" in output.lower():
                refused += 1
            elif "timeout" in output.lower() or "timed out" in output.lower():
                pass   # no answer in time: counts as an attempt, not a refusal
            else:
                raise RuntimeError(f"attempt {number} was not refused: {output[:200]}")
    return refused


def preflight_auth(attempts, timeout, config, backend, status):
    """Every check for a failed_auth run. Returns (source_name, login_server)."""
    safety.check_auth_limits(attempts, timeout)
    login_server = safety.check_login_server((config or {}).get("login_server"),
                                             (config or {}).get("backend_url"))
    try:
        me = status()["Self"]
        nodes = backend.nodes()
    except (OSError, subprocess.SubprocessError, ValueError, KeyError,
            requests.RequestException) as error:
        raise safety.SafetyError(f"cannot check this node ({error})") from None
    if not any(n.get("hostname") == me["HostName"] for n in nodes):
        raise safety.SafetyError(f"this node ({me['HostName']}) is not registered with the backend")
    return me["HostName"], login_server


def execute_auth_job(job, config, backend, status=tailscale_status, auth=run_failed_auth) -> str:
    sim_id, attempts, timeout = job["simulation_id"], job["attempts"], job["duration_seconds"]
    print(BANNER)
    print(f"Simulation #{sim_id} requested from the dashboard: failed authentication, "
          f"{attempts} attempt(s), {timeout} s each")
    try:
        source, login_server = preflight_auth(attempts, timeout, config, backend, status)
    except safety.SafetyError as error:
        print(f"REFUSED: {error}. No attempt was made.")
        backend.report(sim_id, "rejected", 0, f"Refused by the runner: {error}")
        return "rejected"
    print(f"  Source  : {source} (temporary client; the real connection is not touched)")
    print(f"  Target  : Headscale at {login_server}, invalid lab key\n")
    status_text, refused, interrupted = "failed", 0, False
    try:
        refused = auth(login_server, attempts, timeout)
        status_text = "completed"
        result = (f"{attempts} join attempt(s) to {login_server} with an invalid key; "
                  f"{refused} refused by the control server")
    except KeyboardInterrupt:
        result, interrupted = "Stopped by the operator (Ctrl+C)", True
    except Exception as error:   # any other failure is recorded as "failed"
        result = f"Error: {error}"
    try:
        backend.report(sim_id, status_text, 0, result)
    except requests.RequestException as error:
        print(f"WARNING: could not record the end of the run: {error}")
    print(f"Simulation #{sim_id} {status_text}: {result}")
    if interrupted:
        raise KeyboardInterrupt
    return status_text


def heartbeat_payload(node_name: str, allowlist_data, config=None) -> dict:
    """What the dashboard is told: which targets and limits this runner accepts."""
    allowlist = safety.load_allowlist(allowlist_data)
    try:
        login_server = safety.check_login_server((config or {}).get("login_server"),
                                                 (config or {}).get("backend_url"))
    except safety.SafetyError:
        login_server = ""        # failed_auth not offered until config.yaml is right
    return {"node_name": node_name,
            "allowed_targets": [{"name": n, "mesh_ip": ip} for n, ip in allowlist.items()],
            "max_rate_pps": safety.MAX_RATE_PPS,
            "max_duration_seconds": safety.MAX_DURATION_SECONDS,
            "login_server": login_server,
            "max_auth_attempts": safety.MAX_AUTH_ATTEMPTS if login_server else 0,
            "max_connection_rate": safety.MAX_CONNECTION_RATE}


def execute_job(job, allowlist_data, backend, status=tailscale_status,
                ping=tailscale_ping, burst=run_udp_burst, config=None) -> str:
    """Run one requested simulation. Returns the status reported to the backend.

    The request only names the target; its IP comes from this node's own
    allowed_targets.yaml, and every safety check runs here again, so a wrong
    or forged request from the backend cannot send traffic anywhere else.
    """
    if job.get("simulation_type") == "failed_auth":
        return execute_auth_job(job, config, backend, status)
    if job.get("simulation_type") in ("peer_sweep", "connection_flood"):
        return execute_peer_job(job, allowlist_data, backend, status, ping)
    if job.get("simulation_type", "udp_burst") != "udp_burst":
        backend.report(job["simulation_id"], "rejected", 0,
                       f"Refused by the runner: unknown type {job.get('simulation_type')}")
        return "rejected"
    sim_id, target = job["simulation_id"], job["target_node"]
    rate, duration = job["rate_pps"], job["duration_seconds"]
    print(BANNER)
    print(f"Simulation #{sim_id} requested from the dashboard: "
          f"{target}, {rate} packets/s for {duration} s")
    try:
        source, target_ip, endpoint = preflight(target, rate, duration,
                                                allowlist_data, backend, status, ping)
    except safety.SafetyError as error:
        print(f"REFUSED: {error}. Nothing was sent.")
        backend.report(sim_id, "rejected", 0, f"Refused by the runner: {error}")
        return "rejected"

    print(f"  Source  : {source}")
    print(f"  Target  : {target} ({target_ip}), direct via {endpoint}")
    print(f"  Traffic : UDP to port {safety.TARGET_PORT}, {safety.PAYLOAD_SIZE}-byte packets\n")
    started = time.monotonic()
    status_text, sent, interrupted = "failed", 0, False
    try:
        sent = burst(target_ip, rate, duration,
                     path_ok=lambda: safety.is_direct_now(status(), target_ip))
        status_text = "completed"
        result = f"Sent {sent} packets in {time.monotonic() - started:.1f} s to {target} ({target_ip})"
    except PathNotDirect as error:
        sent = error.sent
        result = f"Stopped after {sent} packets: path to {target} was no longer direct"
    except KeyboardInterrupt:
        result, interrupted = "Stopped by the operator (Ctrl+C)", True
    except Exception as error:   # any other failure is recorded as "failed"
        result = f"Error: {error}"
    try:
        backend.report(sim_id, status_text, sent, result)
    except requests.RequestException as error:
        print(f"WARNING: could not record the end of the run: {error}")
    print(f"Simulation #{sim_id} {status_text}: {result}")
    if interrupted:
        raise KeyboardInterrupt
    return status_text


def runner_loop(backend, allowlist_data, status=tailscale_status, ping=tailscale_ping,
                sleep=time.sleep, now=time.monotonic, rounds=None, config=None):
    """Report in every HEARTBEAT_SECONDS; ask for work every POLL_SECONDS."""
    try:
        node_name = status()["Self"]["HostName"]
    except (OSError, subprocess.SubprocessError, ValueError, KeyError) as error:
        print(f"Cannot read this node's Tailscale status ({error}).")
        print("Run the runner on sim-node, with Tailscale running.")
        return
    payload = heartbeat_payload(node_name, allowlist_data, config)
    print(f"Simulation runner on {node_name}. Allowed targets: "
          f"{', '.join(t['name'] for t in payload['allowed_targets'])}")
    print("Failed-authentication runs: " + (f"enabled, against {payload['login_server']}"
          if payload["login_server"] else "disabled (set login_server in config.yaml)"))
    print("Waiting for requests from the dashboard (Ctrl+C to stop)...")
    next_heartbeat = now()
    while rounds is None or rounds > 0:
        if rounds is not None:
            rounds -= 1
        try:
            if now() >= next_heartbeat:
                backend.heartbeat(payload)
                next_heartbeat = now() + HEARTBEAT_SECONDS
            job = backend.claim(node_name)
            if job:
                execute_job(job, allowlist_data, backend, status, ping, config=config)
                backend.heartbeat(payload)
                next_heartbeat = now() + HEARTBEAT_SECONDS
        except requests.RequestException as error:
            print(f"{time.strftime('%H:%M:%S')} backend not reachable: {error}")
        sleep(POLL_SECONDS)


def check(target, allowlist_data, backend, status=tailscale_status, ping=tailscale_ping) -> int:
    """Run every safety check for a target without sending anything."""
    try:
        source, target_ip, endpoint = preflight(target, 1, 1, allowlist_data, backend, status, ping)
    except safety.SafetyError as error:
        print(f"REFUSED: {error}")
        return 2
    print(f"OK: {source} may run lab simulations to {target} ({target_ip}), direct via {endpoint}")
    return 0


def main():
    parser = argparse.ArgumentParser(description="LAB-ONLY threat simulation runner (FR19, FR20).")
    parser.add_argument("--config", default=str(HERE / "config.yaml"))
    parser.add_argument("--allowlist", default=str(HERE / "allowed_targets.yaml"))
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("runner", help="wait for simulation requests from the dashboard")
    chk = sub.add_parser("check", help="run the safety checks for a target; sends nothing")
    chk.add_argument("--target", required=True, help="node name from allowed_targets.yaml")
    args = parser.parse_args()

    with open(args.config) as f:
        config = yaml.safe_load(f)
    with open(args.allowlist) as f:
        allowlist_data = yaml.safe_load(f)
    backend = Backend(config["backend_url"], config["api_key"])
    if args.command == "check":
        sys.exit(check(args.target, allowlist_data, backend))
    try:
        runner_loop(backend, allowlist_data, config=config)
    except KeyboardInterrupt:
        print("\nRunner stopped.")


if __name__ == "__main__":
    main()
