"""Simulation runner logic with a fake network and backend: no packets leave the machine."""
import pytest

import simulate

ALLOW = {"targets": {"node-b": "100.64.0.2"}}
STATUS = {"Self": {"HostName": "sim-node", "TailscaleIPs": ["100.64.0.4"]},
          "Peer": {"k": {"TailscaleIPs": ["100.64.0.2"], "CurAddr": "192.168.75.136:41641"}}}
DIRECT = "pong from node-b (100.64.0.2) via 192.168.75.136:41641 in 1ms"


class FakeClock:
    def __init__(self):
        self.t = 0.0

    def now(self):
        return self.t

    def sleep(self, _):
        self.t += 0.01


class FakeSocket:
    def __init__(self):
        self.sent = []

    def sendto(self, data, address):
        self.sent.append((data, address))


class FakeBackend:
    def __init__(self, nodes=None, jobs=None):
        self.nodes_list = nodes if nodes is not None else [
            {"hostname": "sim-node", "mesh_ip": "100.64.0.4", "status": "online"},
            {"hostname": "node-b", "mesh_ip": "100.64.0.2", "status": "online"}]
        self.jobs = list(jobs or [])
        self.reports, self.heartbeats, self.claims = [], [], []

    def nodes(self):
        return self.nodes_list

    def heartbeat(self, payload):
        self.heartbeats.append(payload)

    def claim(self, node_name):
        self.claims.append(node_name)
        return self.jobs.pop(0) if self.jobs else None

    def report(self, simulation_id, status, packets_sent, message):
        self.reports.append((simulation_id, status, packets_sent, message))


def job(**over):
    values = dict(simulation_id=7, simulation_type="udp_burst", target_node="node-b",
                  rate_pps=1000, duration_seconds=15)
    values.update(over)
    return values


def execute(backend, ping=DIRECT, burst=None, **over):
    sent = []

    def fake_burst(ip, rate, duration, path_ok=None):
        sent.append((ip, rate, duration))
        return rate * duration
    result = simulate.execute_job(job(**over), ALLOW, backend, status=lambda: STATUS,
                                  ping=lambda ip: ping, burst=burst or fake_burst)
    return result, sent


# --------------------------------------------------------------- the burst

def test_burst_sends_exact_count_to_fixed_port():
    clock, sock = FakeClock(), FakeSocket()
    sent = simulate.run_udp_burst("100.64.0.2", 100, 2, sock=sock, now=clock.now, sleep=clock.sleep)
    assert sent == 200 == len(sock.sent)
    assert {addr for _, addr in sock.sent} == {("100.64.0.2", 9999)}
    assert all(data.startswith(b"LAB SIMULATION") for data, _ in sock.sent)


def test_burst_is_spread_over_time():
    clock, sock = FakeClock(), FakeSocket()
    checkpoints = []

    def sleep(d):
        clock.sleep(d)
        if abs(clock.t - 1.0) < 0.005:
            checkpoints.append(len(sock.sent))
    simulate.run_udp_burst("100.64.0.2", 100, 2, sock=sock, now=clock.now, sleep=sleep)
    assert 95 <= checkpoints[0] <= 105          # about half sent after half the time


def test_burst_stops_when_path_not_direct():
    clock, sock = FakeClock(), FakeSocket()
    with pytest.raises(simulate.PathNotDirect) as stopped:
        simulate.run_udp_burst("100.64.0.2", 100, 30, path_ok=lambda: False, sock=sock,
                               now=clock.now, sleep=clock.sleep, check_every=1.0)
    assert stopped.value.sent < 300             # stopped after ~2 s, not 30 s


def test_one_bad_check_is_tolerated():
    clock, sock = FakeClock(), FakeSocket()
    answers = iter([False, True, True, True])
    sent = simulate.run_udp_burst("100.64.0.2", 10, 4, path_ok=lambda: next(answers), sock=sock,
                                  now=clock.now, sleep=clock.sleep, check_every=1.0)
    assert sent == 40


# ------------------------------------------------------ one requested run

def test_successful_run_is_reported():
    backend = FakeBackend()
    result, sent = execute(backend)
    assert result == "completed" and sent == [("100.64.0.2", 1000, 15)]
    sim_id, status, packets, message = backend.reports[0]
    assert (sim_id, status, packets) == (7, "completed", 15000) and "100.64.0.2" in message


@pytest.mark.parametrize("over, ping, nodes", [
    ({"target_node": "8.8.8.8"}, DIRECT, None),                          # not allowlisted
    ({"target_node": "node-c"}, DIRECT, None),
    ({"rate_pps": 5000}, DIRECT, None),                                  # over the limit
    ({"duration_seconds": 60}, DIRECT, None),
    ({}, "pong from node-b (100.64.0.2) via DERP(sin) in 40ms", None),   # relayed
    ({}, DIRECT, [{"hostname": "sim-node", "mesh_ip": "100.64.0.4", "status": "online"},
                  {"hostname": "node-b", "mesh_ip": "100.64.0.2", "status": "offline"}]),
    ({}, DIRECT, [{"hostname": "node-b", "mesh_ip": "100.64.0.2", "status": "online"}]),  # sim-node unregistered
    ({}, DIRECT, [{"hostname": "sim-node", "mesh_ip": "100.64.0.4", "status": "online"},
                  {"hostname": "node-b", "mesh_ip": "100.64.0.9", "status": "online"}]),  # IP mismatch
])
def test_unsafe_requests_send_nothing_and_are_reported_rejected(over, ping, nodes):
    backend = FakeBackend(nodes)
    result, sent = execute(backend, ping=ping, **over)
    assert result == "rejected" and sent == []
    assert backend.reports[0][1:3] == ("rejected", 0)
    assert backend.reports[0][3].startswith("Refused by the runner")


def test_target_ip_comes_from_local_allowlist_not_the_request():
    backend = FakeBackend()
    _, sent = execute(backend, target_node="node-b")
    assert sent[0][0] == "100.64.0.2"           # from ALLOW, the request only names the node


def test_interrupted_run_reported_then_runner_stops():
    backend = FakeBackend()

    def interrupted(*a, **k):
        raise KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt):
        execute(backend, burst=interrupted)
    assert backend.reports[0][1] == "failed" and "Ctrl+C" in backend.reports[0][3]


def test_path_lost_reported_as_failed():
    backend = FakeBackend()

    def lost(*a, **k):
        raise simulate.PathNotDirect(1234)
    execute(backend, burst=lost)
    assert backend.reports[0][1:3] == ("failed", 1234)


# ------------------------------------------------------------- the runner

def test_heartbeat_lists_allowlist_and_hard_limits():
    payload = simulate.heartbeat_payload("sim-node", ALLOW)
    assert payload == {"node_name": "sim-node",
                       "allowed_targets": [{"name": "node-b", "mesh_ip": "100.64.0.2"}],
                       "max_rate_pps": 2000, "max_duration_seconds": 30,
                       "login_server": "", "max_auth_attempts": 0,
                       "max_connection_rate": 10}


def test_runner_loop_claims_and_executes():
    backend = FakeBackend(jobs=[job(rate_pps=10, duration_seconds=1)])
    clock = FakeClock()
    ran = []
    original = simulate.execute_job
    simulate.execute_job = lambda j, *a, **k: ran.append(j["simulation_id"]) or "completed"
    try:
        simulate.runner_loop(backend, ALLOW, status=lambda: STATUS, ping=lambda ip: DIRECT,
                             sleep=clock.sleep, now=clock.now, rounds=3)
    finally:
        simulate.execute_job = original
    assert ran == [7]
    assert backend.claims == ["sim-node"] * 3 and backend.heartbeats[0]["node_name"] == "sim-node"


def test_check_command():
    assert simulate.check("node-b", ALLOW, FakeBackend(), status=lambda: STATUS, ping=lambda ip: DIRECT) == 0
    assert simulate.check("8.8.8.8", ALLOW, FakeBackend(), status=lambda: STATUS, ping=lambda ip: DIRECT) == 2


def test_no_tailscale_is_a_clean_refusal():
    def missing():
        raise FileNotFoundError("tailscale")
    assert simulate.check("node-b", ALLOW, FakeBackend(), status=missing, ping=lambda ip: DIRECT) == 2
    backend = FakeBackend()
    simulate.runner_loop(backend, ALLOW, status=missing, rounds=1)
    assert backend.heartbeats == [] and backend.claims == []


# ------------------------------------------- failed authentication (FR21)

CONFIG = {"backend_url": "http://192.168.75.132:8000", "login_server": "http://192.168.75.132:8080"}


def auth_job(**over):
    values = dict(simulation_id=9, simulation_type="failed_auth", target_node=None,
                  rate_pps=0, duration_seconds=10, attempts=2)
    values.update(over)
    return values


def test_failed_auth_run_reported():
    backend, calls = FakeBackend(), []

    def fake_auth(login_server, attempts, timeout):
        calls.append((login_server, attempts, timeout))
        return attempts
    result = simulate.execute_auth_job(auth_job(), CONFIG, backend, status=lambda: STATUS, auth=fake_auth)
    assert result == "completed" and calls == [("http://192.168.75.132:8080", 2, 10)]
    assert backend.reports[0][1] == "completed" and "2 refused" in backend.reports[0][3]


@pytest.mark.parametrize("over, config", [
    ({"attempts": 5}, CONFIG),
    ({"duration_seconds": 60}, CONFIG),
    ({}, {"backend_url": "http://192.168.75.132:8000"}),                       # no login_server
    ({}, {**CONFIG, "login_server": "https://controlplane.tailscale.com"}),    # not the lab
])
def test_failed_auth_refused_before_any_attempt(over, config):
    backend, calls = FakeBackend(), []
    result = simulate.execute_auth_job(auth_job(**over), config, backend, status=lambda: STATUS,
                                       auth=lambda *a: calls.append(a) or 0)
    assert result == "rejected" and calls == [] and backend.reports[0][1] == "rejected"


def test_execute_job_dispatches_failed_auth():
    backend = FakeBackend()
    original = simulate.execute_auth_job
    simulate.execute_auth_job = lambda job, config, b, status: "completed"
    try:
        assert simulate.execute_job(auth_job(), ALLOW, backend, config=CONFIG) == "completed"
    finally:
        simulate.execute_auth_job = original


def test_unknown_type_rejected():
    backend = FakeBackend()
    assert simulate.execute_job(auth_job(simulation_type="port_scan"), ALLOW, backend) == "rejected"


class FakeClient:
    def __init__(self):
        self.closed = False

    def __enter__(self):
        return "/tmp/fake.sock"

    def __exit__(self, *exc):
        self.closed = True


def test_run_failed_auth_counts_refusals():
    outputs = iter(["backend error: invalid pre auth key", "backend error: authkey expired"])
    refused = simulate.run_failed_auth("http://x:8080", 2, 10, client=FakeClient,
                                       join=lambda s, l, t: next(outputs))
    assert refused == 2


def test_run_failed_auth_stops_if_an_attempt_is_not_refused():
    with pytest.raises(RuntimeError):
        simulate.run_failed_auth("http://x:8080", 3, 10, client=FakeClient,
                                 join=lambda s, l, t: "Success.")


def test_heartbeat_offers_failed_auth_only_with_valid_login_server():
    assert simulate.heartbeat_payload("sim-node", ALLOW, CONFIG)["max_auth_attempts"] == 3
    bad = simulate.heartbeat_payload("sim-node", ALLOW, {"backend_url": "http://192.168.75.132:8000"})
    assert bad["login_server"] == "" and bad["max_auth_attempts"] == 0
