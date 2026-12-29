"""peer_sweep and connection_flood runner logic (FR11) with a fake network and
backend: no packets leave the machine."""
import pytest

import safety
import simulate

ALLOW = {"targets": {"node-a": "100.64.0.1", "node-b": "100.64.0.2", "node-c": "100.64.0.3"}}
PEERS = {f"k{i}": {"TailscaleIPs": [f"100.64.0.{i}"], "CurAddr": f"192.168.75.13{i}:41641"}
         for i in (1, 2, 3)}
STATUS = {"Self": {"HostName": "sim-node", "TailscaleIPs": ["100.64.0.4"]}, "Peer": PEERS}


def direct(ip):
    return f"pong from x ({ip}) via 192.168.75.130:41641 in 1ms"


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
    def __init__(self, offline=()):
        self.nodes_list = [{"hostname": "sim-node", "mesh_ip": "100.64.0.4", "status": "online"}] + [
            {"hostname": n, "mesh_ip": ip, "status": "offline" if n in offline else "online"}
            for n, ip in ALLOW["targets"].items()]
        self.reports = []

    def nodes(self):
        return self.nodes_list

    def report(self, simulation_id, status, packets_sent, message):
        self.reports.append((simulation_id, status, packets_sent, message))


def sweep_job(peers=3, duration=10):
    return {"simulation_id": 9, "simulation_type": "peer_sweep", "target_node": None,
            "rate_pps": peers, "duration_seconds": duration, "attempts": peers}


def flood_job(rate=5, duration=20, target="node-b"):
    return {"simulation_id": 10, "simulation_type": "connection_flood", "target_node": target,
            "rate_pps": rate, "duration_seconds": duration, "attempts": 0}


def run(job, backend=None, ping=direct, status=STATUS):
    backend = backend or FakeBackend()
    calls, pinged = [], []

    def fake_ping(ip):
        pinged.append(ip)
        return ping(ip)

    def fake_sweep(ips, duration, path_ok=None):
        calls.append(("sweep", tuple(ips), duration))
        return len(ips) * duration

    def fake_flood(ip, rate, duration, path_ok=None):
        calls.append(("flood", ip, rate, duration))
        return rate * duration
    result = simulate.execute_peer_job(job, ALLOW, backend, status=lambda: status,
                                       ping=fake_ping, sweep=fake_sweep, flood=fake_flood)
    return result, backend, calls, pinged


# ------------------------------------------------------------ traffic shape

def test_sweep_round_robin_labelled_packets_to_fixed_port():
    clock, sock = FakeClock(), FakeSocket()
    ips = ["100.64.0.1", "100.64.0.2", "100.64.0.3"]
    sent = simulate.run_peer_sweep(ips, 4, sock=sock, now=clock.now, sleep=clock.sleep)
    assert sent == 12 and len(sock.sent) == 12
    assert [address for _, address in sock.sent[:3]] == [(ip, 9999) for ip in ips]
    assert all(data == safety.make_payload() and data.startswith(b"LAB SIMULATION")
               for data, _ in sock.sent)
    assert clock.t <= 4.1                       # no longer than the duration


def test_flood_makes_exact_number_of_attempts():
    clock, attempts = FakeClock(), []
    made = simulate.run_connection_flood("100.64.0.2", 10, 3, attempt=attempts.append,
                                         now=clock.now, sleep=clock.sleep)
    assert made == 30 and attempts == ["100.64.0.2"] * 30
    assert clock.t <= 3.1


def test_flood_is_spread_over_time():
    clock, times = FakeClock(), []
    simulate.run_connection_flood("100.64.0.2", 2, 5, attempt=lambda ip: times.append(clock.t),
                                  now=clock.now, sleep=clock.sleep)
    assert len(times) == 10 and times[-1] >= 4.0      # not all at once


def test_paced_stops_when_path_not_direct():
    clock = FakeClock()
    with pytest.raises(simulate.PathNotDirect) as info:
        simulate.paced(300, 10, 30, lambda i: None, path_ok=lambda: False,
                       now=clock.now, sleep=clock.sleep)
    assert info.value.sent < 300


def test_tcp_attempt_never_waits(monkeypatch):
    events = []

    class Sock:
        def __init__(self, *args):
            pass

        def setblocking(self, flag):
            events.append(("blocking", flag))

        def connect_ex(self, address):
            events.append(("connect", address))
            return 115

        def close(self):
            events.append(("close",))
    monkeypatch.setattr(simulate.socket, "socket", Sock)
    simulate.tcp_attempt("100.64.0.2")
    assert events == [("blocking", False), ("connect", ("100.64.0.2", 9999)), ("close",)]


# ------------------------------------------------------------------ the run

def test_sweep_run_checks_every_peer_and_reports():
    result, backend, calls, pinged = run(sweep_job())
    assert result == "completed"
    assert pinged == ["100.64.0.1", "100.64.0.2", "100.64.0.3"]
    assert calls == [("sweep", ("100.64.0.1", "100.64.0.2", "100.64.0.3"), 10)]
    sim_id, status, sent, message = backend.reports[0]
    assert (sim_id, status, sent) == (9, "completed", 30)
    assert "node-c (100.64.0.3)" in message


def test_sweep_takes_first_peers_of_own_allowlist():
    _, _, calls, _ = run(sweep_job(peers=2))
    assert calls[0][1] == ("100.64.0.1", "100.64.0.2")


def test_flood_run_reports():
    result, backend, calls, pinged = run(flood_job())
    assert result == "completed" and pinged == ["100.64.0.2"]
    assert calls == [("flood", "100.64.0.2", 5, 20)]
    assert backend.reports[0][1:3] == ("completed", 100)


@pytest.mark.parametrize("job, reason", [
    (sweep_job(peers=4), "peers must be 1-3"),
    (sweep_job(peers=0), "peers must be 1-3"),
    (sweep_job(duration=31), "duration must be 1-30"),
    (flood_job(rate=11), "rate must be 1-10"),
    (flood_job(duration=60), "duration must be 1-30"),
    (flood_job(target="sim-node"), "not in allowed_targets.yaml"),
    (flood_job(target="100.64.0.2"), "not in allowed_targets.yaml")])
def test_unsafe_requests_send_nothing(job, reason):
    result, backend, calls, _ = run(job)
    assert result == "rejected" and calls == []
    assert reason in backend.reports[0][3]


def test_one_offline_peer_stops_the_whole_sweep():
    result, backend, calls, _ = run(sweep_job(), backend=FakeBackend(offline=("node-c",)))
    assert result == "rejected" and calls == []
    assert "node-c" in backend.reports[0][3]


def test_relayed_peer_stops_the_whole_sweep():
    def ping(ip):
        return "pong from x via DERP(sin) in 40ms" if ip == "100.64.0.2" else direct(ip)
    result, backend, calls, _ = run(sweep_job(), ping=ping)
    assert result == "rejected" and calls == []
    assert "relay" in backend.reports[0][3]


def test_execute_job_dispatches_peer_types():
    backend = FakeBackend()
    original = simulate.execute_peer_job
    seen = []
    simulate.execute_peer_job = lambda job, allow, b, status, ping: seen.append(job["simulation_type"]) or "completed"
    try:
        for job in (sweep_job(), flood_job()):
            assert simulate.execute_job(job, ALLOW, backend) == "completed"
    finally:
        simulate.execute_peer_job = original
    assert seen == ["peer_sweep", "connection_flood"]


def test_path_lost_during_run_reported_as_failed():
    backend = FakeBackend()

    def lost(ips, duration, path_ok=None):
        raise simulate.PathNotDirect(7)
    result = simulate.execute_peer_job(sweep_job(), ALLOW, backend, status=lambda: STATUS,
                                       ping=direct, sweep=lost)
    assert result == "failed" and backend.reports[0][1:3] == ("failed", 7)


def test_heartbeat_offers_peer_simulations():
    assert simulate.heartbeat_payload("sim-node", ALLOW)["max_connection_rate"] == 10
