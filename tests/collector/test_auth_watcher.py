"""Auth watcher: parsing real Headscale log lines from the lab (FR10)."""
import requests

import auth_watcher

# Copied from the monitor's journal (Headscale v0.29.7), 2026-12-07.
REGISTER = ("2026-12-07T15:48:06Z INF http request bytes=215 elapsed=1.098884 method=POST "
            "path=/machine/register proto=HTTP/2.0 remote=192.168.75.138:58644 status=200")
KEY = ("2026-12-07T15:48:06Z INF http request bytes=176 elapsed=0.47296 method=GET "
       "path=/key proto=HTTP/1.1 remote=192.168.75.138:58632 status=200")
CONNECTED = ("2026-12-07T15:55:54Z INF node connected machine.key=[fmOV9] node.expired=false "
             "node.id=4 node.name=sim-node node.online=true user.name=lab")


def test_registration_request_parsed():
    assert auth_watcher.parse_line(REGISTER) == {
        "source_ip": "192.168.75.138", "event_type": "registration_request", "http_status": 200}


def test_other_lines_ignored():
    assert auth_watcher.parse_line(KEY) is None
    assert auth_watcher.parse_line(CONNECTED) is None
    assert auth_watcher.parse_line("") is None
    assert auth_watcher.parse_line(REGISTER.replace("method=POST", "method=GET")) is None
    assert auth_watcher.parse_line(REGISTER.replace("192.168.75.138", "not-an-ip")) is None


def test_ipv6_remote():
    line = REGISTER.replace("192.168.75.138:58644", "[fd00::5]:58644")
    assert auth_watcher.parse_line(line)["source_ip"] == "fd00::5"


class FakeResponse:
    status_code = 200

    def raise_for_status(self):
        pass

    def json(self):
        return {"alerts_created": 1}


def test_send_and_keep_on_failure():
    q = auth_watcher.Queue()
    for _ in range(3):
        q.add(auth_watcher.parse_line(REGISTER))
    sent = []
    assert auth_watcher.send(q, "u", {}, post=lambda url, json, headers, timeout:
                             sent.append(json) or FakeResponse()) == 3
    assert len(sent[0]["events"]) == 3 and q.take() == []

    q.add(auth_watcher.parse_line(REGISTER))

    def down(*a, **k):
        raise requests.ConnectionError("down")
    assert auth_watcher.send(q, "u", {}, post=down) == 0
    assert len(q.take()) == 1                       # kept for the next try
