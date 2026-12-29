#!/usr/bin/env python3
"""Auth watcher - runs on the MONITOR VM only (FR10 telemetry).

Follows Headscale's log through journalctl and reports every registration
(join) request to the backend: the time and the client's LAN address.
Headscale logs each request like this:

  INF http request bytes=176 elapsed=0.47 method=POST path=/machine/register
      proto=HTTP/2.0 remote=192.168.75.138:58644 status=200

It does NOT log whether the key was accepted (checked in the lab, even at
debug level), so each request is recorded as an attempt and the backend's
rule looks for many attempts from one address in a short time.

Usage (monitor):  python3 auth_watcher.py [--api-key KEY] [--backend URL]
Needs permission to read the journal, once:
    sudo usermod -aG systemd-journal $USER     (then log out and back in)
"""
import argparse
import ipaddress
import os
import re
import subprocess
import sys
import threading
import time

import requests

SEND_EVERY_SECONDS = 2
MAX_QUEUED = 5000          # if the backend is down, keep at most this many

_REGISTER = re.compile(r"\bmethod=POST\b.*\bpath=/machine/register\b")
_REMOTE = re.compile(r"\bremote=(\S+)")
_STATUS = re.compile(r"\bstatus=(\d{3})\b")


def parse_line(line: str):
    """Return an auth event for a registration request line, else None."""
    if not _REGISTER.search(line):
        return None
    remote = _REMOTE.search(line)
    if not remote:
        return None
    host = remote.group(1).rsplit(":", 1)[0].strip("[]")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return None
    status = _STATUS.search(line)
    return {"source_ip": str(ip), "event_type": "registration_request",
            "http_status": int(status.group(1)) if status else 0}


def check_journal_access(unit: str) -> None:
    out = subprocess.run(["journalctl", "-u", unit, "-n", "1", "-o", "cat", "--no-pager"],
                         capture_output=True, text=True, timeout=10)
    text = out.stderr.lower()
    if out.returncode != 0 or "insufficient permissions" in text or "not seeing messages" in text:
        sys.exit("Cannot read the Headscale journal. Run once:\n"
                 "    sudo usermod -aG systemd-journal $USER\n"
                 "then log out and back in (or run with sudo).")


class Queue:
    def __init__(self):
        self.lock = threading.Lock()
        self.items = []

    def add(self, event):
        with self.lock:
            if len(self.items) < MAX_QUEUED:
                self.items.append(event)

    def take(self):
        with self.lock:
            items, self.items = self.items, []
        return items

    def put_back(self, items):
        with self.lock:
            self.items = (items + self.items)[:MAX_QUEUED]


def read_journal(unit: str, queue: Queue) -> None:
    """Background thread: follow the journal and queue registration requests."""
    process = subprocess.Popen(["journalctl", "-u", unit, "-f", "-n", "0", "-o", "cat"],
                               stdout=subprocess.PIPE, text=True)
    for line in process.stdout:
        event = parse_line(line)
        if event:
            queue.add(event)
    print("journalctl stopped", file=sys.stderr)
    os._exit(1)


def send(queue: Queue, url: str, headers: dict, post=requests.post) -> int:
    """Send queued events. On failure they are kept for the next try."""
    events = queue.take()
    if not events:
        return 0
    try:
        r = post(url, json={"events": events}, headers=headers, timeout=5)
        r.raise_for_status()
    except requests.RequestException as error:
        queue.put_back(events)
        print(f"{time.strftime('%H:%M:%S')} backend not reachable ({error}); "
              f"{len(events)} event(s) kept")
        return 0
    created = r.json().get("alerts_created", 0)
    print(f"{time.strftime('%H:%M:%S')} {len(events)} registration request(s) -> HTTP "
          f"{r.status_code}" + (f", {created} alert(s)" if created else ""))
    return len(events)


def main():
    parser = argparse.ArgumentParser(description="Report Headscale registration requests (FR10).")
    parser.add_argument("--backend", default="http://localhost:8000")
    parser.add_argument("--api-key", default=os.getenv("API_KEY", "change-me-lab-key"))
    parser.add_argument("--unit", default="headscale")
    args = parser.parse_args()

    check_journal_access(args.unit)
    queue = Queue()
    threading.Thread(target=read_journal, args=(args.unit, queue), daemon=True).start()
    url = args.backend.rstrip("/") + "/api/auth-events"
    print(f"Watching the {args.unit} journal; sending registration requests to {url}")
    try:
        while True:
            time.sleep(SEND_EVERY_SECONDS)
            send(queue, url, {"X-API-Key": args.api_key})
    except KeyboardInterrupt:
        print("\nAuth watcher stopped.")


if __name__ == "__main__":
    main()
