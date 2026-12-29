#!/usr/bin/env bash
# Install one of the project's systemd services on THIS machine.
#
#   sudo deploy/install-service.sh <name>
#
# Names: mesh-backend, mesh-dashboard, mesh-auth-watcher  (monitor)
#        mesh-agent                                       (each mesh node)
#        mesh-sim-runner                                  (sim-node; not started at boot)
#
# The service runs from this project folder, as the user who ran sudo.
set -euo pipefail

NAME="${1:-}"
HERE="$(cd "$(dirname "$0")" && pwd)"
PROJECT="$(dirname "$HERE")"
SOURCE="$HERE/systemd/$NAME.service"

if [ -z "$NAME" ] || [ ! -f "$SOURCE" ]; then
  echo "Usage: sudo $0 <name>"
  echo "Names: $(cd "$HERE/systemd" && ls *.service | sed 's/\.service//' | tr '\n' ' ')"
  exit 1
fi
if [ "$(id -u)" -ne 0 ] || [ -z "${SUDO_USER:-}" ]; then
  echo "Run it with sudo from your normal user: sudo $0 $NAME"
  exit 1
fi

sed -e "s#__PROJECT__#$PROJECT#g" -e "s#__USER__#$SUDO_USER#g" "$SOURCE" \
  > "/etc/systemd/system/$NAME.service"
systemctl daemon-reload

if [ "$NAME" = "mesh-sim-runner" ]; then
  echo "Installed $NAME. It does NOT start at boot."
  echo "Start it for a test or demo:  sudo systemctl start $NAME"
  echo "Stop it afterwards:           sudo systemctl stop $NAME"
else
  systemctl enable --now "$NAME"
  sleep 2
  systemctl --no-pager --lines=5 status "$NAME" || true
fi
echo "Logs: journalctl -u $NAME -f"
