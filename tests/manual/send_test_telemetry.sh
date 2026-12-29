#!/usr/bin/env bash
# SYNTHETIC TELEMETRY - Stage 3 detection test. Sends NO network traffic.
#
# Posts three fake 5-second reports to the backend, as if node-b's agent had
# received UDP packets from node-a. This tests the detection logic only.
# Real end-to-end UDP traffic is tested later with the lab simulator.
#
# Usage (on the monitor):  bash send_test_telemetry.sh <packets-per-report> [api-key]
#   4500  -> 900 packets/s  (1.8x threshold, medium)
#   2000  -> 400 packets/s  (below threshold, no alert)
#   13000 -> 2600 packets/s (5.2x threshold, critical)
set -euo pipefail
PACKETS=${1:?packets per report, e.g. 4500}
KEY=${2:-change-me-lab-key}
URL=${BACKEND_URL:-http://localhost:8000}

for i in 1 2 3; do
  echo -n "report $i ($PACKETS UDP packets node-a -> node-b): "
  curl -s -X POST "$URL/api/telemetry" -H "Content-Type: application/json" -H "X-API-Key: $KEY" \
    -d "{\"hostname\":\"node-b\",\"records\":[{\"direction\":\"in\",\"src_ip\":\"100.64.0.1\",\"dst_ip\":\"100.64.0.2\",\"protocol\":\"UDP\",\"src_port\":40000,\"dst_port\":9000,\"packet_count\":$PACKETS,\"byte_count\":$((PACKETS * 1200)),\"flow_duration\":4.9}]}"
  echo
  [ "$i" -lt 3 ] && sleep 5
done
