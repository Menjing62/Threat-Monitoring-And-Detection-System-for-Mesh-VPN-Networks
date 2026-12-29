#!/usr/bin/env bash
# SYNTHETIC TELEMETRY - Stage 8 (FR11) peer-behaviour test. Sends NO network traffic.
#
# Posts fake agent reports to the backend, as if node-a had contacted other
# peers. This tests the two peer rules only; real traffic is tested with the
# peer_sweep and connection_flood lab simulations.
#
# Usage (on the monitor):
#   bash send_peer_telemetry.sh fanout <1-4> [api-key]
#        node-a sends a few ICMP packets to 1-4 different peers
#        (node-b, node-c, sim-node, then an unregistered mesh IP 100.64.0.77).
#        2 -> no alert;  3 -> UNUSUAL_PEER_FANOUT low;  4 -> 1.3x, low
#   bash send_peer_telemetry.sh conn <attempts> [api-key]
#        node-a makes <attempts> new TCP connection attempts to node-b port 22.
#        30 -> no alert;  90 -> HIGH_CONNECTION_FREQUENCY medium (1.5x);
#        300 -> critical (5x)
set -euo pipefail
MODE=${1:?fanout or conn}
COUNT=${2:?number of peers (fanout) or connection attempts (conn)}
KEY=${3:-change-me-lab-key}
URL=${BACKEND_URL:-http://localhost:8000}

post() {   # $1 = reporting node, $2 = one JSON record
  curl -s -X POST "$URL/api/telemetry" -H "Content-Type: application/json" -H "X-API-Key: $KEY" \
    -d "{\"hostname\":\"$1\",\"records\":[$2]}"
  echo
}

case "$MODE" in
  fanout)
    # receiver name : receiver mesh IP. The unregistered IP has no agent, so
    # node-a's own "out" record is what gets kept for it.
    PEERS=("node-b:100.64.0.2:in" "node-c:100.64.0.3:in" "sim-node:100.64.0.4:in" "node-a:100.64.0.77:out")
    [ "$COUNT" -ge 1 ] && [ "$COUNT" -le 4 ] || { echo "fanout: 1-4 peers"; exit 1; }
    for entry in "${PEERS[@]:0:$COUNT}"; do
      IFS=: read -r REPORTER IP DIRECTION <<< "$entry"
      echo -n "node-a -> $IP (reported by $REPORTER): "
      post "$REPORTER" "{\"direction\":\"$DIRECTION\",\"src_ip\":\"100.64.0.1\",\"dst_ip\":\"$IP\",\"protocol\":\"ICMP\",\"packet_count\":4,\"byte_count\":336,\"flow_duration\":3.0}"
    done
    ;;
  conn)
    echo -n "node-a -> node-b: $COUNT TCP connection attempts to port 22: "
    post node-b "{\"direction\":\"in\",\"src_ip\":\"100.64.0.1\",\"dst_ip\":\"100.64.0.2\",\"protocol\":\"TCP\",\"src_port\":50000,\"dst_port\":22,\"packet_count\":$COUNT,\"byte_count\":$((COUNT * 60)),\"flow_duration\":4.9,\"connection_frequency\":$COUNT}"
    ;;
  *) echo "mode must be fanout or conn"; exit 1 ;;
esac
