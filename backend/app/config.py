"""Central configuration for the backend.

Every setting can be overridden with an environment variable, so nothing
needs to be edited in code when moving between machines (or to PostgreSQL).
"""
import os

# SQLite file by default. For PostgreSQL later, set for example:
#   DATABASE_URL=postgresql+psycopg://user:password@localhost/meshmonitor
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./meshmonitor.db")

# Shared secret that collector agents must send in the X-API-Key header.
API_KEY = os.getenv("API_KEY", "change-me-lab-key")

# A node is shown as "offline" when no heartbeat has arrived for this long.
# Agents send a heartbeat every 10 seconds, so 30 seconds = 3 missed heartbeats.
HEARTBEAT_TIMEOUT_SECONDS = int(os.getenv("HEARTBEAT_TIMEOUT_SECONDS", "30"))

# ------------------------------------------------------- detection (Stage 3)
# Abnormal UDP traffic (FR09): alert when one source sends more than this many
# UDP packets per second, averaged over the rolling window below.
UDP_RATE_THRESHOLD_PPS = float(os.getenv("UDP_RATE_THRESHOLD_PPS", "500"))

# Rolling window in seconds. Agents report every 5 seconds, so a 10-second
# window holds the two most recent reports from each agent.
DETECTION_WINDOW_SECONDS = int(os.getenv("DETECTION_WINDOW_SECONDS", "10"))

# Reports arrive a fraction of a second late or early. Without this margin a
# third, older report can slip into the window and inflate the rate by 50%.
WINDOW_EDGE_TOLERANCE_SECONDS = 1.0

# After an alert, the same node + alert type does not create a new alert for
# this long; a higher rate during that time updates the existing alert.
ALERT_COOLDOWN_SECONDS = int(os.getenv("ALERT_COOLDOWN_SECONDS", "60"))

# Severity (FR14) from how many times over the threshold the rate is.
# Checked from the top; the first ratio that is reached wins.
SEVERITY_BY_RATIO = [(5.0, "critical"), (3.0, "high"), (1.5, "medium"), (1.0, "low")]

# ------------------------------------------------------ simulation (Stage 5)
# Key typed on the dashboard to START a laboratory simulation. Viewing needs
# no key; starting one does. CHANGE THIS.
SIMULATION_OPERATOR_KEY = os.getenv("SIMULATION_OPERATOR_KEY", "change-me-operator-key")

# Upper limits the backend accepts. The runner on sim-node has its own limits
# and the lower of the two applies.
SIM_MAX_RATE_PPS = int(os.getenv("SIM_MAX_RATE_PPS", "2000"))
SIM_MAX_DURATION_SECONDS = int(os.getenv("SIM_MAX_DURATION_SECONDS", "30"))

# The runner reports in every 5 s; after this long without a report it is offline.
RUNNER_TIMEOUT_SECONDS = 15
# A request nobody picks up within this time is marked failed.
PENDING_TIMEOUT_SECONDS = 60
# A running simulation with no result this long after its planned end is marked failed.
RESULT_GRACE_SECONDS = 30

# ---------------------------------------------- authentication (Stage 6, FR10)
# Headscale logs every registration (join) request with the client's LAN IP,
# but not whether the key was accepted. A normal reconnection made 1 request
# in the lab baseline; a join with a bad key made about 20 in 30 seconds.
AUTH_ATTEMPT_THRESHOLD = int(os.getenv("AUTH_ATTEMPT_THRESHOLD", "10"))
AUTH_WINDOW_SECONDS = int(os.getenv("AUTH_WINDOW_SECONDS", "60"))

# failed_auth simulation limits (the runner has the same hard limits).
SIM_MAX_AUTH_ATTEMPTS = 3
SIM_MAX_AUTH_TIMEOUT_SECONDS = 20

# ------------------------------------------- peer behaviour (Stage 8, FR11)
# Both rules look at one source over this rolling window.
PEER_WINDOW_SECONDS = int(os.getenv("PEER_WINDOW_SECONDS", "60"))

# UNUSUAL_PEER_FANOUT: alert when one source contacts at least this many
# DIFFERENT mesh peers inside the window. In the lab a node normally talks to
# no other node, or to one at a time (e.g. an operator's ping); sim-node has 3
# possible peers, so 3 means "every other node within one minute".
PEER_FANOUT_THRESHOLD = int(os.getenv("PEER_FANOUT_THRESHOLD", "3"))

# HIGH_CONNECTION_FREQUENCY: alert when one source makes at least this many new
# TCP connection attempts (SYN without ACK, counted by the agents) inside the
# window. An SSH login makes 1; 60 per minute is one every second on average.
CONNECTION_ATTEMPT_THRESHOLD = int(os.getenv("CONNECTION_ATTEMPT_THRESHOLD", "60"))

# peer_sweep / connection_flood simulation limits (the runner has the same).
SIM_MAX_CONNECTION_RATE = 10    # connection attempts per second
