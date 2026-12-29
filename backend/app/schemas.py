"""Pydantic models: the shape of data entering and leaving the API."""
from datetime import datetime, timezone
from typing import Annotated, Literal

from pydantic import BaseModel, Field, IPvAnyAddress, PlainSerializer

# Times are stored as UTC without a timezone. This type adds the "Z" when
# sending them, so a browser in Malaysia (UTC+8) does not read them as local time.
UTCDateTime = Annotated[datetime, PlainSerializer(
    lambda v: v.replace(tzinfo=timezone.utc).isoformat().replace("+00:00", "Z"), return_type=str)]


class PeerInfo(BaseModel):
    hostname: str
    mesh_ip: str
    online: bool


class HeartbeatIn(BaseModel):
    """Sent by a collector agent every few seconds."""
    hostname: str = Field(min_length=1, max_length=100)
    mesh_ip: IPvAnyAddress
    os: str = ""
    tailscale_version: str = ""
    peers: list[PeerInfo] = []
    lan_ips: list[str] = Field(default=[], max_length=10)   # Stage 6; older agents omit it


class NodeSummary(BaseModel):
    """One row in the node list (FR01, FR03)."""
    id: int
    hostname: str
    mesh_ip: str
    status: str            # "online" or "offline"
    last_seen: UTCDateTime
    peer_count: int


class NodeDetail(NodeSummary):
    """Everything known about one node (FR02)."""
    os: str
    tailscale_version: str
    first_seen: UTCDateTime
    seconds_since_last_seen: int
    peers: list[PeerInfo]


# ---------------------------------------------------------------- telemetry

class FlowRecord(BaseModel):
    """One aggregated flow, as sent by the collector agent (FR04, FR05).
    Pydantic rejects anything outside these limits with HTTP 422."""
    direction: Literal["in", "out"]
    src_ip: IPvAnyAddress
    dst_ip: IPvAnyAddress
    protocol: Literal["TCP", "UDP", "ICMP", "OTHER"]
    src_port: int = Field(default=0, ge=0, le=65535)
    dst_port: int = Field(default=0, ge=0, le=65535)
    packet_count: int = Field(ge=1)
    byte_count: int = Field(ge=0)
    flow_duration: float = Field(default=0.0, ge=0)
    connection_frequency: int = Field(default=0, ge=0)
    status: Literal["ok", "reset"] = "ok"


class TelemetryBatch(BaseModel):
    hostname: str = Field(min_length=1, max_length=100)
    records: list[FlowRecord] = Field(max_length=2000)


class TelemetryOut(BaseModel):
    telemetry_id: int
    timestamp: UTCDateTime
    source_node: str | None    # hostname, or None if the IP is not a registered node
    destination_node: str | None
    source_ip: str
    destination_ip: str
    protocol: str
    source_port: int
    destination_port: int
    packet_count: int
    byte_count: int
    flow_duration: float
    connection_frequency: int


class ProtocolSummary(BaseModel):
    protocol: str
    flows: int
    packets: int
    bytes: int


# ------------------------------------------------------------------- alerts

class AlertOut(BaseModel):
    """One alert in a list (FR16, FR18)."""
    alert_id: int
    node_id: int | None        # None: the source is not a registered node
    node_name: str | None
    source_ip: str
    simulation_id: int | None
    alert_type: str
    category: str              # FR12
    severity: str              # FR14
    observed_value: float
    description: str
    status: str
    detected_at: UTCDateTime


class SimulationSummary(BaseModel):
    simulation_id: int
    simulation_type: str
    source_node: str
    target_node: str           # node name, or "control server" for failed_auth
    start_time: UTCDateTime
    end_time: UTCDateTime | None
    expected_event: str
    status: str


class AlertDetail(AlertOut):
    """Everything about one alert (FR17)."""
    node_vpn_ip: str | None
    simulation: SimulationSummary | None


class AlertStatusUpdate(BaseModel):
    status: Literal["open", "acknowledged", "resolved"]


# ---------------------------------------------------------------- dashboard

class TrafficPoint(BaseModel):
    """Average packets per second in one time bucket, per protocol (FR24)."""
    time: UTCDateTime          # start of the bucket
    TCP: float
    UDP: float
    ICMP: float
    OTHER: float


class NodeCounts(BaseModel):
    total: int
    online: int
    offline: int


class TrafficTotals(BaseModel):
    flows: int
    packets: int
    bytes: int


class AlertCounts(BaseModel):
    open: int
    last_24h: int
    open_by_severity: dict[str, int]   # low / medium / high / critical


class DashboardSummary(BaseModel):
    """Everything the Dashboard page needs in one request (FR23)."""
    generated_at: UTCDateTime
    nodes: NodeCounts
    traffic_last_5_min: TrafficTotals
    alerts: AlertCounts
    recent_alerts: list[AlertOut]


# ---------------------------------------------------- peer behaviour (FR11)

class PeerRef(BaseModel):
    ip: str
    node_name: str | None


class PeerSource(BaseModel):
    source_ip: str
    node_name: str | None          # None: not a registered node
    distinct_peers: int
    peers: list[PeerRef]
    connection_attempts: int


class PeerActivity(BaseModel):
    window_seconds: int
    rule_window_seconds: int
    fanout_threshold: int
    connection_threshold: int
    sources: list[PeerSource]


# --------------------------------------------------------------- simulation

class RunnerTarget(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    mesh_ip: IPvAnyAddress


class RunnerHeartbeat(BaseModel):
    """Sent by the simulation runner on sim-node every few seconds."""
    node_name: str = Field(min_length=1, max_length=100)
    allowed_targets: list[RunnerTarget] = Field(max_length=20)
    max_rate_pps: int = Field(ge=1)
    max_duration_seconds: int = Field(ge=1)
    login_server: str = Field(default="", max_length=200)   # Stage 6: failed_auth target
    max_auth_attempts: int = Field(default=0, ge=0)
    # Stage 8: 0 = this runner does not offer peer_sweep / connection_flood.
    max_connection_rate: int = Field(default=0, ge=0)


class RunnerOut(BaseModel):
    node_name: str
    online: bool
    last_seen: UTCDateTime
    allowed_targets: list[dict]
    max_rate_pps: int
    max_duration_seconds: int
    login_server: str
    max_auth_attempts: int
    max_connection_rate: int = 0


class RunnerStatus(BaseModel):
    runners: list[RunnerOut]
    udp_threshold_pps: float
    max_rate_pps: int
    max_duration_seconds: int
    # Stage 8 (FR11), so the page can say whether an alert is expected.
    peer_window_seconds: int
    peer_fanout_threshold: int
    connection_attempt_threshold: int
    max_connection_rate: int


class SimulationRequest(BaseModel):
    """Made from the dashboard's Threat Simulation page (FR19, FR20)."""
    source: str = Field(min_length=1, max_length=100)
    simulation_type: Literal["udp_burst", "failed_auth", "peer_sweep",
                             "connection_flood"] = "udp_burst"
    # udp_burst / connection_flood: target node. peer_sweep: none (the runner
    # contacts the first `peers` nodes of its own allowlist).
    target: str = Field(default="", max_length=100)
    # udp_burst: packets/s. connection_flood: connection attempts/s.
    rate_pps: int = Field(default=0, ge=0)
    # udp_burst, peer_sweep, connection_flood: total seconds.
    # failed_auth: timeout of each join attempt.
    duration_seconds: int = Field(ge=1)
    attempts: int = Field(default=0, ge=0)   # failed_auth only
    peers: int = Field(default=0, ge=0)      # peer_sweep only
    confirm_lab: Literal[True]          # the "this is a lab simulation" tick box


class SimulationClaim(BaseModel):
    node_name: str = Field(min_length=1, max_length=100)


class SimulationJob(BaseModel):
    """What the runner receives. It looks the target's IP up in its OWN allowlist."""
    simulation_id: int
    simulation_type: str
    target_node: str | None    # None for failed_auth (target = runner's own login_server)
                               # and peer_sweep (targets = runner's own allowlist)
    rate_pps: int
    duration_seconds: int
    attempts: int              # failed_auth: join attempts. peer_sweep: number of peers.


class SimulationResult(BaseModel):
    status: Literal["completed", "failed", "rejected"]
    packets_sent: int = Field(default=0, ge=0)
    message: str = Field(default="", max_length=500)


class SimulationOut(BaseModel):
    """One run with its outcome (FR22)."""
    simulation_id: int
    simulation_type: str
    source_node: str
    target_node: str
    target_ip: str
    rate_pps: int
    duration_seconds: int
    attempts: int
    requested_at: UTCDateTime
    start_time: UTCDateTime | None      # None while still pending
    end_time: UTCDateTime | None
    status: str
    expected_event: str
    packets_sent: int | None
    result_message: str
    alert_ids: list[int]
    detected: bool
    time_to_detect_seconds: float | None
    outcome: str


class SimulationDetail(SimulationOut):
    alerts: list[AlertOut]


# ------------------------------------------------------ authentication events

class AuthEventIn(BaseModel):
    source_ip: IPvAnyAddress
    event_type: Literal["registration_request"] = "registration_request"
    http_status: int = Field(default=0, ge=0, le=999)


class AuthEventBatch(BaseModel):
    """Sent by the auth watcher on the monitor (FR10)."""
    events: list[AuthEventIn] = Field(max_length=5000)


class AuthSourceSummary(BaseModel):
    """Registration requests per source address (FR10 telemetry view)."""
    source_ip: str
    node_name: str | None
    requests: int
    last_seen: UTCDateTime
