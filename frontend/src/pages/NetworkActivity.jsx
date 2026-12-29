// Network activity and traffic statistics (FR07, FR24), with simple filters.
import { useState } from 'react'
import { api } from '../api'
import { usePolling } from '../refresh'
import { formatBytes, formatNumber, formatTime } from '../format'
import PageState from '../components/PageState'
import TrafficChart, { PROTOCOL_COLORS } from '../components/TrafficChart'
import FlowTable from '../components/FlowTable'

const RANGES = [[5, '5 minutes'], [15, '15 minutes'], [60, '1 hour']]

// FR11: who each source talked to in the peer rules' window, next to the
// two thresholds, so normal behaviour and an alert can be compared.
function PeerActivity({ data }) {
  if (!data) return null
  const over = (value, limit) => (value >= limit ? 'over-threshold' : undefined)
  return (
    <section className="card">
      <h2>Peer activity (last {data.window_seconds} s)</h2>
      <p className="muted small">
        Different mesh peers each source sent traffic to, and its new TCP connection attempts.
        Alert thresholds: {data.fanout_threshold} or more peers, or {data.connection_threshold} or more
        attempts, within {data.rule_window_seconds} s.
      </p>
      {!data.sources.length ? <p className="muted">No traffic between peers in this time.</p> : (
        <table>
          <thead><tr><th>Source</th><th>Different peers</th><th>Peers contacted</th><th>Connection attempts</th></tr></thead>
          <tbody>
            {data.sources.map((s) => (
              <tr key={s.source_ip}>
                <td>{s.node_name ?? <span className="muted">unregistered</span>} <span className="muted ip">({s.source_ip})</span></td>
                <td className={`num ${over(s.distinct_peers, data.fanout_threshold) ?? ''}`}>{s.distinct_peers}</td>
                <td className="small">{s.peers.map((p) => p.node_name ?? p.ip).join(', ')}</td>
                <td className={`num ${over(s.connection_attempts, data.connection_threshold) ?? ''}`}>{formatNumber(s.connection_attempts)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  )
}

export default function NetworkActivity() {
  const [minutes, setMinutes] = useState(15)
  const [node, setNode] = useState('')
  const [protocol, setProtocol] = useState('')
  const bucket = minutes <= 15 ? 30 : 60

  const nodes = usePolling(api.nodes)
  const totals = usePolling(() => api.protocolSummary(minutes), [minutes])
  const series = usePolling(() => api.timeseries({ minutes, bucket, node }), [minutes, node])
  const flows = usePolling(() => api.telemetry({ minutes, node, protocol, limit: 50 }), [minutes, node, protocol])
  const joins = usePolling(() => api.authSummary(minutes), [minutes])
  const peers = usePolling(() => api.peerActivity(), [])

  return (
    <>
      <h1>Network Activity</h1>
      <div className="filters card">
        <label>Time range
          <select value={minutes} onChange={(e) => setMinutes(Number(e.target.value))}>
            {RANGES.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
          </select>
        </label>
        <label>Node
          <select value={node} onChange={(e) => setNode(e.target.value)}>
            <option value="">All nodes</option>
            {nodes.data?.map((n) => <option key={n.id} value={n.hostname}>{n.hostname}</option>)}
          </select>
        </label>
        <label>Protocol (table)
          <select value={protocol} onChange={(e) => setProtocol(e.target.value)}>
            <option value="">All</option>
            {Object.keys(PROTOCOL_COLORS).map((p) => <option key={p} value={p}>{p}</option>)}
          </select>
        </label>
      </div>
      <PageState error={totals.error || flows.error} loading={!totals.data} />

      {totals.data && (
        <section className="card">
          <h2>Totals per protocol, all nodes</h2>
          {totals.data.length === 0 ? <p className="muted">No traffic in this time range.</p> : (
            <table>
              <thead><tr><th>Protocol</th><th>Flows</th><th>Packets</th><th>Bytes</th></tr></thead>
              <tbody>
                {totals.data.map((t) => (
                  <tr key={t.protocol}>
                    <td><span className={`proto proto-${t.protocol}`}>{t.protocol}</span></td>
                    <td className="num">{formatNumber(t.flows)}</td>
                    <td className="num">{formatNumber(t.packets)}</td>
                    <td className="num">{formatBytes(t.bytes)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </section>
      )}

      <section className="card">
        <h2>Packets per second{node && ` - ${node}`}</h2>
        <TrafficChart points={series.data} />
      </section>

      <section className="card">
        <h2>Join requests to Headscale (authentication events)</h2>
        <p className="muted small">From the Headscale log. A normal reconnection makes about 1; a refused key makes the client retry many times.</p>
        {!joins.data?.length ? <p className="muted">No join requests in this time range.</p> : (
          <table>
            <thead><tr><th>Source address</th><th>Node</th><th>Requests</th><th>Last request</th></tr></thead>
            <tbody>
              {joins.data.map((j) => (
                <tr key={j.source_ip}>
                  <td className="ip">{j.source_ip}</td>
                  <td>{j.node_name ?? <span className="muted">not a registered node</span>}</td>
                  <td className="num">{formatNumber(j.requests)}</td>
                  <td className="nowrap">{formatTime(j.last_seen)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <PeerActivity data={peers.data} />

      <section className="card">
        <h2>Flows (latest 50)</h2>
        <FlowTable flows={flows.data} />
      </section>
    </>
  )
}
