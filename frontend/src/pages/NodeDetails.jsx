// One node: identity, peers, its traffic and its alerts (FR02).
import { Link, useParams } from 'react-router-dom'
import { api } from '../api'
import { usePolling } from '../refresh'
import { formatTime, timeAgo } from '../format'
import PageState from '../components/PageState'
import { StatusBadge } from '../components/Badges'
import TrafficChart from '../components/TrafficChart'
import FlowTable from '../components/FlowTable'
import AlertTable from '../components/AlertTable'

export default function NodeDetails() {
  const { id } = useParams()
  const { data: node, error } = usePolling(() => api.node(id), [id])
  const name = node?.hostname
  const series = usePolling(() => (name ? api.timeseries({ minutes: 15, bucket: 30, node: name }) : null), [name])
  const flows = usePolling(() => (name ? api.telemetry({ node: name, limit: 20 }) : null), [name])
  const alerts = usePolling(() => (name ? api.alerts({ node: name, limit: 10 }) : null), [name])

  return (
    <>
      <p><Link to="/nodes">← All nodes</Link></p>
      <h1>{name ?? 'Node'}</h1>
      <PageState error={error} loading={!node} />
      {node && (
        <>
          <div className="grid two">
            <section className="card">
              <h2>Details</h2>
              <dl className="details">
                <dt>Status</dt><dd><StatusBadge status={node.status} /></dd>
                <dt>Mesh IP</dt><dd className="ip">{node.mesh_ip}</dd>
                <dt>Operating system</dt><dd>{node.os || '-'}</dd>
                <dt>Tailscale version</dt><dd>{node.tailscale_version || '-'}</dd>
                <dt>Last heartbeat</dt><dd>{formatTime(node.last_seen)} ({timeAgo(node.last_seen)})</dd>
                <dt>First seen</dt><dd>{formatTime(node.first_seen)}</dd>
              </dl>
            </section>
            <section className="card">
              <h2>Peers seen by this node ({node.peer_count})</h2>
              {node.peers.length === 0 ? <p className="muted">No peers reported.</p> : (
                <table>
                  <thead><tr><th>Peer</th><th>Mesh IP</th><th>Reachable</th></tr></thead>
                  <tbody>
                    {node.peers.map((p) => (
                      <tr key={p.mesh_ip}>
                        <td>{p.hostname}</td><td className="ip">{p.mesh_ip}</td>
                        <td><StatusBadge status={p.online ? 'online' : 'offline'} /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </section>
          </div>
          <section className="card">
            <h2>Traffic to and from {name}, last 15 minutes</h2>
            <TrafficChart points={series.data} />
          </section>
          <section className="card">
            <h2>Alerts for {name}</h2>
            <AlertTable alerts={alerts.data} showDescription={false} />
          </section>
          <section className="card">
            <h2>Recent flows</h2>
            <FlowTable flows={flows.data} />
          </section>
        </>
      )}
    </>
  )
}
