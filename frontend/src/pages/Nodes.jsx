// All mesh nodes with online/offline status (FR01, FR03).
import { Link } from 'react-router-dom'
import { api } from '../api'
import { usePolling } from '../refresh'
import { formatTime, timeAgo } from '../format'
import PageState from '../components/PageState'
import { StatusBadge } from '../components/Badges'

export default function Nodes() {
  const { data: nodes, error } = usePolling(api.nodes)
  return (
    <>
      <h1>Nodes</h1>
      <PageState error={error} loading={!nodes} />
      {nodes && (
        <section className="card">
          {nodes.length === 0 ? <p className="muted">No nodes have sent a heartbeat yet.</p> : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr><th>Node</th><th>Mesh IP</th><th>Status</th><th>Last heartbeat</th><th>Peers</th></tr>
                </thead>
                <tbody>
                  {nodes.map((n) => (
                    <tr key={n.id}>
                      <td><Link to={`/nodes/${n.id}`}>{n.hostname}</Link></td>
                      <td className="ip">{n.mesh_ip}</td>
                      <td><StatusBadge status={n.status} /></td>
                      <td title={formatTime(n.last_seen)}>{timeAgo(n.last_seen)}</td>
                      <td className="num">{n.peer_count}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      )}
    </>
  )
}
