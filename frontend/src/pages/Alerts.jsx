// Recent alerts and alert history with filters (FR16, FR18, FR25).
import { useState } from 'react'
import { api } from '../api'
import { usePolling } from '../refresh'
import PageState from '../components/PageState'
import AlertTable from '../components/AlertTable'

const SEVERITIES = ['low', 'medium', 'high', 'critical']
const STATUSES = ['open', 'acknowledged', 'resolved']
const RANGES = [['', 'All time'], [60, 'Last hour'], [1440, 'Last 24 hours'], [10080, 'Last 7 days']]

export default function Alerts() {
  const [severity, setSeverity] = useState('')
  const [status, setStatus] = useState('')
  const [node, setNode] = useState('')
  const [minutes, setMinutes] = useState('')

  const nodes = usePolling(api.nodes)
  const alerts = usePolling(() => api.alerts({ severity, status, node, minutes, limit: 200 }),
    [severity, status, node, minutes])

  return (
    <>
      <h1>Alerts</h1>
      <div className="filters card">
        <label>Severity
          <select value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">All</option>
            {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </label>
        <label>Status
          <select value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="">All</option>
            {STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
          </select>
        </label>
        <label>Node
          <select value={node} onChange={(e) => setNode(e.target.value)}>
            <option value="">All nodes</option>
            {nodes.data?.map((n) => <option key={n.id} value={n.hostname}>{n.hostname}</option>)}
          </select>
        </label>
        <label>Time
          <select value={minutes} onChange={(e) => setMinutes(e.target.value)}>
            {RANGES.map(([value, label]) => <option key={label} value={value}>{label}</option>)}
          </select>
        </label>
      </div>
      <PageState error={alerts.error} loading={!alerts.data} />
      {alerts.data && (
        <section className="card">
          <h2>{alerts.data.length} alert{alerts.data.length === 1 ? '' : 's'}</h2>
          <AlertTable alerts={alerts.data} />
        </section>
      )}
    </>
  )
}
