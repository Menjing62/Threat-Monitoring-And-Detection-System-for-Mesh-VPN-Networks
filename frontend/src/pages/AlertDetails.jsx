// One alert in full, with buttons to acknowledge or resolve it (FR17).
import { useState } from 'react'
import { Link, useParams } from 'react-router-dom'
import { api } from '../api'
import { usePolling, useRefresh } from '../refresh'
import { formatAlertValue, formatTime } from '../format'
import PageState from '../components/PageState'
import { SeverityBadge, StatusBadge } from '../components/Badges'

export default function AlertDetails() {
  const { id } = useParams()
  const { refreshNow } = useRefresh()
  const { data: a, error } = usePolling(() => api.alert(id), [id])
  const [saving, setSaving] = useState(false)
  const [saveError, setSaveError] = useState(null)

  async function setStatus(status) {
    setSaving(true)
    setSaveError(null)
    try {
      await api.setAlertStatus(id, status)
      refreshNow()
    } catch (e) {
      setSaveError(e.message)
    } finally {
      setSaving(false)
    }
  }

  return (
    <>
      <p><Link to="/alerts">← All alerts</Link></p>
      <h1>Alert #{id}</h1>
      <PageState error={error} loading={!a} />
      {a && (
        <div className="grid two">
          <section className="card">
            <h2>{a.alert_type}</h2>
            <dl className="details">
              <dt>Category</dt><dd>{a.category}</dd>
              <dt>Severity</dt><dd><SeverityBadge severity={a.severity} /></dd>
              <dt>Status</dt><dd><StatusBadge status={a.status} /></dd>
              <dt>Observed value</dt><dd>{formatAlertValue(a)}</dd>
              <dt>Detected</dt><dd>{formatTime(a.detected_at)}</dd>
              <dt>Node</dt><dd>{a.node_id
                ? <><Link to={`/nodes/${a.node_id}`}>{a.node_name}</Link> ({a.node_vpn_ip})</>
                : 'not a registered node'}</dd>
              <dt>Source address</dt><dd>{a.source_ip || '-'}</dd>
            </dl>
            <h3>Description</h3>
            <p>{a.description}</p>
            <div className="actions">
              <button disabled={saving || a.status === 'acknowledged'} onClick={() => setStatus('acknowledged')}>Acknowledge</button>
              <button disabled={saving || a.status === 'resolved'} onClick={() => setStatus('resolved')}>Resolve</button>
              <button disabled={saving || a.status === 'open'} onClick={() => setStatus('open')}>Reopen</button>
            </div>
            {saveError && <div className="banner error">Could not update: {saveError}</div>}
          </section>
          <section className="card">
            <h2>Laboratory simulation</h2>
            {a.simulation ? (
              <dl className="details">
                <dt>Simulation</dt><dd>#{a.simulation.simulation_id} ({a.simulation.simulation_type})</dd>
                <dt>Source → target</dt><dd>{a.simulation.source_node} → {a.simulation.target_node}</dd>
                <dt>Started</dt><dd>{formatTime(a.simulation.start_time)}</dd>
                <dt>Ended</dt><dd>{formatTime(a.simulation.end_time)}</dd>
                <dt>Expected event</dt><dd>{a.simulation.expected_event}</dd>
                <dt>Status</dt><dd>{a.simulation.status}</dd>
              </dl>
            ) : <p className="muted">Not linked to a simulation: detected from regular traffic.</p>}
          </section>
        </div>
      )}
    </>
  )
}
