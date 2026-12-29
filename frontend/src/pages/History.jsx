// Historical Data (FR27, FR28, FR29): stored telemetry and alerts for any time
// range, with filters and paging. Times are entered and shown in local time;
// the browser converts them to UTC for the API.
import { useState } from 'react'
import { api } from '../api'
import { usePolling } from '../refresh'
import PageState from '../components/PageState'
import TrafficChart, { PROTOCOL_COLORS } from '../components/TrafficChart'
import FlowTable from '../components/FlowTable'
import AlertTable from '../components/AlertTable'

const PAGE_SIZE = 50
const QUICK = [[1, 'Last hour'], [24, 'Last 24 hours'], [24 * 7, 'Last 7 days'], [24 * 30, 'Last 30 days']]
const SEVERITIES = ['low', 'medium', 'high', 'critical']
const STATUSES = ['open', 'acknowledged', 'resolved']
const ALERT_TYPES = ['ABNORMAL_UDP_TRAFFIC', 'REPEATED_REGISTRATION_ATTEMPTS', 'UNUSUAL_PEER_FANOUT', 'HIGH_CONNECTION_FREQUENCY']

// Value for an <input type="datetime-local">, in local time.
function toLocalInput(date) {
  const pad = (n) => String(n).padStart(2, '0')
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`
}

// The selected range as UTC ISO strings. Quick ranges are worked out at
// every refresh, so "last hour" keeps moving; a custom range stays fixed.
function rangeFor(range) {
  if (range.hours) {
    const end = new Date()
    return { start: new Date(end - range.hours * 3600 * 1000).toISOString(), end: end.toISOString() }
  }
  return { start: new Date(range.from).toISOString(), end: new Date(range.to).toISOString() }
}

function Pager({ page, setPage, total }) {
  const pages = Math.max(1, Math.ceil(total / PAGE_SIZE))
  const first = total ? page * PAGE_SIZE + 1 : 0
  const last = Math.min(total, (page + 1) * PAGE_SIZE)
  return (
    <div className="pager">
      <span className="muted">Showing {first}-{last} of {total.toLocaleString()}</span>
      <button disabled={page === 0} onClick={() => setPage(page - 1)}>Newer</button>
      <span>Page {page + 1} of {pages}</span>
      <button disabled={page + 1 >= pages} onClick={() => setPage(page + 1)}>Older</button>
    </div>
  )
}

export default function History() {
  const [tab, setTab] = useState('telemetry')
  const [range, setRange] = useState({ hours: 24 })
  const now = new Date()
  const [from, setFrom] = useState(toLocalInput(new Date(now - 24 * 3600 * 1000)))
  const [to, setTo] = useState(toLocalInput(now))
  const [node, setNode] = useState('')
  const [protocol, setProtocol] = useState('')
  const [severity, setSeverity] = useState('')
  const [status, setStatus] = useState('')
  const [alertType, setAlertType] = useState('')
  const [page, setPage] = useState(0)

  const customInvalid = !range.hours && !(from && to && new Date(from) < new Date(to))
  const rangeKey = JSON.stringify(range)
  const reset = (setter) => (e) => { setter(e.target.value); setPage(0) }

  const nodes = usePolling(api.nodes)
  const telemetry = usePolling(() => (tab !== 'telemetry' || customInvalid ? null
    : api.telemetryPage({ ...rangeFor(range), node, protocol, limit: PAGE_SIZE, offset: page * PAGE_SIZE })),
  [tab, rangeKey, node, protocol, page, customInvalid])
  const chart = usePolling(() => {
    if (tab !== 'telemetry' || customInvalid) return null
    const r = rangeFor(range)
    const bucket = Math.max(30, Math.ceil((new Date(r.end) - new Date(r.start)) / 1000 / 120))
    return api.timeseries({ ...r, node, bucket })
  }, [tab, rangeKey, node, customInvalid])
  const alerts = usePolling(() => (tab !== 'alerts' || customInvalid ? null
    : api.alertsPage({ ...rangeFor(range), node, severity, status, alert_type: alertType,
      limit: PAGE_SIZE, offset: page * PAGE_SIZE })),
  [tab, rangeKey, node, severity, status, alertType, page, customInvalid])

  const current = tab === 'telemetry' ? telemetry : alerts

  return (
    <>
      <h1>Historical Data</h1>
      <div className="tabs">
        <button className={tab === 'telemetry' ? 'active' : ''} onClick={() => { setTab('telemetry'); setPage(0) }}>Telemetry</button>
        <button className={tab === 'alerts' ? 'active' : ''} onClick={() => { setTab('alerts'); setPage(0) }}>Alerts</button>
      </div>

      <div className="filters card">
        <label>Time range
          <select value={range.hours ?? 'custom'} onChange={(e) => {
            setPage(0)
            setRange(e.target.value === 'custom' ? { from, to } : { hours: Number(e.target.value) })
          }}>
            {QUICK.map(([hours, label]) => <option key={hours} value={hours}>{label}</option>)}
            <option value="custom">Custom...</option>
          </select>
        </label>
        {!range.hours && (
          <>
            <label>From (local time)
              <input type="datetime-local" value={from} onChange={(e) => { setFrom(e.target.value); setRange({ from: e.target.value, to }); setPage(0) }} />
            </label>
            <label>To (local time)
              <input type="datetime-local" value={to} onChange={(e) => { setTo(e.target.value); setRange({ from, to: e.target.value }); setPage(0) }} />
            </label>
          </>
        )}
        <label>Node
          <select value={node} onChange={reset(setNode)}>
            <option value="">All nodes</option>
            {nodes.data?.map((n) => <option key={n.id} value={n.hostname}>{n.hostname}</option>)}
          </select>
        </label>
        {tab === 'telemetry' ? (
          <label>Protocol
            <select value={protocol} onChange={reset(setProtocol)}>
              <option value="">All</option>
              {Object.keys(PROTOCOL_COLORS).map((p) => <option key={p} value={p}>{p}</option>)}
            </select>
          </label>
        ) : (
          <>
            <label>Severity
              <select value={severity} onChange={reset(setSeverity)}>
                <option value="">All</option>
                {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
              </select>
            </label>
            <label>Status
              <select value={status} onChange={reset(setStatus)}>
                <option value="">All</option>
                {STATUSES.map((s) => <option key={s} value={s}>{s}</option>)}
              </select>
            </label>
            <label>Type
              <select value={alertType} onChange={reset(setAlertType)}>
                <option value="">All</option>
                {ALERT_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
              </select>
            </label>
          </>
        )}
      </div>

      {customInvalid && <div className="banner error">"From" must be earlier than "To".</div>}
      <PageState error={current.error} loading={!customInvalid && !current.data} />

      {tab === 'telemetry' && telemetry.data && (
        <>
          <section className="card">
            <h2>Packets per second in this range{node && ` - ${node}`}</h2>
            <TrafficChart points={chart.data} />
          </section>
          <section className="card">
            <h2>Stored flow records</h2>
            <Pager page={page} setPage={setPage} total={telemetry.data.total} />
            <FlowTable flows={telemetry.data.rows} />
          </section>
        </>
      )}
      {tab === 'alerts' && alerts.data && (
        <section className="card">
          <h2>Stored alerts</h2>
          <Pager page={page} setPage={setPage} total={alerts.data.total} />
          <AlertTable alerts={alerts.data.rows} />
        </section>
      )}
    </>
  )
}
