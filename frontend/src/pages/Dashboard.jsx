// Dashboard summary (FR23): nodes, alerts, traffic and recent events at a glance.
import { Link } from 'react-router-dom'
import { api } from '../api'
import { usePolling } from '../refresh'
import { formatBytes, formatNumber } from '../format'
import PageState from '../components/PageState'
import TrafficChart from '../components/TrafficChart'
import SeverityChart from '../components/SeverityChart'
import AlertTable from '../components/AlertTable'
import FlowTable from '../components/FlowTable'
import MeshMap from '../components/MeshMap'

function Stat({ label, value, hint, tone = '' }) {
  return (
    <div className={`stat ${tone}`}>
      <div className="stat-label">{label}</div>
      <div className="stat-value">{value}</div>
      {hint && <div className="stat-hint">{hint}</div>}
    </div>
  )
}

export default function Dashboard() {
  const summary = usePolling(api.summary)
  const nodes = usePolling(api.nodes)
  const activity = usePolling(() => api.peerActivity(300))
  const openAlerts = usePolling(() => api.alerts({ status: 'open', limit: 200 }))
  const series = usePolling(() => api.timeseries({ minutes: 15, bucket: 30 }))
  const flows = usePolling(() => api.telemetry({ limit: 8 }))
  const s = summary.data

  return (
    <>
      <h1>Dashboard</h1>
      <PageState error={summary.error} loading={!s} />
      {s && (
        <>
          <div className="overview">
            <section className="card mesh-card">
              <div className="section-head">
                <h2>Mesh</h2>
                <Link to="/nodes">View nodes</Link>
              </div>
              <MeshMap nodes={nodes.data} activity={activity.data} openAlerts={openAlerts.data} />
            </section>

            <div className="overview-side">
              <section className="card stat-strip" aria-label="Summary">
                <Stat label="Nodes online" value={`${s.nodes.online} of ${s.nodes.total}`}
                      hint={s.nodes.offline ? `${s.nodes.offline} offline` : 'All reporting'}
                      tone={s.nodes.offline ? 'bad' : 'good'} />
                <Stat label="Open alerts" value={s.alerts.open}
                      hint={`${s.alerts.open_by_severity.critical} critical, ${s.alerts.open_by_severity.high} high`}
                      tone={s.alerts.open ? 'bad' : ''} />
                <Stat label="Alerts in 24 h" value={s.alerts.last_24h} />
                <Stat label="Packets in 5 min" value={formatNumber(s.traffic_last_5_min.packets)}
                      hint={`${formatBytes(s.traffic_last_5_min.bytes)} in ${s.traffic_last_5_min.flows} flows`} />
              </section>
              <section className="card">
                <h2>Open alerts by severity</h2>
                <SeverityChart counts={s.alerts.open_by_severity} height="100%" />
              </section>
            </div>
          </div>

          <section className="card">
            <h2>Traffic, last 15 minutes</h2>
            <TrafficChart points={series.data} />
          </section>

          <section className="card">
            <div className="section-head">
              <h2>Recent alerts</h2>
              <Link to="/alerts">View all alerts</Link>
            </div>
            <AlertTable alerts={s.recent_alerts} showDescription={false} />
          </section>

          <section className="card">
            <div className="section-head">
              <h2>Recent network events</h2>
              <Link to="/network">Open network activity</Link>
            </div>
            <FlowTable flows={flows.data} />
          </section>
        </>
      )}
    </>
  )
}
