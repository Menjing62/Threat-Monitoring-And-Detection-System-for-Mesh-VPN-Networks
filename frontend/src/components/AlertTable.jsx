// List of alerts; each row links to the Alert Details page (FR16, FR18).
import { Link } from 'react-router-dom'
import { SeverityBadge, StatusBadge } from './Badges'
import { alertSource, formatAlertValue, formatTime } from '../format'

export default function AlertTable({ alerts, showDescription = true }) {
  if (!alerts?.length) return <p className="muted">No alerts.</p>
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>ID</th><th>Detected</th><th>Node</th><th>Type</th><th>Severity</th>
            <th>Value</th><th>Status</th>{showDescription && <th>Description</th>}
          </tr>
        </thead>
        <tbody>
          {alerts.map((a) => (
            <tr key={a.alert_id}>
              <td><Link to={`/alerts/${a.alert_id}`}>#{a.alert_id}</Link></td>
              <td className="nowrap">{formatTime(a.detected_at)}</td>
              <td className="nowrap">{alertSource(a)}</td>
              <td><div>{a.alert_type}</div><div className="muted small">{a.category}</div></td>
              <td><SeverityBadge severity={a.severity} /></td>
              <td className="num">{formatAlertValue(a)}</td>
              <td><StatusBadge status={a.status} /></td>
              {showDescription && <td className="description">{a.description}</td>}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
