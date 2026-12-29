// One simulation run with the alerts it triggered (FR22).
import { Link, useParams } from 'react-router-dom'
import { api } from '../api'
import { usePolling } from '../refresh'
import { formatNumber, formatTime, sentUnit, simulationSize } from '../format'
import PageState from '../components/PageState'
import AlertTable from '../components/AlertTable'
import { DetectedBadge, OutcomeBadge, RunBadge } from '../components/Badges'

export default function SimulationDetails() {
  const { id } = useParams()
  const { data: r, error } = usePolling(() => api.simulation(id), [id])

  return (
    <>
      <p><Link to="/simulations">← All simulations</Link></p>
      <h1>Simulation #{id}</h1>
      <PageState error={error} loading={!r} />
      {r && (
        <>
          <section className="card lab-warning">
            <h2>{r.simulation_type} - laboratory simulation</h2>
            <dl className="details">
              <dt>Source → target</dt><dd>{r.source_node} → {r.target_node}{r.target_ip && ` (${r.target_ip})`}</dd>
              <dt>Requested</dt><dd>{simulationSize(r, true)}, at {formatTime(r.requested_at)}</dd>
              <dt>Started</dt><dd>{r.start_time ? formatTime(r.start_time) : 'waiting for the runner'}</dd>
              <dt>Ended</dt><dd>{formatTime(r.end_time)}</dd>
              <dt>Run status</dt><dd><RunBadge status={r.status} /></dd>
              {r.simulation_type !== 'failed_auth' && <><dt>{sentUnit(r.simulation_type)} sent</dt><dd>{formatNumber(r.packets_sent)}</dd></>}
              <dt>Result</dt><dd>{r.result_message || '-'}</dd>
              <dt>Expected event</dt><dd>{r.expected_event}</dd>
              <dt>Detection</dt><dd><DetectedBadge detected={r.detected} status={r.status} /></dd>
              <dt>Time to detect</dt><dd>{r.time_to_detect_seconds != null ? `${r.time_to_detect_seconds} s after start` : '-'}</dd>
              <dt>Outcome</dt><dd><OutcomeBadge outcome={r.outcome} /></dd>
            </dl>
          </section>
          <section className="card">
            <h2>Alerts linked to this run</h2>
            <AlertTable alerts={r.alerts} />
          </section>
        </>
      )}
    </>
  )
}
