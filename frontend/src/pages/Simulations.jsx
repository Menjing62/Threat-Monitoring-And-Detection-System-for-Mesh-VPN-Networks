// Threat Simulation page (FR19, FR20, FR22): start a LABORATORY simulation and
// see every run with its start, end, result and whether it was detected.
//
// The button only creates a request. The runner on sim-node picks it up,
// checks every safety rule again against its own allowlist, and only then
// sends traffic. The browser never talks to sim-node.
import { useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api'
import { usePolling, useRefresh } from '../refresh'
import { formatNumber, formatTime, simulationSize } from '../format'
import PageState from '../components/PageState'
import { DetectedBadge, OutcomeBadge, RunBadge, StatusBadge } from '../components/Badges'

function StartForm({ status }) {
  const { refreshNow } = useRefresh()
  const runner = status.runners.find((r) => r.online) ?? status.runners[0]
  const targets = runner?.allowed_targets ?? []
  const maxRate = Math.min(status.max_rate_pps, runner?.max_rate_pps ?? status.max_rate_pps)
  const maxDuration = Math.min(status.max_duration_seconds, runner?.max_duration_seconds ?? status.max_duration_seconds)

  const authEnabled = Boolean(runner?.login_server && runner?.max_auth_attempts)
  // Stage 8 (FR11): an older runner does not report max_connection_rate.
  const peerEnabled = Boolean(runner?.max_connection_rate)
  const maxConnRate = Math.min(status.max_connection_rate, runner?.max_connection_rate ?? 0)
  const [type, setType] = useState('udp_burst')
  const [attempts, setAttempts] = useState(1)
  const [timeout, setTimeoutSeconds] = useState(20)
  const [target, setTarget] = useState('')
  const [rate, setRate] = useState(1000)
  const [connRate, setConnRate] = useState(5)
  const [peers, setPeers] = useState(3)
  const [duration, setDuration] = useState(15)
  const [operatorKey, setOperatorKey] = useState('')
  const [confirmed, setConfirmed] = useState(false)
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState(null)

  const chosen = target || targets[0]?.name || ''
  const maxAttempts = runner?.max_auth_attempts ?? 0
  // peer_sweep contacts the first N names of the runner's allowlist, sorted.
  const sweepNames = targets.map((t) => t.name).sort().slice(0, peers)
  const durationOk = duration >= 1 && duration <= maxDuration
  const valuesOk = {
    failed_auth: attempts >= 1 && attempts <= maxAttempts && timeout >= 5 && timeout <= 20,
    udp_burst: chosen && rate >= 1 && rate <= maxRate && durationOk,
    peer_sweep: peers >= 1 && peers <= targets.length && durationOk,
    connection_flood: chosen && connRate >= 1 && connRate <= maxConnRate && durationOk,
  }[type]
  const ready = runner?.online && confirmed && operatorKey && valuesOk

  async function start() {
    setBusy(true)
    setMessage(null)
    try {
      const common = { source: runner.node_name, simulation_type: type, confirm_lab: true }
      const body = {
        failed_auth: { attempts: Number(attempts), duration_seconds: Number(timeout) },
        udp_burst: { target: chosen, rate_pps: Number(rate), duration_seconds: Number(duration) },
        peer_sweep: { peers: Number(peers), duration_seconds: Number(duration) },
        connection_flood: { target: chosen, rate_pps: Number(connRate), duration_seconds: Number(duration) },
      }[type]
      const sim = await api.startSimulation({ ...common, ...body }, operatorKey)
      setMessage({ ok: true, text: `Simulation #${sim.simulation_id} requested. The runner on ${runner.node_name} will check it and start within a few seconds.` })
      setConfirmed(false)
      refreshNow()
    } catch (e) {
      setMessage({ ok: false, text: e.message })
    } finally {
      setBusy(false)
    }
  }

  if (!runner) {
    return <p className="muted">No simulation runner has reported in. Start it on sim-node: <code>python3 simulate.py runner</code></p>
  }

  const targetSelect = (
    <label>Target (allowlisted only)
      <select value={chosen} onChange={(e) => setTarget(e.target.value)}>
        {targets.map((t) => <option key={t.name} value={t.name}>{t.name} ({t.mesh_ip})</option>)}
      </select>
    </label>
  )
  const durationInput = (
    <label>Duration, s (1-{maxDuration})
      <input type="number" min="1" max={maxDuration} value={duration} onChange={(e) => setDuration(Number(e.target.value))} />
    </label>
  )
  const fields = {
    failed_auth: (
      <>
        <label>Target
          <input type="text" value={`Headscale ${runner.login_server}`} disabled />
        </label>
        <label>Join attempts (1-{maxAttempts})
          <input type="number" min="1" max={maxAttempts} value={attempts} onChange={(e) => setAttempts(Number(e.target.value))} />
        </label>
        <label>Timeout per attempt, s (5-20)
          <input type="number" min="5" max="20" value={timeout} onChange={(e) => setTimeoutSeconds(Number(e.target.value))} />
        </label>
      </>
    ),
    udp_burst: (
      <>
        {targetSelect}
        <label>Rate, packets/s (1-{maxRate})
          <input type="number" min="1" max={maxRate} value={rate} onChange={(e) => setRate(Number(e.target.value))} />
        </label>
        {durationInput}
      </>
    ),
    peer_sweep: (
      <>
        <label>Peers to contact (1-{targets.length})
          <input type="number" min="1" max={targets.length} value={peers} onChange={(e) => setPeers(Number(e.target.value))} />
        </label>
        {durationInput}
      </>
    ),
    connection_flood: (
      <>
        {targetSelect}
        <label>Connection attempts/s (1-{maxConnRate})
          <input type="number" min="1" max={maxConnRate} value={connRate} onChange={(e) => setConnRate(Number(e.target.value))} />
        </label>
        {durationInput}
      </>
    ),
  }[type]

  const expectAlert = (yes, alertType) => (yes
    ? <>An <strong>{alertType}</strong> alert is expected.</>
    : <><strong>No alert</strong> is expected (a false-positive check).</>)
  const connTotal = connRate * duration
  const expectation = {
    failed_auth: <>A temporary Tailscale client on {runner.node_name} tries to join with an invalid lab key,
      {' '}{attempts} time(s); its real connection is not touched. Each refused attempt makes the client
      retry, so a <strong>REPEATED_REGISTRATION_ATTEMPTS</strong> alert is expected.</>,
    udp_burst: <>{formatNumber(rate * duration)} packets to {chosen} on UDP port 9999.{' '}
      {rate > status.udp_threshold_pps
        ? <>Above the {status.udp_threshold_pps} packets/s threshold: </>
        : <>At or below the {status.udp_threshold_pps} packets/s threshold: </>}
      {expectAlert(rate > status.udp_threshold_pps, 'ABNORMAL_UDP_TRAFFIC')}</>,
    peer_sweep: <>One labelled UDP packet per second to each of {sweepNames.join(', ') || '-'} (port 9999),
      {' '}{formatNumber(peers * duration)} packets in total. {peers} peer(s) against a threshold
      of {status.peer_fanout_threshold} in {status.peer_window_seconds} s: {expectAlert(peers >= status.peer_fanout_threshold, 'UNUSUAL_PEER_FANOUT')}</>,
    connection_flood: <>{formatNumber(connTotal)} TCP connection attempts to {chosen} port 9999 (SYN only, no data).
      {' '}Against a threshold of {status.connection_attempt_threshold} in {status.peer_window_seconds} s:{' '}
      {expectAlert(connTotal >= status.connection_attempt_threshold, 'HIGH_CONNECTION_FREQUENCY')}</>,
  }[type]

  return (
    <>
      <p>
        Runner on <strong>{runner.node_name}</strong>: <StatusBadge status={runner.online ? 'online' : 'offline'} />
        {!runner.online && <span className="muted"> - start it with <code>python3 simulate.py runner</code></span>}
      </p>
      <div className="sim-form">
        <label>Type
          <select value={type} onChange={(e) => setType(e.target.value)}>
            <option value="udp_burst">Abnormal UDP traffic (udp_burst)</option>
            <option value="failed_auth" disabled={!authEnabled}>
              Failed authentication (failed_auth){authEnabled ? '' : ' - not set up on the runner'}
            </option>
            <option value="peer_sweep" disabled={!peerEnabled}>
              Many peers (peer_sweep){peerEnabled ? '' : ' - update simulate.py on the runner'}
            </option>
            <option value="connection_flood" disabled={!peerEnabled}>
              Frequent connections (connection_flood){peerEnabled ? '' : ' - update simulate.py on the runner'}
            </option>
          </select>
        </label>
        {fields}
        <label>Operator key
          <input type="password" value={operatorKey} autoComplete="off" onChange={(e) => setOperatorKey(e.target.value)} />
        </label>
        <label className="confirm">
          <input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />
          &nbsp;I confirm this is a laboratory simulation on my own testbed
        </label>
        <button className="primary" disabled={!ready || busy} onClick={start}>Start simulation</button>
      </div>
      <p className="expectation">{expectation}</p>
      {message && <div className={`banner ${message.ok ? 'ok' : 'error'}`}>{message.text}</div>}
    </>
  )
}

export default function Simulations() {
  const status = usePolling(api.runnerStatus)
  const { data: runs, error } = usePolling(api.simulations)
  const finished = runs?.filter((r) => r.status === 'completed') ?? []
  const asExpected = finished.filter((r) => r.outcome === 'as expected').length

  return (
    <>
      <h1>Threat Simulation</h1>
      <section className="card lab-warning">
        <h2>Start a laboratory simulation</h2>
        <ul className="rules">
          <li>Targets: only nodes in sim-node's <code>allowed_targets.yaml</code>, inside 100.64.0.0/10.</li>
          <li>The runner re-checks everything itself: target registered and online, same IP, direct lab-LAN path (never a relay).</li>
          <li>UDP limits: at most 2000 packets/s for 30 s, 100-byte packets to port 9999. Failed authentication: at most 3 attempts of 20 s, only against the lab's own Headscale.</li>
          <li>Peer behaviour (FR11): a sweep sends 1 labelled packet per second to each chosen allowlisted peer; connection attempts are at most 10/s for 30 s to port 9999. One run at a time.</li>
          <li>Starting a run needs the operator key; every run is recorded below.</li>
        </ul>
        <PageState error={status.error} loading={!status.data} />
        {status.data && <StartForm status={status.data} />}
      </section>

      <PageState error={error} loading={!runs} />
      {runs && (
        <section className="card">
          <h2>{runs.length} run{runs.length === 1 ? '' : 's'} · {asExpected} of {finished.length} completed runs behaved as expected</h2>
          {runs.length === 0 ? <p className="muted">No simulations have been run yet.</p> : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>ID</th><th>Requested</th><th>Source → target</th><th>Size</th><th>Run</th>
                    <th>Sent</th><th>Expected</th><th>Detection</th><th>Delay</th><th>Outcome</th><th>Result</th>
                  </tr>
                </thead>
                <tbody>
                  {runs.map((r) => (
                    <tr key={r.simulation_id}>
                      <td><Link to={`/simulations/${r.simulation_id}`}>#{r.simulation_id}</Link></td>
                      <td className="nowrap">{formatTime(r.requested_at)}</td>
                      <td className="nowrap">{r.source_node} → {r.target_node}</td>
                      <td className="num">{simulationSize(r)}</td>
                      <td><RunBadge status={r.status} /></td>
                      <td className="num">{r.simulation_type === 'failed_auth' ? '-' : formatNumber(r.packets_sent)}</td>
                      <td className="small">{r.expected_event}</td>
                      <td><DetectedBadge detected={r.detected} status={r.status} /></td>
                      <td className="num">{r.time_to_detect_seconds != null ? `${r.time_to_detect_seconds} s` : '-'}</td>
                      <td><OutcomeBadge outcome={r.outcome} /></td>
                      <td className="description">{r.result_message || '-'}</td>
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
