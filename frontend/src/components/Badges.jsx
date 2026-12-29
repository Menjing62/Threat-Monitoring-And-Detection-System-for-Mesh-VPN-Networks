// Small coloured labels for severity (FR14, FR25) and status (FR03).

export function SeverityBadge({ severity }) {
  return <span className={`badge sev-${severity}`}>{severity}</span>
}

export function StatusBadge({ status }) {
  return <span className={`badge status-${status}`}>{status}</span>
}

// Simulation run state and whether the expected alert was raised (FR22).
export function RunBadge({ status }) {
  return <span className={`badge run-${status}`}>{status}</span>
}

export function DetectedBadge({ detected, status }) {
  if ((status === 'pending' || status === 'running') && !detected) return <span className="badge run-running">waiting</span>
  if (status === 'rejected' || status === 'failed') return <span className="muted">-</span>
  return <span className={`badge ${detected ? 'status-resolved' : 'status-open'}`}>{detected ? 'detected' : 'not detected'}</span>
}

// Did the system behave as the run expected? (alert raised, or correctly none)
export function OutcomeBadge({ outcome }) {
  const tone = { 'as expected': 'status-resolved', missed: 'status-open', 'unexpected alert': 'status-open' }[outcome]
  return tone ? <span className={`badge ${tone}`}>{outcome}</span> : <span className="muted small">{outcome}</span>
}
