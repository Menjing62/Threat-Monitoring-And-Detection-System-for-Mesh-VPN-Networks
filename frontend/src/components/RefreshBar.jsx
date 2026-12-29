// Auto-refresh controls shown on every page (FR26).
import { POLL_SECONDS, useRefresh } from '../refresh'

export default function RefreshBar() {
  const { paused, setPaused, refreshNow, lastUpdated } = useRefresh()
  return (
    <div className="refresh-bar">
      <span className={`live-pill ${paused ? 'paused' : 'live'}`}>
        <span className="dot" />
        {paused ? 'Paused' : `Live, every ${POLL_SECONDS} s`}
      </span>
      <span className="muted small">Updated {lastUpdated ? lastUpdated.toLocaleTimeString() : '-'}</span>
      <span className="refresh-actions">
        <button className="ghost" onClick={() => setPaused(!paused)}>{paused ? 'Resume' : 'Pause'}</button>
        <button className="ghost" onClick={refreshNow}>Refresh now</button>
      </span>
    </div>
  )
}
