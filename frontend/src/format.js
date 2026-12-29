// Display helpers. The API sends UTC times ending in "Z"; the browser shows
// them in the viewer's local time zone.

export function formatTime(iso) {
  return iso ? new Date(iso).toLocaleString() : '-'
}

export function formatClock(iso) {
  return iso ? new Date(iso).toLocaleTimeString() : '-'
}

export function formatDayTime(iso) {
  return iso ? new Date(iso).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) : '-'
}

export function timeAgo(iso) {
  if (!iso) return '-'
  const seconds = Math.max(0, Math.round((Date.now() - new Date(iso)) / 1000))
  if (seconds < 60) return `${seconds} s ago`
  if (seconds < 3600) return `${Math.floor(seconds / 60)} min ago`
  if (seconds < 86400) return `${Math.floor(seconds / 3600)} h ago`
  return `${Math.floor(seconds / 86400)} d ago`
}

export function formatNumber(n) {
  return n === null || n === undefined ? '-' : Number(n).toLocaleString()
}

export function formatBytes(n) {
  if (n === null || n === undefined) return '-'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let value = Number(n)
  let unit = 0
  while (value >= 1024 && unit < units.length - 1) { value /= 1024; unit += 1 }
  return `${value.toFixed(unit === 0 ? 0 : 1)} ${units[unit]}`
}

// Unit of an alert's observed_value depends on the rule that raised it.
const VALUE_UNITS = {
  ABNORMAL_UDP_TRAFFIC: 'packets/s',
  REPEATED_REGISTRATION_ATTEMPTS: 'join requests',
  UNUSUAL_PEER_FANOUT: 'different peers',
  HIGH_CONNECTION_FREQUENCY: 'connection attempts',
}

export function formatAlertValue(alert) {
  const unit = VALUE_UNITS[alert.alert_type]
  return unit ? `${formatNumber(alert.observed_value)} ${unit}` : formatNumber(alert.observed_value)
}

// Who an alert is about: the node, or the address of an unregistered machine.
export function alertSource(alert) {
  if (alert.node_name) return alert.node_name
  return alert.source_ip ? `unregistered (${alert.source_ip})` : '-'
}

// What a simulation run asked for, in words (Threat Simulation pages).
export function simulationSize(run, long = false) {
  switch (run.simulation_type) {
    case 'failed_auth':
      return long ? `${run.attempts} join attempt(s) with an invalid key, ${run.duration_seconds} s each`
        : `${run.attempts} attempt(s) × ${run.duration_seconds} s`
    case 'peer_sweep':
      return long ? `1 packet/s to each of ${run.attempts} peer(s) for ${run.duration_seconds} s`
        : `${run.attempts} peer(s) × ${run.duration_seconds} s`
    case 'connection_flood':
      return long ? `${run.rate_pps} TCP connection attempts/s for ${run.duration_seconds} s`
        : `${run.rate_pps} conn/s × ${run.duration_seconds} s`
    default:
      return long ? `${run.rate_pps} packets/s for ${run.duration_seconds} s`
        : `${run.rate_pps}/s × ${run.duration_seconds} s`
  }
}

export function sentUnit(type) {
  return type === 'connection_flood' ? 'Connection attempts' : 'Packets'
}
