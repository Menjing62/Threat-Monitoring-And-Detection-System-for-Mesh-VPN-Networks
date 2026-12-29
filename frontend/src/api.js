// All calls to the FastAPI backend. Paths start with /api, which Vite
// forwards to the backend (see vite.config.js).

async function request(path, options = {}) {
  const response = await fetch(`/api${path}`, {
    headers: { 'Content-Type': 'application/json' },
    ...options,
  })
  if (!response.ok) {
    let detail = response.statusText
    try { detail = (await response.json()).detail || detail } catch { /* not JSON */ }
    throw new Error(`${response.status} ${detail}`)
  }
  return response.json()
}

// Like request(), but also returns the X-Total-Count header (for paging).
async function requestPage(path) {
  const response = await fetch(`/api${path}`)
  if (!response.ok) {
    let detail = response.statusText
    try { detail = (await response.json()).detail || detail } catch { /* not JSON */ }
    throw new Error(`${response.status} ${typeof detail === 'string' ? detail : 'invalid filter'}`)
  }
  return { rows: await response.json(), total: Number(response.headers.get('X-Total-Count') ?? 0) }
}

// Turns {a: 1, b: ''} into "?a=1", leaving out empty values.
function query(params = {}) {
  const pairs = Object.entries(params).filter(([, v]) => v !== '' && v !== null && v !== undefined)
  const text = new URLSearchParams(pairs).toString()
  return text ? `?${text}` : ''
}

export const api = {
  summary: () => request('/dashboard/summary'),
  nodes: () => request('/nodes'),
  node: (id) => request(`/nodes/${id}`),
  telemetry: (params) => request(`/telemetry${query(params)}`),
  protocolSummary: (minutes) => request(`/telemetry/summary${query({ minutes })}`),
  timeseries: (params) => request(`/telemetry/timeseries${query(params)}`),
  alerts: (params) => request(`/alerts${query(params)}`),
  telemetryPage: (params) => requestPage(`/telemetry${query(params)}`),
  alertsPage: (params) => requestPage(`/alerts${query(params)}`),
  alert: (id) => request(`/alerts/${id}`),
  simulations: () => request('/simulations'),
  simulation: (id) => request(`/simulations/${id}`),
  runnerStatus: () => request('/simulation-runner'),
  authSummary: (minutes) => request(`/auth-events/summary${query({ minutes })}`),
  // FR11: distinct peers and connection attempts per source.
  peerActivity: (seconds) => request(`/telemetry/peer-activity${query({ seconds })}`),
  // FR19: ask the runner on sim-node to execute a lab simulation.
  startSimulation: (body, operatorKey) => request('/simulations', {
    method: 'POST', body: JSON.stringify(body),
    headers: { 'Content-Type': 'application/json', 'X-Operator-Key': operatorKey },
  }),
  setAlertStatus: (id, status) =>
    request(`/alerts/${id}`, { method: 'PATCH', body: JSON.stringify({ status }) }),
}
