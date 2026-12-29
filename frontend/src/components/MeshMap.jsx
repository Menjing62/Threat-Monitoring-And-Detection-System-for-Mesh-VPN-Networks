// Live map of the mesh (Stage 9, Dashboard). Every node is joined to every
// other node, as in a WireGuard full mesh. A link glows when the two nodes
// exchanged traffic in the last 5 minutes; a node with open alerts gets a
// red ring. Click a node to open its page.
import { useNavigate } from 'react-router-dom'

// Wider than tall, so labels beside the side nodes fit.
const WIDTH = 440
const HEIGHT = 330
const CX = WIDTH / 2
const CY = HEIGHT / 2
const RADIUS = 112

function place(nodes) {
  // First node at the top, the rest clockwise around the ring.
  return nodes.map((n, i) => {
    const angle = -Math.PI / 2 + (2 * Math.PI * i) / nodes.length
    return { ...n, x: CX + RADIUS * Math.cos(angle), y: CY + RADIUS * Math.sin(angle) }
  })
}

export default function MeshMap({ nodes, activity, openAlerts }) {
  const navigate = useNavigate()
  if (!nodes?.length) return <p className="muted">No nodes have reported yet.</p>

  const placed = place([...nodes].sort((a, b) => a.mesh_ip.localeCompare(b.mesh_ip, undefined, { numeric: true })))
  const byIp = Object.fromEntries(placed.map((n) => [n.mesh_ip, n]))

  // Links with traffic in either direction.
  const active = new Set()
  for (const source of activity?.sources ?? []) {
    for (const peer of source.peers) {
      if (byIp[source.source_ip] && byIp[peer.ip]) active.add([source.source_ip, peer.ip].sort().join('|'))
    }
  }
  const alerted = new Set((openAlerts ?? []).map((a) => a.node_name).filter(Boolean))

  const links = []
  placed.forEach((a, i) => placed.slice(i + 1).forEach((b) => {
    links.push({ a, b, on: active.has([a.mesh_ip, b.mesh_ip].sort().join('|')) })
  }))

  return (
    <figure className="mesh-map">
      <svg viewBox={`0 0 ${WIDTH} ${HEIGHT}`} role="img"
           aria-label={`Mesh of ${nodes.length} nodes, ${active.size} links with recent traffic`}>
        <circle cx={CX} cy={CY} r={RADIUS} className="mesh-orbit" />
        {links.map(({ a, b, on }) => (
          <line key={`${a.id}-${b.id}`} x1={a.x} y1={a.y} x2={b.x} y2={b.y}
                className={on ? 'mesh-link on' : 'mesh-link'} />
        ))}
        {placed.map((n) => {
          // Label away from the centre: beside side nodes, above/below the others.
          const side = Math.abs(n.x - CX) > 30 ? Math.sign(n.x - CX) : 0
          const below = n.y > CY + 1
          const lx = side ? n.x + side * 24 : n.x
          const ly = side ? n.y - 3 : below ? n.y + 36 : n.y - 42
          const anchor = side > 0 ? 'start' : side < 0 ? 'end' : 'middle'
          return (
            <g key={n.id} className={`mesh-node ${n.status}${alerted.has(n.hostname) ? ' alerted' : ''}`}
               tabIndex={0} role="link" aria-label={`${n.hostname}, ${n.status}`}
               onClick={() => navigate(`/nodes/${n.id}`)}
               onKeyDown={(e) => { if (e.key === 'Enter') navigate(`/nodes/${n.id}`) }}>
              {alerted.has(n.hostname) && <circle cx={n.x} cy={n.y} r={19} className="mesh-alert-ring" />}
              <circle cx={n.x} cy={n.y} r={12} className="mesh-dot" />
              <text x={lx} y={ly} textAnchor={anchor} className="mesh-name">{n.hostname}</text>
              <text x={lx} y={ly + 15} textAnchor={anchor} className="mesh-ip">{n.mesh_ip}</text>
            </g>
          )
        })}
      </svg>
      <figcaption>
        <span><i className="key key-link" /> traffic in the last 5 min</span>
        <span><i className="key key-alert" /> open alerts</span>
        <span><i className="key key-off" /> offline</span>
      </figcaption>
    </figure>
  )
}
