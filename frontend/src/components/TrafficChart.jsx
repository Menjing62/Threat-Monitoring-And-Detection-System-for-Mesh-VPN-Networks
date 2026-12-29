// Packets per second per protocol over time (FR07, FR24).
import { CartesianGrid, Legend, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { formatClock, formatDayTime } from '../format'

// Colours come from the theme (styles.css), so they suit dark and light.
export const PROTOCOL_COLORS = { UDP: 'var(--proto-udp)', TCP: 'var(--proto-tcp)', ICMP: 'var(--proto-icmp)', OTHER: 'var(--proto-other)' }

export default function TrafficChart({ points, height = 260 }) {
  if (!points) return null
  // Over a day: show the date as well as the time on the axis.
  const spanMs = points.length > 1 ? new Date(points[points.length - 1].time) - new Date(points[0].time) : 0
  const tickFormat = spanMs > 24 * 3600 * 1000 ? formatDayTime : formatClock
  return (
    <ResponsiveContainer width="100%" height={height}>
      <LineChart data={points} margin={{ top: 8, right: 16, bottom: 0, left: 0 }}>
        <CartesianGrid stroke="var(--grid)" vertical={false} />
        <XAxis dataKey="time" tickFormatter={tickFormat} minTickGap={40} stroke="var(--muted)" fontSize={12} tickLine={false} axisLine={{ stroke: 'var(--line)' }} />
        <YAxis stroke="var(--muted)" fontSize={12} width={56} tickLine={false} axisLine={false}
               label={{ value: 'packets/s', angle: -90, position: 'insideLeft', fill: 'var(--muted)', fontSize: 12 }} />
        <Tooltip labelFormatter={tickFormat} formatter={(v) => [`${v} packets/s`]}
                 contentStyle={{ background: 'var(--raised)', border: '1px solid var(--line)', borderRadius: 8, color: 'var(--text)' }} />
        <Legend iconType="plainline" wrapperStyle={{ fontSize: 12 }} />
        {Object.entries(PROTOCOL_COLORS).map(([protocol, color]) => (
          <Line key={protocol} type="monotone" dataKey={protocol} stroke={color}
                strokeWidth={2} dot={false} isAnimationActive={false} />
        ))}
      </LineChart>
    </ResponsiveContainer>
  )
}
