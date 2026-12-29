// Open alerts per severity level as a bar chart (FR25).
import { Bar, BarChart, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'

// Colours come from the theme (styles.css), so they suit dark and light.
export const SEVERITY_COLORS = { low: 'var(--sev-low)', medium: 'var(--sev-medium)', high: 'var(--sev-high)', critical: 'var(--sev-critical)' }

export default function SeverityChart({ counts, height = 200 }) {
  const data = Object.keys(SEVERITY_COLORS).map((severity) => ({ severity, count: counts?.[severity] ?? 0 }))
  return (
    <ResponsiveContainer width="100%" height={height}>
      <BarChart data={data} margin={{ top: 8, right: 8, bottom: 0, left: 0 }}>
        <XAxis dataKey="severity" stroke="var(--muted)" fontSize={12} tickLine={false} axisLine={{ stroke: 'var(--line)' }} />
        <YAxis allowDecimals={false} stroke="var(--muted)" fontSize={12} width={32} tickLine={false} axisLine={false} />
        <Tooltip cursor={{ fill: 'var(--grid)' }}
                 contentStyle={{ background: 'var(--raised)', border: '1px solid var(--line)', borderRadius: 8, color: 'var(--text)' }} />
        <Bar dataKey="count" isAnimationActive={false} radius={[6, 6, 0, 0]} maxBarSize={46}>
          {data.map((d) => <Cell key={d.severity} fill={SEVERITY_COLORS[d.severity]} />)}
        </Bar>
      </BarChart>
    </ResponsiveContainer>
  )
}
