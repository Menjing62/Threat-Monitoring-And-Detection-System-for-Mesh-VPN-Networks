// Recent flow records (FR07). "unregistered" = IP that is not a known node.
import { formatBytes, formatNumber, formatTime } from '../format'

export default function FlowTable({ flows }) {
  if (!flows?.length) return <p className="muted">No traffic recorded.</p>
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th>Time</th><th>Source</th><th>Destination</th><th>Protocol</th>
            <th>Ports</th><th>Packets</th><th>Bytes</th><th>Duration</th><th>Conn.</th>
          </tr>
        </thead>
        <tbody>
          {flows.map((f) => (
            <tr key={f.telemetry_id}>
              <td className="nowrap">{formatTime(f.timestamp)}</td>
              <td><div>{f.source_node ?? 'unregistered'}</div><div className="muted ip">{f.source_ip}</div></td>
              <td><div>{f.destination_node ?? 'unregistered'}</div><div className="muted ip">{f.destination_ip}</div></td>
              <td><span className={`proto proto-${f.protocol}`}>{f.protocol}</span></td>
              <td className="nowrap">{f.protocol === 'TCP' || f.protocol === 'UDP' ? `${f.source_port} → ${f.destination_port}` : '-'}</td>
              <td className="num">{formatNumber(f.packet_count)}</td>
              <td className="num">{formatBytes(f.byte_count)}</td>
              <td className="num">{f.flow_duration.toFixed(1)} s</td>
              <td className="num">{f.connection_frequency}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
