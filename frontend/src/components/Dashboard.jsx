import { SEVERITY_COLORS, formatBytes, formatDuration, formatTime, severityCounts, sparklinePoints } from '../lib/format.js';

export function SummaryCards({ summary, alerts }) {
  const cards = [
    ['Packets', summary.packets.toLocaleString()],
    ['Traffic', formatBytes(summary.bytes)],
    ['Duration', formatDuration(summary.duration_s)],
    ['Alerts', alerts.length],
  ];
  return (
    <div className="cards">
      {cards.map(([label, value]) => (
        <div className="stat" key={label}><b>{value}</b><span>{label}</span></div>
      ))}
    </div>
  );
}

export function AlertsTable({ alerts }) {
  if (alerts.length === 0) {
    return <p className="ok">No suspicious activity detected. This is not proof the network is safe.</p>;
  }
  return (
    <>
      <div className="chips">
        {severityCounts(alerts).map(([s, n]) => (
          <span className="chip" key={s} style={{ borderColor: SEVERITY_COLORS[s] }}>
            <b style={{ color: SEVERITY_COLORS[s] }}>{n}</b> {s}
          </span>
        ))}
      </div>
      <div className="table-wrap">
        <table>
          <thead><tr><th>Time (UTC)</th><th>Severity</th><th>Type</th><th>Details</th></tr></thead>
          <tbody>
            {alerts.map((a, i) => (
              <tr key={`${a.kind}-${a.ts}-${i}`}>
                <td>{formatTime(a.ts)}</td>
                <td><span className="sev" style={{ background: SEVERITY_COLORS[a.severity] }}>{a.severity}</span></td>
                <td><code>{a.kind}</code></td>
                <td>{a.message}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </>
  );
}

export function TrafficChart({ timeline }) {
  const points = sparklinePoints(timeline);
  if (!points) return <p className="muted">Not enough data for a chart (needs at least two seconds of traffic).</p>;
  const peak = Math.max(...timeline.map((p) => p.bytes));
  return (
    <figure>
      <svg viewBox="0 0 600 120" width="100%" height="120" role="img" aria-label="Bytes per second over time">
        <polyline fill="none" stroke="#6366f1" strokeWidth="2" points={points} />
      </svg>
      <figcaption className="muted">Bytes per second · peak {formatBytes(peak)}/s · {timeline.length} s</figcaption>
    </figure>
  );
}

export function BarList({ title, items, format = (v) => v }) {
  const peak = Math.max(...items.map(([, v]) => v), 1);
  return (
    <div>
      <h3>{title}</h3>
      {items.length === 0 && <p className="muted">None</p>}
      <ul className="bars">
        {items.map(([label, value]) => (
          <li key={label}>
            <span className="bar-label" title={String(label)}>{String(label)}</span>
            <span className="bar-track"><span className="bar-fill" style={{ width: `${Math.max(2, (value / peak) * 100)}%` }} /></span>
            <span className="bar-value">{format(value)}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}
