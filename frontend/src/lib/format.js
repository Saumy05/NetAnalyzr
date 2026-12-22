// Formatting and severity helpers (severities match backend/src/netanalyzr/models.py).
export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low'];
export const SEVERITY_COLORS = { critical: '#b91c1c', high: '#c2410c', medium: '#a16207', low: '#1d4ed8' };

export function formatBytes(n = 0) {
  if (n < 1024) return `${n} B`;
  const units = ['KB', 'MB', 'GB', 'TB'];
  let value = n / 1024;
  let i = 0;
  while (value >= 1024 && i < units.length - 1) { value /= 1024; i++; }
  return `${value.toFixed(value < 10 ? 1 : 0)} ${units[i]}`;
}

export function formatDuration(seconds = 0) {
  if (seconds < 60) return `${seconds.toFixed(seconds < 10 ? 1 : 0)} s`;
  const m = Math.floor(seconds / 60);
  return `${m} min ${Math.round(seconds - m * 60)} s`;
}

/** UTC wall-clock time for a unix timestamp. */
export const formatTime = (ts) => new Date(ts * 1000).toISOString().slice(11, 19);

/** Count alerts by severity, in display order, omitting zeros. */
export function severityCounts(alerts = []) {
  return SEVERITY_ORDER
    .map((s) => [s, alerts.filter((a) => a.severity === s).length])
    .filter(([, n]) => n > 0);
}

/** SVG polyline points for a bytes-per-second series scaled into width x height. */
export function sparklinePoints(timeline = [], width = 600, height = 120, pad = 6) {
  if (timeline.length < 2) return '';
  const peak = Math.max(...timeline.map((p) => p.bytes), 1);
  const step = (width - 2 * pad) / (timeline.length - 1);
  return timeline
    .map((p, i) => `${(pad + i * step).toFixed(1)},${(height - pad - (p.bytes / peak) * (height - 2 * pad)).toFixed(1)}`)
    .join(' ');
}
