import { afterEach, describe, expect, it, vi } from 'vitest';
import { renderToString } from 'react-dom/server';
import { AlertsTable, BarList, SummaryCards, TrafficChart } from '../src/components/Dashboard.jsx';
import { ApiError, analyzeCapture, getHealth, runDemo } from '../src/lib/api.js';
import { formatBytes, formatDuration, formatTime, severityCounts, sparklinePoints } from '../src/lib/format.js';

// React's server renderer separates adjacent text nodes with <!-- --> markers.
const render = (el) => renderToString(el).replaceAll('<!-- -->', '');
const alert = (severity, kind = 'port_scan', message = 'm') => ({ ts: 1700000000, severity, kind, message });

describe('format helpers', () => {
  it('formats bytes', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(1023)).toBe('1023 B');
    expect(formatBytes(1536)).toBe('1.5 KB');
    expect(formatBytes(5 * 1024 * 1024)).toBe('5.0 MB');
    expect(formatBytes(250 * 1024 * 1024)).toBe('250 MB');
  });
  it('formats durations and times', () => {
    expect(formatDuration(2.34)).toBe('2.3 s');
    expect(formatDuration(22.3)).toBe('22 s');
    expect(formatDuration(125)).toBe('2 min 5 s');
    expect(formatTime(1700000000)).toBe('22:13:20');
  });
  it('counts alerts by severity in display order and omits zeros', () => {
    expect(severityCounts([alert('low'), alert('critical'), alert('critical')])).toEqual([['critical', 2], ['low', 1]]);
    expect(severityCounts([])).toEqual([]);
  });
  it('builds chart points scaled into the viewbox', () => {
    expect(sparklinePoints([{ t: 0, bytes: 5 }])).toBe('');
    const pts = sparklinePoints([{ t: 0, bytes: 0 }, { t: 1, bytes: 100 }, { t: 2, bytes: 50 }], 100, 50, 0).split(' ');
    expect(pts).toEqual(['0.0,50.0', '50.0,0.0', '100.0,25.0']);
  });
});

describe('api client', () => {
  afterEach(() => vi.unstubAllGlobals());
  it('uploads the file as multipart form data', async () => {
    const fetchMock = vi.fn().mockResolvedValue({ ok: true, json: async () => ({ alerts: [] }) });
    vi.stubGlobal('fetch', fetchMock);
    await analyzeCapture(new File(['x'], 'cap.pcap'));
    const [url, options] = fetchMock.mock.calls[0];
    expect(url).toBe('/api/analyze');
    expect(options.method).toBe('POST');
    expect(options.body.get('file').name).toBe('cap.pcap');
  });
  it('surfaces the backend error detail', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, status: 400, statusText: 'Bad Request', json: async () => ({ detail: 'Could not read the capture' }) }));
    await expect(runDemo()).rejects.toMatchObject({ message: 'Could not read the capture', status: 400 });
  });
  it('explains an unreachable backend', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new TypeError('fail')));
    const err = await getHealth().catch((e) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err.message).toMatch(/Cannot reach the backend/);
  });
});

describe('dashboard components', () => {
  it('shows summary numbers', () => {
    const html = render(<SummaryCards summary={{ packets: 12345, bytes: 2048, duration_s: 3 }} alerts={[alert('high')]} />);
    expect(html).toMatch(/12,345/);
    expect(html).toMatch(/2\.0 KB/);
    expect(html).toMatch(/3\.0 s/);
  });
  it('lists alerts and escapes text taken from packets', () => {
    const html = render(<AlertsTable alerts={[alert('critical', 'dns_tunnel', '<img src=x onerror=alert(1)>')]} />);
    expect(html).toMatch(/dns_tunnel/);
    expect(html).not.toMatch(/<img src=x/);
  });
  it('says so when nothing was detected, without claiming safety', () => {
    expect(render(<AlertsTable alerts={[]} />)).toMatch(/not proof the network is safe/);
  });
  it('handles short and empty timelines in the chart', () => {
    expect(render(<TrafficChart timeline={[]} />)).toMatch(/Not enough data/);
    expect(render(<TrafficChart timeline={[{ t: 0, bytes: 1 }, { t: 1, bytes: 9 }]} />)).toMatch(/<polyline/);
  });
  it('renders bar lists with a formatter and an empty state', () => {
    expect(render(<BarList title="Top talkers" items={[['10.0.0.1', 2048]]} format={formatBytes} />)).toMatch(/2\.0 KB/);
    expect(render(<BarList title="Ports" items={[]} />)).toMatch(/None/);
  });
});
