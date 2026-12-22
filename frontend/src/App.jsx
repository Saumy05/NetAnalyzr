import { useEffect, useRef, useState } from 'react';
import { AlertsTable, BarList, SummaryCards, TrafficChart } from './components/Dashboard.jsx';
import { analyzeCapture, getHealth, runDemo } from './lib/api.js';
import { formatBytes } from './lib/format.js';

export default function App() {
  const [health, setHealth] = useState(null);
  const [result, setResult] = useState(null);
  const [source, setSource] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [dragging, setDragging] = useState(false);
  const input = useRef(null);

  useEffect(() => {
    getHealth().then(setHealth).catch((e) => setError(e.message));
  }, []);

  async function run(label, task) {
    setLoading(true);
    setError('');
    try {
      setResult(await task());
      setSource(label);
    } catch (e) {
      setResult(null);
      setError(e.message);
    } finally {
      setLoading(false);
    }
  }

  const onFile = (file) => file && run(file.name, () => analyzeCapture(file));

  return (
    <main>
      <header>
        <h1>NetAnalyzr</h1>
        <p className="tagline">Upload a packet capture and see port scans, floods, spoofing, leaked credentials and DNS tunneling.</p>
      </header>

      <section
        className={`card drop ${dragging ? 'over' : ''}`}
        onDragOver={(e) => { e.preventDefault(); setDragging(true); }}
        onDragLeave={() => setDragging(false)}
        onDrop={(e) => { e.preventDefault(); setDragging(false); onFile(e.dataTransfer.files[0]); }}
      >
        <p><strong>Drop a .pcap / .pcapng file here</strong>, or</p>
        <div className="row">
          <button className="primary" disabled={loading} onClick={() => input.current.click()}>Choose file</button>
          <button disabled={loading} onClick={() => run('Built-in demo capture', runDemo)}>Try the demo</button>
          <input ref={input} type="file" accept=".pcap,.pcapng,.cap" hidden onChange={(e) => onFile(e.target.files[0])} />
        </div>
        <p className="muted">
          Captures are analyzed in memory and deleted immediately{health ? ` · max ${formatBytes(health.max_upload_mb * 1024 * 1024)}` : ''}.
          Only analyze traffic you are allowed to inspect.
        </p>
      </section>

      {loading && <p role="status">Analyzing…</p>}
      {error && <p className="error card" role="alert">{error}</p>}

      {result && (
        <div aria-live="polite">
          <p className="muted">Results for <strong>{source}</strong></p>
          <SummaryCards summary={result.summary} alerts={result.alerts} />
          {result.notes.map((n) => <p className="warning" key={n}>{n}</p>)}
          <section className="card"><h2>Alerts</h2><AlertsTable alerts={result.alerts} /></section>
          <section className="card"><h2>Traffic</h2><TrafficChart timeline={result.timeline} /></section>
          <div className="trio">
            <section className="card"><BarList title="Protocols (packets)" items={Object.entries(result.summary.protocols)} /></section>
            <section className="card"><BarList title="Top talkers (bytes)" items={result.summary.top_talkers} format={formatBytes} /></section>
            <section className="card"><BarList title="Top destination ports" items={result.summary.top_ports} /></section>
          </div>
        </div>
      )}
    </main>
  );
}
