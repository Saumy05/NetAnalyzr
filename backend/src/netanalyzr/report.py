"""Render analysis results as text, JSON or a self-contained HTML page."""
from __future__ import annotations

import html
import json
from datetime import datetime, timezone
from typing import List

from .analyzer import Analyzer
from .models import Alert

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _fmt_ts(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%H:%M:%S")


def _sorted(alerts: List[Alert]) -> List[Alert]:
    return sorted(alerts, key=lambda a: (_SEV_ORDER.get(a.severity, 9), a.ts))


def format_alert(a: Alert) -> str:
    return f"[{_fmt_ts(a.ts)}] {a.severity.upper():<8} {a.kind:<22} {a.message}"


def to_text(an: Analyzer) -> str:
    s = an.stats.summary()
    lines = [
        "NetAnalyzr summary",
        "=" * 60,
        f"Packets: {s['packets']}   Bytes: {s['bytes']}   Duration: {s['duration_s']}s",
        "Protocols: " + ", ".join(f"{k}={v}" for k, v in s["protocols"].items()),
        "Top talkers: " + ", ".join(f"{ip} ({b}B)" for ip, b in s["top_talkers"]),
        "Top ports: " + ", ".join(f"{p} ({c})" for p, c in s["top_ports"]),
        "",
        f"Alerts: {len(an.alerts)}",
        "-" * 60,
    ]
    lines += [format_alert(a) for a in _sorted(an.alerts)] or ["No suspicious activity detected."]
    return "\n".join(lines)


def to_dict(an: Analyzer, notes: List[str] | None = None) -> dict:
    """Everything a client needs: summary, per-second traffic timeline and sorted alerts."""
    first = an.stats.first_ts or 0.0
    return {
        "summary": an.stats.summary(top=8),
        "timeline": [{"t": int(sec - first), "bytes": b} for sec, b in an.stats.timeline()],
        "alerts": [a.to_dict() for a in _sorted(an.alerts)],
        "notes": notes or [],
    }


def to_json(an: Analyzer) -> str:
    return json.dumps(to_dict(an), indent=2)


def _sparkline(points: List[int], width: int = 600, height: int = 80) -> str:
    if len(points) < 2:
        return ""
    peak = max(points) or 1
    step = width / (len(points) - 1)
    coords = " ".join(
        f"{i * step:.1f},{height - (v / peak) * (height - 4) - 2:.1f}" for i, v in enumerate(points)
    )
    return (f'<svg viewBox="0 0 {width} {height}" width="100%" height="{height}" role="img" '
            f'aria-label="Bytes per second"><polyline fill="none" stroke="#2563eb" '
            f'stroke-width="2" points="{coords}"/></svg>')


def _bars(items, total_label: str) -> str:
    items = list(items)
    peak = max((v for _, v in items), default=1) or 1
    rows = "".join(
        f'<div class="row"><span class="lbl">{html.escape(str(k))}</span>'
        f'<span class="bar" style="width:{max(2, v / peak * 100):.0f}%"></span>'
        f'<span class="val">{v}</span></div>'
        for k, v in items
    )
    return f"<h3>{html.escape(total_label)}</h3>{rows}"


def to_html(an: Analyzer) -> str:
    s = an.stats.summary(top=8)
    timeline = [b for _, b in an.stats.timeline()]
    alert_rows = "".join(
        f'<tr class="sev-{a.severity}"><td>{_fmt_ts(a.ts)}</td><td>{a.severity}</td>'
        f"<td>{html.escape(a.kind)}</td><td>{html.escape(a.message)}</td></tr>"
        for a in _sorted(an.alerts)
    ) or '<tr><td colspan="4">No suspicious activity detected.</td></tr>'
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>NetAnalyzr report</title>
<style>
body{{font:15px/1.5 system-ui,sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem;color:#111}}
.cards{{display:flex;gap:1rem;flex-wrap:wrap}}.card{{border:1px solid #ddd;border-radius:8px;padding:.8rem 1.2rem}}
.card b{{display:block;font-size:1.5rem}}table{{width:100%;border-collapse:collapse}}
td,th{{text-align:left;padding:.4rem .6rem;border-bottom:1px solid #eee}}
.sev-critical td:nth-child(2){{color:#b91c1c;font-weight:700}}.sev-high td:nth-child(2){{color:#c2410c;font-weight:700}}
.sev-medium td:nth-child(2){{color:#a16207}}.row{{display:flex;align-items:center;gap:.5rem;margin:2px 0}}
.lbl{{width:170px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}.bar{{height:10px;background:#2563eb;border-radius:3px}}
</style></head><body>
<h1>NetAnalyzr report</h1>
<div class="cards"><div class="card"><b>{s['packets']}</b>packets</div>
<div class="card"><b>{s['bytes']}</b>bytes</div><div class="card"><b>{s['duration_s']}s</b>duration</div>
<div class="card"><b>{len(an.alerts)}</b>alerts</div></div>
<h2>Alerts</h2><table><tr><th>Time (UTC)</th><th>Severity</th><th>Type</th><th>Details</th></tr>{alert_rows}</table>
<h2>Traffic</h2>{_sparkline(timeline)}
{_bars(s['protocols'].items(), 'Protocols (packets)')}
{_bars(s['top_talkers'], 'Top talkers (bytes)')}
{_bars(s['top_ports'], 'Top destination ports (packets)')}
</body></html>"""
