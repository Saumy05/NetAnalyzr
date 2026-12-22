"""Port-scan detection: one source probing many host/port pairs with bare SYNs."""
from __future__ import annotations

from collections import defaultdict, deque
from typing import Deque, Dict, Iterable, Tuple

from ..models import Alert, PacketInfo
from .base import Detector


class PortScanDetector(Detector):
    """One source probing many distinct (host, port) pairs with bare SYNs."""

    name = "port_scan"

    def __init__(self, threshold: int = 15, window: float = 10.0, cooldown: float = 60.0):
        self.threshold, self.window, self.cooldown = threshold, window, cooldown
        self._seen: Dict[str, Deque[Tuple[float, str, int]]] = defaultdict(deque)
        self._last_alert: Dict[str, float] = {}

    def process(self, pkt: PacketInfo) -> Iterable[Alert]:
        if not pkt.is_syn or pkt.src is None or pkt.dport is None:
            return []
        q = self._seen[pkt.src]
        q.append((pkt.ts, pkt.dst or "", pkt.dport))
        while q and pkt.ts - q[0][0] > self.window:
            q.popleft()
        targets = {(d, p) for _, d, p in q}
        last = self._last_alert.get(pkt.src)
        if len(targets) >= self.threshold and (last is None or pkt.ts - last > self.cooldown):
            self._last_alert[pkt.src] = pkt.ts
            hosts = sorted({d for d, _ in targets})
            kind = "vertical" if len(hosts) == 1 else "horizontal"
            return [Alert(
                ts=pkt.ts, severity="high", kind=self.name, src=pkt.src,
                dst=hosts[0] if len(hosts) == 1 else None,
                message=(f"Port scan from {pkt.src}: {len(targets)} distinct "
                         f"host/port targets in {self.window:.0f}s ({kind} scan)"),
                details={"targets": len(targets), "hosts": hosts[:10], "scan_type": kind},
            )]
        return []
