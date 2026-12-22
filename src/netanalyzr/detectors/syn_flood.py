"""SYN-flood detection: a burst of connection attempts against one destination."""
from __future__ import annotations

from collections import defaultdict, deque
from typing import Deque, Dict, Iterable

from ..models import Alert, PacketInfo
from .base import Detector


class SynFloodDetector(Detector):
    """A burst of connection attempts against a single destination."""

    name = "syn_flood"

    def __init__(self, threshold: int = 100, window: float = 1.0, cooldown: float = 30.0):
        self.threshold, self.window, self.cooldown = threshold, window, cooldown
        self._syns: Dict[str, Deque[float]] = defaultdict(deque)
        self._last_alert: Dict[str, float] = {}

    def process(self, pkt: PacketInfo) -> Iterable[Alert]:
        if not pkt.is_syn or pkt.dst is None:
            return []
        q = self._syns[pkt.dst]
        q.append(pkt.ts)
        while q and pkt.ts - q[0] > self.window:
            q.popleft()
        last = self._last_alert.get(pkt.dst)
        if len(q) >= self.threshold and (last is None or pkt.ts - last > self.cooldown):
            self._last_alert[pkt.dst] = pkt.ts
            return [Alert(
                ts=pkt.ts, severity="critical", kind=self.name, dst=pkt.dst,
                message=f"Possible SYN flood against {pkt.dst}: {len(q)} SYNs in {self.window:.0f}s",
                details={"syn_count": len(q), "window_s": self.window},
            )]
        return []
