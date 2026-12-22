"""DNS-tunneling detection: long high-entropy labels or floods of unique subdomains."""
from __future__ import annotations

import math
from collections import Counter, defaultdict, deque
from typing import Deque, Dict, Iterable, Set, Tuple

from ..models import Alert, PacketInfo
from .base import Detector


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


class DnsTunnelDetector(Detector):
    """Long, high-entropy DNS labels or floods of unique subdomains."""

    name = "dns_tunnel"

    def __init__(self, label_len: int = 40, entropy: float = 3.5,
                 unique_threshold: int = 50, window: float = 60.0):
        self.label_len, self.entropy = label_len, entropy
        self.unique_threshold, self.window = unique_threshold, window
        self._flagged: Set[str] = set()
        self._subs: Dict[Tuple[str, str], Deque[Tuple[float, str]]] = defaultdict(deque)

    @staticmethod
    def _base_domain(name: str) -> str:
        parts = name.lower().split(".")
        return ".".join(parts[-2:]) if len(parts) >= 2 else name.lower()

    def process(self, pkt: PacketInfo) -> Iterable[Alert]:
        if not pkt.dns_query:
            return []
        name = pkt.dns_query
        base = self._base_domain(name)
        if base in self._flagged:
            return []
        labels = name.split(".")
        longest = max(labels, key=len)
        if len(longest) >= self.label_len and shannon_entropy(longest) >= self.entropy:
            self._flagged.add(base)
            return [Alert(
                ts=pkt.ts, severity="high", kind=self.name, src=pkt.src, dst=pkt.dst,
                message=f"DNS tunneling suspected to {base}: long high-entropy label",
                details={"domain": base, "label_length": len(longest),
                         "entropy": round(shannon_entropy(longest), 2)},
            )]
        q = self._subs[(pkt.src or "", base)]
        q.append((pkt.ts, name))
        while q and pkt.ts - q[0][0] > self.window:
            q.popleft()
        if len({n for _, n in q}) >= self.unique_threshold:
            self._flagged.add(base)
            return [Alert(
                ts=pkt.ts, severity="medium", kind=self.name, src=pkt.src, dst=pkt.dst,
                message=f"DNS tunneling suspected to {base}: {len(q)} unique subdomains in {self.window:.0f}s",
                details={"domain": base, "unique_subdomains": len(q)},
            )]
        return []
