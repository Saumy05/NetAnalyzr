"""Running traffic statistics."""
from __future__ import annotations

from collections import Counter
from typing import Dict, List, Tuple

from .models import PacketInfo


class TrafficStats:
    def __init__(self) -> None:
        self.packets = 0
        self.bytes = 0
        self.first_ts: float | None = None
        self.last_ts: float | None = None
        self.protocols: Counter[str] = Counter()
        self.src_bytes: Counter[str] = Counter()
        self.dst_ports: Counter[int] = Counter()
        self.per_second: Counter[int] = Counter()  # epoch second -> bytes

    def update(self, pkt: PacketInfo) -> None:
        self.packets += 1
        self.bytes += pkt.length
        self.first_ts = pkt.ts if self.first_ts is None else min(self.first_ts, pkt.ts)
        self.last_ts = pkt.ts if self.last_ts is None else max(self.last_ts, pkt.ts)
        self.protocols[pkt.proto] += 1
        if pkt.src:
            self.src_bytes[pkt.src] += pkt.length
        if pkt.dport is not None:
            self.dst_ports[pkt.dport] += 1
        self.per_second[int(pkt.ts)] += pkt.length

    @property
    def duration(self) -> float:
        if self.first_ts is None or self.last_ts is None:
            return 0.0
        return self.last_ts - self.first_ts

    def timeline(self) -> List[Tuple[int, int]]:
        """Bytes per second from first to last packet, zero-filled."""
        if not self.per_second:
            return []
        lo, hi = min(self.per_second), max(self.per_second)
        return [(s, self.per_second.get(s, 0)) for s in range(lo, hi + 1)]

    def summary(self, top: int = 5) -> Dict:
        return {
            "packets": self.packets,
            "bytes": self.bytes,
            "duration_s": round(self.duration, 3),
            "protocols": dict(self.protocols.most_common()),
            "top_talkers": self.src_bytes.most_common(top),
            "top_ports": self.dst_ports.most_common(top),
        }
