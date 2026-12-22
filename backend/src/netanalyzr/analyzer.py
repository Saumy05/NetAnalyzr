"""Ties parsing, detection and statistics together."""
from __future__ import annotations

from typing import Callable, Iterable, List, Optional

from scapy.packet import Packet

from .detectors import Detector, default_detectors
from .models import Alert, PacketInfo
from .parser import parse_packet
from .stats import TrafficStats


class Analyzer:
    def __init__(self, detectors: Optional[List[Detector]] = None,
                 on_alert: Optional[Callable[[Alert], None]] = None) -> None:
        self.detectors = detectors if detectors is not None else default_detectors()
        self.on_alert = on_alert
        self.stats = TrafficStats()
        self.alerts: List[Alert] = []

    def feed_info(self, info: PacketInfo) -> List[Alert]:
        self.stats.update(info)
        new: List[Alert] = []
        for det in self.detectors:
            new.extend(det.process(info))
        for alert in new:
            self.alerts.append(alert)
            if self.on_alert:
                self.on_alert(alert)
        return new

    def feed(self, pkt: Packet) -> List[Alert]:
        info = parse_packet(pkt)
        return self.feed_info(info) if info else []

    def feed_all(self, packets: Iterable[Packet]) -> "Analyzer":
        for pkt in packets:
            self.feed(pkt)
        return self
