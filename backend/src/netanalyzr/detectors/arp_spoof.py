"""ARP-spoofing detection: an IP address suddenly claimed by a different MAC."""
from __future__ import annotations

from typing import Dict, Iterable

from ..models import Alert, PacketInfo
from .base import Detector


class ArpSpoofDetector(Detector):
    """An IP address suddenly claimed by a different MAC address."""

    name = "arp_spoof"

    def __init__(self):
        self._table: Dict[str, str] = {}

    def process(self, pkt: PacketInfo) -> Iterable[Alert]:
        if pkt.proto != "ARP" or pkt.arp_op != 2 or not pkt.arp_ip or not pkt.arp_mac:
            return []
        known = self._table.get(pkt.arp_ip)
        if known is None:
            self._table[pkt.arp_ip] = pkt.arp_mac
            return []
        if known != pkt.arp_mac:
            self._table[pkt.arp_ip] = pkt.arp_mac
            return [Alert(
                ts=pkt.ts, severity="critical", kind=self.name, src=pkt.arp_ip,
                message=(f"ARP spoofing suspected: {pkt.arp_ip} changed from "
                         f"{known} to {pkt.arp_mac}"),
                details={"ip": pkt.arp_ip, "old_mac": known, "new_mac": pkt.arp_mac},
            )]
        return []
