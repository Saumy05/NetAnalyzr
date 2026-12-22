"""Data-leak detection: card numbers, cloud keys and private keys in the clear."""
from __future__ import annotations

import re
from typing import Iterable, List, Set, Tuple

from ..models import Alert, PacketInfo
from .base import ENCRYPTED_PORTS, Detector


def luhn_valid(number: str) -> bool:
    digits = [int(c) for c in number if c.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    checksum = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


_CARD_RE = re.compile(rb"\b(?:\d[ -]?){13,19}\b")
_AWS_RE = re.compile(rb"\bAKIA[0-9A-Z]{16}\b")
_PRIVKEY_RE = re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")


class SensitiveDataDetector(Detector):
    """Possible data leaks: card numbers, cloud keys, private keys in the clear."""

    name = "data_leak"

    def __init__(self):
        self._reported: Set[Tuple[str, str, str]] = set()

    def _emit(self, pkt: PacketInfo, label: str, severity: str) -> List[Alert]:
        key = (pkt.src or "", pkt.dst or "", label)
        if key in self._reported:
            return []
        self._reported.add(key)
        return [Alert(
            ts=pkt.ts, severity=severity, kind=self.name, src=pkt.src, dst=pkt.dst,
            message=f"Possible data leak ({label}) from {pkt.src} to {pkt.dst}:{pkt.dport}",
            details={"indicator": label, "dport": pkt.dport, "value": "[redacted]"},
        )]

    def process(self, pkt: PacketInfo) -> Iterable[Alert]:
        if pkt.proto != "TCP" or not pkt.payload or pkt.dport in ENCRYPTED_PORTS:
            return []
        alerts: List[Alert] = []
        for m in _CARD_RE.finditer(pkt.payload):
            if luhn_valid(m.group().decode()):
                alerts += self._emit(pkt, "payment card number", "critical")
                break
        if _AWS_RE.search(pkt.payload):
            alerts += self._emit(pkt, "AWS access key ID", "critical")
        if _PRIVKEY_RE.search(pkt.payload):
            alerts += self._emit(pkt, "private key material", "critical")
        return alerts
