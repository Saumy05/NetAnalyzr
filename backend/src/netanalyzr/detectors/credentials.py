"""Cleartext credentials sent over unencrypted protocols. Secrets are never stored."""
from __future__ import annotations

import re
from typing import Iterable, List, Set, Tuple

from ..models import Alert, PacketInfo
from .base import ENCRYPTED_PORTS, Detector

_CRED_PATTERNS = [
    (re.compile(rb"Authorization:\s*Basic\s+[A-Za-z0-9+/=]+", re.I), "HTTP Basic auth header"),
    (re.compile(rb"(?:^|[?&\s])(?:password|passwd|pwd|pass)=[^&\s]+", re.I), "password in form/query"),
    (re.compile(rb"^PASS\s+\S+", re.M), "FTP/POP3 PASS command"),
    (re.compile(rb"^USER\s+\S+", re.M), "FTP/POP3 USER command"),
]


class CleartextCredentialDetector(Detector):
    """Credentials sent over unencrypted protocols."""

    name = "cleartext_credentials"

    def __init__(self):
        self._reported: Set[Tuple[str, str, str]] = set()

    def process(self, pkt: PacketInfo) -> Iterable[Alert]:
        if pkt.proto != "TCP" or not pkt.payload or pkt.dport in ENCRYPTED_PORTS:
            return []
        alerts: List[Alert] = []
        for pattern, label in _CRED_PATTERNS:
            if pattern.search(pkt.payload):
                key = (pkt.src or "", pkt.dst or "", label)
                if key in self._reported:
                    continue
                self._reported.add(key)
                alerts.append(Alert(
                    ts=pkt.ts, severity="high", kind=self.name, src=pkt.src, dst=pkt.dst,
                    message=f"Cleartext credentials ({label}) sent to {pkt.dst}:{pkt.dport}",
                    details={"indicator": label, "dport": pkt.dport, "value": "[redacted]"},
                ))
        return alerts
