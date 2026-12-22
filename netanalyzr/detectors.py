"""Heuristic detectors. Each one consumes PacketInfo and yields Alerts.

Detectors are stateful, deterministic and driven only by packet timestamps,
so the same capture always produces the same alerts (and tests need no root).
Secrets found in traffic are always redacted before they reach an alert.
"""
from __future__ import annotations

import math
import re
from collections import Counter, defaultdict, deque
from typing import Deque, Dict, Iterable, List, Set, Tuple

from .models import Alert, PacketInfo


class Detector:
    name = "detector"

    def process(self, pkt: PacketInfo) -> Iterable[Alert]:  # pragma: no cover
        raise NotImplementedError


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


_CRED_PATTERNS = [
    (re.compile(rb"Authorization:\s*Basic\s+[A-Za-z0-9+/=]+", re.I), "HTTP Basic auth header"),
    (re.compile(rb"(?:^|[?&\s])(?:password|passwd|pwd|pass)=[^&\s]+", re.I), "password in form/query"),
    (re.compile(rb"^PASS\s+\S+", re.M), "FTP/POP3 PASS command"),
    (re.compile(rb"^USER\s+\S+", re.M), "FTP/POP3 USER command"),
]
_ENCRYPTED_PORTS = {443, 22, 993, 995, 465, 8443}


class CleartextCredentialDetector(Detector):
    """Credentials sent over unencrypted protocols."""

    name = "cleartext_credentials"

    def __init__(self):
        self._reported: Set[Tuple[str, str, str]] = set()

    def process(self, pkt: PacketInfo) -> Iterable[Alert]:
        if pkt.proto != "TCP" or not pkt.payload or pkt.dport in _ENCRYPTED_PORTS:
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
        if pkt.proto != "TCP" or not pkt.payload or pkt.dport in _ENCRYPTED_PORTS:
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


def default_detectors() -> List[Detector]:
    return [
        PortScanDetector(), SynFloodDetector(), ArpSpoofDetector(),
        CleartextCredentialDetector(), SensitiveDataDetector(), DnsTunnelDetector(),
    ]
