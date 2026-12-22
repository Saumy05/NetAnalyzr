"""Plain data models shared by the parser, detectors and reports."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, Optional

SEVERITIES = ("low", "medium", "high", "critical")


@dataclass(slots=True)
class PacketInfo:
    """A protocol-agnostic summary of one captured packet."""

    ts: float
    length: int
    proto: str  # TCP, UDP, ICMP, ARP, DNS, OTHER
    src: Optional[str] = None
    dst: Optional[str] = None
    sport: Optional[int] = None
    dport: Optional[int] = None
    tcp_flags: str = ""  # e.g. "S", "SA", "PA"
    payload: bytes = b""
    dns_query: Optional[str] = None
    # ARP-only fields
    arp_op: Optional[int] = None  # 1 = who-has, 2 = is-at
    arp_ip: Optional[str] = None
    arp_mac: Optional[str] = None

    @property
    def is_syn(self) -> bool:
        """True for a connection attempt (SYN without ACK)."""
        return self.proto == "TCP" and "S" in self.tcp_flags and "A" not in self.tcp_flags


@dataclass(slots=True)
class Alert:
    ts: float
    severity: str
    kind: str
    message: str
    src: Optional[str] = None
    dst: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ts": self.ts,
            "severity": self.severity,
            "kind": self.kind,
            "message": self.message,
            "src": self.src,
            "dst": self.dst,
            "details": self.details,
        }
