"""Heuristic detectors. Each consumes PacketInfo and yields Alerts.

Detectors are stateful but driven only by packet timestamps, so the same capture
always yields the same alerts. To add one, subclass ``Detector`` and list it in
``default_detectors``.
"""
from __future__ import annotations

from typing import List

from .arp_spoof import ArpSpoofDetector
from .base import ENCRYPTED_PORTS, Detector
from .credentials import CleartextCredentialDetector
from .data_leak import SensitiveDataDetector, luhn_valid
from .dns_tunnel import DnsTunnelDetector, shannon_entropy
from .port_scan import PortScanDetector
from .syn_flood import SynFloodDetector

__all__ = [
    "ArpSpoofDetector", "CleartextCredentialDetector", "Detector", "DnsTunnelDetector",
    "ENCRYPTED_PORTS", "PortScanDetector", "SensitiveDataDetector", "SynFloodDetector",
    "default_detectors", "luhn_valid", "shannon_entropy",
]


def default_detectors() -> List[Detector]:
    return [
        PortScanDetector(), SynFloodDetector(), ArpSpoofDetector(),
        CleartextCredentialDetector(), SensitiveDataDetector(), DnsTunnelDetector(),
    ]
