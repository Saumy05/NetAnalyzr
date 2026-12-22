"""Detector base class and shared constants."""
from __future__ import annotations

from typing import Iterable

from ..models import Alert, PacketInfo

# Ports that carry encrypted traffic: payload inspection is pointless there.
ENCRYPTED_PORTS = {443, 22, 993, 995, 465, 8443}


class Detector:
    name = "detector"

    def process(self, pkt: PacketInfo) -> Iterable[Alert]:  # pragma: no cover
        raise NotImplementedError
