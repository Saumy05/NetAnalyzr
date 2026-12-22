"""Convert raw Scapy packets into :class:`PacketInfo` summaries."""
from __future__ import annotations

from typing import Optional

from scapy.layers.dns import DNS
from scapy.layers.inet import ICMP, IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP
from scapy.packet import Packet, Raw

from .models import PacketInfo


def _flags(tcp: TCP) -> str:
    return str(tcp.flags)


def parse_packet(pkt: Packet) -> Optional[PacketInfo]:
    """Return a PacketInfo for ``pkt`` or ``None`` if it is not analysable."""
    ts = float(getattr(pkt, "time", 0.0))
    length = len(pkt)

    if pkt.haslayer(ARP):
        arp = pkt[ARP]
        return PacketInfo(
            ts=ts,
            length=length,
            proto="ARP",
            src=arp.psrc,
            dst=arp.pdst,
            arp_op=int(arp.op),
            arp_ip=arp.psrc,
            arp_mac=arp.hwsrc.lower(),
        )

    if pkt.haslayer(IP):
        ip = pkt[IP]
        src, dst = ip.src, ip.dst
    elif pkt.haslayer(IPv6):
        ip6 = pkt[IPv6]
        src, dst = ip6.src, ip6.dst
    else:
        return None

    payload = bytes(pkt[Raw].load) if pkt.haslayer(Raw) else b""

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        return PacketInfo(
            ts=ts, length=length, proto="TCP", src=src, dst=dst,
            sport=int(tcp.sport), dport=int(tcp.dport),
            tcp_flags=_flags(tcp), payload=payload,
        )

    if pkt.haslayer(UDP):
        udp = pkt[UDP]
        info = PacketInfo(
            ts=ts, length=length, proto="UDP", src=src, dst=dst,
            sport=int(udp.sport), dport=int(udp.dport), payload=payload,
        )
        if pkt.haslayer(DNS):
            dns = pkt[DNS]
            # qr == 0 means a query; keep only the first question name.
            qd = dns.qd
            question = (qd[0] if len(qd) else None) if isinstance(qd, list) else qd
            if dns.qr == 0 and question is not None:
                name = question.qname
                info.proto = "DNS"
                info.dns_query = (
                    name.decode(errors="replace") if isinstance(name, bytes) else str(name)
                ).rstrip(".")
        return info

    if pkt.haslayer(ICMP):
        return PacketInfo(ts=ts, length=length, proto="ICMP", src=src, dst=dst)

    return PacketInfo(ts=ts, length=length, proto="OTHER", src=src, dst=dst)
