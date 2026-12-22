"""Generate a synthetic capture that triggers every detector.

All addresses are from documentation ranges (RFC 5737 / RFC 2606) and all
"secrets" are well-known fake test values, so the file is safe to share.
"""
from __future__ import annotations

import random
from typing import List

from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Packet, Raw
from scapy.utils import wrpcap

CLIENT = "192.0.2.10"
SERVER = "192.0.2.50"
ATTACKER = "198.51.100.77"
GATEWAY = "192.0.2.1"
TEST_CARD = "4111111111111111"  # standard Visa test number
TEST_AWS_KEY = "AKIAIOSFODNN7EXAMPLE"  # AWS documentation example


def _at(pkt: Packet, ts: float) -> Packet:
    # Frame everything as Ethernet so the pcap has one consistent link type.
    if not pkt.haslayer(Ether):
        pkt = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / pkt
    pkt.time = ts
    return pkt


def build_demo_packets(seed: int = 7) -> List[Packet]:
    rng = random.Random(seed)
    t = 1_700_000_000.0
    pkts: List[Packet] = []

    # 1. Normal web + DNS background traffic
    for i in range(60):
        t += 0.2
        pkts.append(_at(IP(src=CLIENT, dst=SERVER) / TCP(sport=40000 + i, dport=443, flags="PA")
                        / Raw(b"\x17\x03\x03" + bytes(rng.randrange(256) for _ in range(120))), t))
    for host in ("example.com", "example.org", "iana.org"):
        t += 0.3
        pkts.append(_at(IP(src=CLIENT, dst=GATEWAY) / UDP(sport=5353, dport=53)
                        / DNS(rd=1, qd=DNSQR(qname=host)), t))

    # 2. Port scan: one attacker, many ports on one host
    for port in range(1, 41):
        t += 0.05
        pkts.append(_at(IP(src=ATTACKER, dst=SERVER) / TCP(sport=51515, dport=port, flags="S"), t))

    # 3. SYN flood from many spoofed sources against one host
    for i in range(150):
        t += 0.004
        src = f"203.0.113.{rng.randrange(1, 255)}"
        pkts.append(_at(IP(src=src, dst=SERVER) / TCP(sport=1024 + i, dport=80, flags="S"), t))

    # 4. Cleartext credentials over HTTP and FTP
    t += 1
    pkts.append(_at(IP(src=CLIENT, dst=SERVER) / TCP(sport=40100, dport=80, flags="PA") / Raw(
        b"POST /login HTTP/1.1\r\nHost: shop.example\r\n\r\nuser=demo&password=hunter2"), t))
    t += 1
    pkts.append(_at(IP(src=CLIENT, dst=SERVER) / TCP(sport=40101, dport=21, flags="PA")
                    / Raw(b"PASS letmein\r\n"), t))

    # 5. Data leaks over cleartext HTTP
    t += 1
    pkts.append(_at(IP(src=CLIENT, dst=ATTACKER) / TCP(sport=40200, dport=8080, flags="PA")
                    / Raw(f"card={TEST_CARD}&exp=12/30".encode()), t))
    t += 1
    pkts.append(_at(IP(src=CLIENT, dst=ATTACKER) / TCP(sport=40201, dport=8080, flags="PA")
                    / Raw(f"aws_access_key_id={TEST_AWS_KEY}".encode()), t))

    # 6. ARP spoofing: gateway IP claimed by a second MAC
    t += 1
    pkts.append(_at(Ether(dst="02:00:00:00:00:10") / ARP(op=2, psrc=GATEWAY, hwsrc="aa:bb:cc:00:00:01", pdst=CLIENT, hwdst="02:00:00:00:00:10"), t))
    t += 1
    pkts.append(_at(Ether(dst="02:00:00:00:00:10") / ARP(op=2, psrc=GATEWAY, hwsrc="de:ad:be:ef:00:66", pdst=CLIENT, hwdst="02:00:00:00:00:10"), t))

    # 7. DNS tunneling: long high-entropy label
    t += 1
    label = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(52))
    pkts.append(_at(IP(src=CLIENT, dst=GATEWAY) / UDP(sport=5353, dport=53)
                    / DNS(rd=1, qd=DNSQR(qname=f"{label}.tunnel.example")), t))
    return pkts


def write_demo_pcap(path: str) -> int:
    pkts = build_demo_packets()
    wrpcap(path, pkts)
    return len(pkts)
