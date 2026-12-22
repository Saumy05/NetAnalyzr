from scapy.layers.dns import DNS, DNSQR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Ether
from scapy.packet import Raw

from netanalyzr.analyzer import Analyzer
from netanalyzr.demo import build_demo_packets
from netanalyzr.detectors import luhn_valid, shannon_entropy
from netanalyzr.report import to_html, to_json, to_text


def pkt(p, ts):
    p.time = ts
    return p


def kinds(an):
    return [a.kind for a in an.alerts]


def test_port_scan_detected_once():
    an = Analyzer()
    for i, port in enumerate(range(1, 31)):
        an.feed(pkt(IP(src="10.0.0.9", dst="10.0.0.5") / TCP(dport=port, flags="S"), 100 + i * 0.1))
    assert kinds(an).count("port_scan") == 1
    assert an.alerts[0].details["scan_type"] == "vertical"


def test_few_syns_are_not_a_scan():
    an = Analyzer()
    for i in range(5):
        an.feed(pkt(IP(src="10.0.0.9", dst="10.0.0.5") / TCP(dport=80 + i, flags="S"), 100 + i))
    assert "port_scan" not in kinds(an)


def test_slow_scan_outside_window_is_ignored():
    an = Analyzer()
    for i in range(30):  # one SYN every 5s: never 15 inside a 10s window
        an.feed(pkt(IP(src="10.0.0.9", dst="10.0.0.5") / TCP(dport=i + 1, flags="S"), 100 + i * 5))
    assert "port_scan" not in kinds(an)


def test_syn_flood():
    an = Analyzer()
    for i in range(120):
        an.feed(pkt(IP(src=f"1.1.1.{i % 250 + 1}", dst="10.0.0.5") / TCP(dport=80, flags="S"), 50 + i * 0.005))
    assert "syn_flood" in kinds(an)


def test_syn_ack_replies_do_not_count_as_syn():
    an = Analyzer()
    for i in range(200):
        an.feed(pkt(IP(src="10.0.0.5", dst="10.0.0.9") / TCP(sport=80, dport=1000 + i, flags="SA"), 50 + i * 0.001))
    assert not an.alerts


def test_arp_spoof_only_on_mac_change():
    an = Analyzer()
    an.feed(pkt(Ether() / ARP(op=2, psrc="10.0.0.1", hwsrc="aa:aa:aa:aa:aa:aa"), 1))
    an.feed(pkt(Ether() / ARP(op=2, psrc="10.0.0.1", hwsrc="aa:aa:aa:aa:aa:aa"), 2))
    assert not an.alerts
    an.feed(pkt(Ether() / ARP(op=2, psrc="10.0.0.1", hwsrc="bb:bb:bb:bb:bb:bb"), 3))
    assert kinds(an) == ["arp_spoof"]


def test_cleartext_credentials_redacted():
    an = Analyzer()
    an.feed(pkt(IP(src="10.0.0.2", dst="10.0.0.3") / TCP(dport=80, flags="PA")
                / Raw(b"POST /l HTTP/1.1\r\n\r\nuser=a&password=supersecret"), 1))
    assert kinds(an) == ["cleartext_credentials"]
    assert "supersecret" not in str(an.alerts[0].to_dict())


def test_https_port_is_not_inspected():
    an = Analyzer()
    an.feed(pkt(IP(src="10.0.0.2", dst="10.0.0.3") / TCP(dport=443, flags="PA") / Raw(b"password=abc"), 1))
    assert not an.alerts


def test_card_number_needs_valid_luhn():
    an = Analyzer()
    an.feed(pkt(IP(src="10.0.0.2", dst="10.0.0.3") / TCP(dport=8080, flags="PA") / Raw(b"n=4111111111111112"), 1))
    assert not an.alerts
    an.feed(pkt(IP(src="10.0.0.2", dst="10.0.0.3") / TCP(dport=8080, flags="PA") / Raw(b"n=4111111111111111"), 2))
    assert kinds(an) == ["data_leak"]


def test_aws_key_and_private_key():
    an = Analyzer()
    an.feed(pkt(IP(src="10.0.0.2", dst="10.0.0.3") / TCP(dport=8080, flags="PA") / Raw(b"k=AKIAIOSFODNN7EXAMPLE"), 1))
    an.feed(pkt(IP(src="10.0.0.2", dst="10.0.0.3") / TCP(dport=8080, flags="PA")
                / Raw(b"-----BEGIN RSA PRIVATE KEY-----\nMIIE"), 2))
    assert kinds(an) == ["data_leak", "data_leak"]


def test_dns_tunnel_long_label_but_not_normal_names():
    an = Analyzer()
    an.feed(pkt(IP() / UDP(dport=53) / DNS(qd=DNSQR(qname="www.example.com")), 1))
    assert not an.alerts
    label = "a9x3k2m8q1z7w5e4r6t0y2u8i3o5p1l9s7d4f6g2h8j0k3"
    an.feed(pkt(IP() / UDP(dport=53) / DNS(qd=DNSQR(qname=f"{label}.evil.test")), 2))
    assert kinds(an) == ["dns_tunnel"]


def test_dns_many_unique_subdomains():
    an = Analyzer()
    for i in range(60):
        an.feed(pkt(IP(src="10.0.0.2") / UDP(dport=53) / DNS(qd=DNSQR(qname=f"s{i}.beacon.test")), i * 0.1))
    assert kinds(an) == ["dns_tunnel"]


def test_helpers():
    assert luhn_valid("4111 1111 1111 1111")
    assert not luhn_valid("1234")
    assert shannon_entropy("aaaa") == 0
    assert shannon_entropy("abcd") == 2


def test_demo_capture_triggers_every_detector():
    an = Analyzer().feed_all(build_demo_packets())
    assert set(kinds(an)) == {
        "port_scan", "syn_flood", "arp_spoof",
        "cleartext_credentials", "data_leak", "dns_tunnel",
    }
    assert an.stats.packets == len(build_demo_packets())


def test_reports_render():
    an = Analyzer().feed_all(build_demo_packets())
    assert "Alerts:" in to_text(an)
    assert '"alerts"' in to_json(an)
    page = to_html(an)
    assert page.startswith("<!DOCTYPE html>") and "<script" not in page


def test_html_report_escapes_content():
    from netanalyzr.models import Alert

    an = Analyzer()
    an.alerts.append(Alert(ts=1, severity="low", kind="x", message="<script>alert(1)</script>"))
    assert "<script>alert" not in to_html(an)


def test_demo_pcap_round_trip(tmp_path):
    """Write the demo to disk and read it back, as the CLI does."""
    from scapy.utils import rdpcap

    from netanalyzr.demo import write_demo_pcap

    path = str(tmp_path / "demo.pcap")
    n = write_demo_pcap(path)
    an = Analyzer().feed_all(rdpcap(path))
    assert an.stats.packets == n
    assert an.stats.protocols["ARP"] == 2
    assert {a.kind for a in an.alerts} == {
        "port_scan", "syn_flood", "arp_spoof",
        "cleartext_credentials", "data_leak", "dns_tunnel",
    }
