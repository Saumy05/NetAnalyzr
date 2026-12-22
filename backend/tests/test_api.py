import glob
import os
import tempfile

import pytest
from fastapi.testclient import TestClient
from scapy.utils import wrpcap

from netanalyzr import api
from netanalyzr.demo import build_demo_packets, write_demo_pcap

client = TestClient(api.app)
ALL_KINDS = {"port_scan", "syn_flood", "arp_spoof", "cleartext_credentials", "data_leak", "dns_tunnel"}


@pytest.fixture
def demo_pcap(tmp_path):
    path = str(tmp_path / "demo.pcap")
    write_demo_pcap(path)
    return path


def upload(path, name="capture.pcap"):
    with open(path, "rb") as fh:
        return client.post("/api/analyze", files={"file": (name, fh.read(), "application/octet-stream")})


def test_health():
    body = client.get("/api/health").json()
    assert body["status"] == "ok" and body["max_upload_mb"] > 0


def test_demo_endpoint_triggers_every_detector():
    body = client.post("/api/demo").json()
    assert {a["kind"] for a in body["alerts"]} == ALL_KINDS
    assert body["summary"]["packets"] == len(build_demo_packets())


def test_upload_matches_demo_results(demo_pcap):
    r = upload(demo_pcap)
    assert r.status_code == 200
    body = r.json()
    assert {a["kind"] for a in body["alerts"]} == ALL_KINDS
    assert body["summary"]["protocols"]["ARP"] == 2


def test_result_shape_and_ordering(demo_pcap):
    body = upload(demo_pcap).json()
    assert body["timeline"][0]["t"] == 0 and all(p["bytes"] >= 0 for p in body["timeline"])
    ranks = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    order = [ranks[a["severity"]] for a in body["alerts"]]
    assert order == sorted(order)


def test_secrets_are_redacted_in_api_output(demo_pcap):
    text = upload(demo_pcap).text
    assert "hunter2" not in text and "letmein" not in text
    assert "4111111111111111" not in text and "AKIAIOSFODNN7EXAMPLE" not in text


def test_garbage_and_empty_files_are_rejected():
    r = client.post("/api/analyze", files={"file": ("x.pcap", b"this is not a pcap", "application/octet-stream")})
    assert r.status_code == 400
    r = client.post("/api/analyze", files={"file": ("x.pcap", b"", "application/octet-stream")})
    assert r.status_code == 400


def test_oversized_upload_rejected(demo_pcap, monkeypatch):
    monkeypatch.setattr(api, "MAX_UPLOAD_BYTES", 100)
    assert upload(demo_pcap).status_code == 413


def test_packet_cap_adds_a_note(demo_pcap, monkeypatch):
    monkeypatch.setattr(api, "MAX_PACKETS", 50)
    body = upload(demo_pcap).json()
    assert body["summary"]["packets"] == 50 and any("stopped" in n for n in body["notes"])


def test_no_temp_files_left_behind(demo_pcap):
    before = set(glob.glob(os.path.join(tempfile.gettempdir(), "*.pcap")))
    upload(demo_pcap)
    upload_bad = client.post("/api/analyze", files={"file": ("x.pcap", b"junk", "application/octet-stream")})
    assert upload_bad.status_code == 400
    after = set(glob.glob(os.path.join(tempfile.gettempdir(), "*.pcap")))
    assert after - before == set()


def test_capture_without_ip_traffic_is_rejected(tmp_path):
    from scapy.layers.l2 import Ether

    path = str(tmp_path / "l2.pcap")
    wrpcap(path, [Ether() / b"payload"])
    r = upload(path)
    assert r.status_code == 400 and "no analyzable packets" in r.json()["detail"]


def test_cors_allows_only_configured_origins():
    ok = client.options("/api/health", headers={"Origin": "http://localhost:5173", "Access-Control-Request-Method": "GET"})
    assert ok.headers.get("access-control-allow-origin") == "http://localhost:5173"
    bad = client.options("/api/health", headers={"Origin": "https://evil.example", "Access-Control-Request-Method": "GET"})
    assert "access-control-allow-origin" not in bad.headers
