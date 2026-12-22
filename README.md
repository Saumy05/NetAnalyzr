# NetAnalyzr

A network traffic analyzer built with Python and [Scapy](https://scapy.net). It reads live traffic or a packet capture, flags suspicious activity, and produces text, JSON and HTML reports. It is a small, readable take on what Wireshark and an IDS do together.

> **Use it only on networks you own or are allowed to monitor.** Packet capture can expose other people's traffic.

## What it detects

| Detector | What it looks for | Severity |
|---|---|---|
| `port_scan` | One source sending bare SYNs to 15+ distinct host/port pairs within 10 s (reports vertical vs. horizontal scans) | high |
| `syn_flood` | 100+ connection attempts against one destination within 1 s | critical |
| `arp_spoof` | An IP address that suddenly claims a different MAC address | critical |
| `cleartext_credentials` | HTTP Basic auth, `password=` form fields, FTP/POP3 `USER`/`PASS` on unencrypted ports | high |
| `data_leak` | Payment card numbers (Luhn-validated), AWS access key IDs and private key blocks sent in the clear | critical |
| `dns_tunnel` | Long, high-entropy DNS labels or floods of unique subdomains under one domain | high / medium |

Secrets are **never stored**: alerts record that a credential or card number was seen, not its value.

## Quick start

```bash
git clone https://github.com/Saumy05/NetAnalyzr.git
cd NetAnalyzr/backend
python3 -m venv .venv && source .venv/bin/activate
pip install -e .

netanalyzr demo --html report.html     # no root, no real traffic needed
```

The `demo` command writes a synthetic capture that contains every attack type (using documentation-only IP ranges and well-known fake test secrets), then analyzes it:

```
NetAnalyzr summary
============================================================
Packets: 260   Bytes: 21670   Duration: 22.3s
Protocols: TCP=254, DNS=4, ARP=2
Top talkers: 192.0.2.10 (11326B), 198.51.100.77 (2160B), ...
Top ports: 80 (151), 443 (60), 53 (4), 21 (2), 8080 (2)

Alerts: 8
------------------------------------------------------------
[22:13:35] CRITICAL syn_flood              Possible SYN flood against 192.0.2.50: 100 SYNs in 1s
[22:13:38] CRITICAL data_leak              Possible data leak (payment card number) from 192.0.2.10 to 198.51.100.77:8080
[22:13:39] CRITICAL data_leak              Possible data leak (AWS access key ID) from 192.0.2.10 to 198.51.100.77:8080
[22:13:41] CRITICAL arp_spoof              ARP spoofing suspected: 192.0.2.1 changed from aa:bb:cc:00:00:01 to de:ad:be:ef:00:66
[22:13:33] HIGH     port_scan              Port scan from 198.51.100.77: 15 distinct host/port targets in 10s (vertical scan)
[22:13:36] HIGH     cleartext_credentials  Cleartext credentials (password in form/query) sent to 192.0.2.50:80
[22:13:37] HIGH     cleartext_credentials  Cleartext credentials (FTP/POP3 PASS command) sent to 192.0.2.50:21
[22:13:42] HIGH     dns_tunnel             DNS tunneling suspected to tunnel.example: long high-entropy label
```

## Usage

```bash
# Analyze an existing capture (Wireshark / tcpdump files). No root needed.
netanalyzr pcap capture.pcapng --html report.html --json report.json

# Sniff live traffic. Needs root for raw sockets.
sudo netanalyzr live -i en0
sudo netanalyzr live -i eth0 -f "tcp port 80" -t 60 --log alerts.log

# Generate the demo capture
netanalyzr demo --out demo.pcap
```

| Flag | Meaning |
|---|---|
| `--html FILE` | Self-contained HTML report: summary cards, alert table, traffic-over-time chart, top talkers and ports |
| `--json FILE` | Machine-readable summary and alerts |
| `--log FILE` | Append each alert as it fires (live mode prints them as they happen) |
| `-i`, `-c`, `-t`, `-f` | Live mode: interface, packet count, timeout in seconds, BPF filter |

## Web dashboard

```bash
# terminal 1: API
cd backend && pip install -e '.[api]' && uvicorn netanalyzr.api:app --port 8000

# terminal 2: dashboard (open http://localhost:5173)
cd frontend && npm install && npm run dev
```

Drop a `.pcap` / `.pcapng` file onto the page (or press **Try the demo**) to see summary cards, a severity-sorted alert table, a traffic-over-time chart and bar charts for protocols, top talkers and top ports. Uploads are written to a temp file only while parsed and deleted immediately (25 MB and 200,000-packet limits, configurable with `NETANALYZR_MAX_UPLOAD_MB` / `NETANALYZR_MAX_PACKETS`). Live sniffing needs root and stays in the CLI.

| Endpoint | Purpose |
|---|---|
| `GET /api/health` | Version and upload limit |
| `POST /api/analyze` | Upload a capture (multipart `file`); returns summary, timeline and alerts |
| `POST /api/demo` | Analyze the built-in synthetic capture |

Interactive API docs are at `http://localhost:8000/docs`.

## How it works

```
 Scapy packet ──► parser.py ──► PacketInfo ──┬─► detectors/ ──► Alerts
 (live or pcap)                              └─► stats.py   ──► Traffic stats
                                                     │
                                       analyzer.py ◄─┘ ──► report.py (text / JSON / HTML)
```

## Project structure

```
backend/                     Python: analysis engine, CLI and HTTP API
  src/netanalyzr/
    cli.py                   Command line: live, pcap, demo
    api.py                   FastAPI app: upload a capture, get JSON
    analyzer.py              Ties parsing, detection and stats together
    parser.py                Scapy packet -> PacketInfo (detectors never touch Scapy)
    models.py                PacketInfo, Alert
    stats.py                 Protocol mix, top talkers/ports, bytes-per-second timeline
    report.py                Text / JSON / HTML reports (HTML escapes packet-derived text)
    demo.py                  Synthetic capture that triggers every detector
    detectors/               One module per detector (port_scan, syn_flood, arp_spoof,
                             credentials, data_leak, dns_tunnel) + shared base
  tests/                     pytest suite (builds packets with Scapy, no root needed)
  pyproject.toml
frontend/                    React + Vite dashboard
  src/
    App.jsx                  Upload / demo flow and layout
    components/Dashboard.jsx Summary cards, alert table, traffic chart, bar lists
    lib/                     API client, formatting and chart helpers
  tests/                     vitest suite
docs/detectors.md            Thresholds, design rules, how to add a detector
examples/                    Sample HTML and JSON reports
```

Detectors are stateful but driven only by packet timestamps, so results are **deterministic** and testable with no network access. Sliding windows and per-source cooldowns prevent alert storms. Thresholds are constructor arguments, so you can tune them (see [docs/detectors.md](docs/detectors.md)).


## Tests

```bash
cd backend && pip install -e '.[api,dev]' && pytest     # 28 tests
cd frontend && npm install && npm test                  # 12 tests
```

Backend tests build packets with Scapy and check each detector's positive and negative cases, for example: a slow scan outside the time window is ignored, SYN-ACK replies don't count toward a flood, a card number with a bad checksum is ignored, traffic on port 443 isn't inspected, and secrets are redacted. Round-trip tests write the demo capture to disk and read it back, exactly as the CLI and API do. API tests cover upload and demo, result ordering, secret redaction in responses, garbage / empty / oversized files, the packet cap, temp-file cleanup and the CORS policy. Frontend tests cover the formatting and chart helpers, the API client and the dashboard components, including that text taken from packets is escaped.


## Limitations

- These are **heuristics**, not a replacement for a production IDS: expect false positives (a vulnerability scanner you run yourself will trigger `port_scan`) and misses (slow "low and slow" scans stay under the window).
- Encrypted traffic (TLS, SSH) can't be inspected. Detectors skip common encrypted ports.
- Reassembly of TCP streams is not implemented, so a secret split across two packets can be missed.

## Roadmap

- TCP stream reassembly
- GeoIP / ASN enrichment of source addresses
- ICMP tunneling and beaconing detection
- Live terminal dashboard

## License

MIT. See [LICENSE](LICENSE).
