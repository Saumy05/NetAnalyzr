# Detectors

Every detector lives in `backend/src/netanalyzr/detectors/`, consumes `PacketInfo` objects and yields `Alert`s. They keep their own state, use packet timestamps only (never the wall clock), and therefore give the same result every time for the same capture.

| Detector | File | Triggers when | Default thresholds (constructor args) |
|---|---|---|---|
| `port_scan` | `port_scan.py` | One source sends bare SYNs to many distinct host/port pairs | `threshold=15`, `window=10s`, `cooldown=60s` |
| `syn_flood` | `syn_flood.py` | Many SYNs reach one destination in a short window | `threshold=100`, `window=1s`, `cooldown=30s` |
| `arp_spoof` | `arp_spoof.py` | An ARP reply binds a known IP to a different MAC | none (stateful IP→MAC table) |
| `cleartext_credentials` | `credentials.py` | HTTP Basic auth, `password=` fields or FTP/POP3 `USER`/`PASS` on an unencrypted port | none |
| `data_leak` | `data_leak.py` | Luhn-valid card number, AWS access key ID or private-key block on an unencrypted port | none |
| `dns_tunnel` | `dns_tunnel.py` | A DNS label ≥ 40 chars with entropy ≥ 3.5, or ≥ 50 unique subdomains of one domain in 60 s | `label_len`, `entropy`, `unique_threshold`, `window` |

## Design rules

- **Deterministic.** No `time.time()`; windows use packet timestamps.
- **Quiet.** Each detector has a cooldown or de-duplication so one incident gives one alert, not thousands.
- **Redacting.** Credentials, card numbers and keys are never stored; alerts carry `"[redacted]"`.
- **Skips encrypted ports** (443, 22, 993, 995, 465, 8443), where payload inspection is meaningless.

## Tuning

```python
from netanalyzr.analyzer import Analyzer
from netanalyzr.detectors import PortScanDetector, SynFloodDetector

analyzer = Analyzer(detectors=[PortScanDetector(threshold=8, window=5), SynFloodDetector(threshold=50)])
```

## Adding a detector

1. Create `backend/src/netanalyzr/detectors/my_detector.py` with a subclass of `Detector` and a `name`.
2. Implement `process(self, pkt) -> Iterable[Alert]`.
3. Import it in `detectors/__init__.py` and add it to `default_detectors()`.
4. Add a positive and a negative test in `backend/tests/test_detectors.py`.
5. Extend the demo capture in `backend/src/netanalyzr/demo.py` if you want it shown by `netanalyzr demo`.
