"""Command-line interface: ``netanalyzr {pcap,live,demo}``."""
from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from . import __version__
from .analyzer import Analyzer
from .models import Alert
from .report import format_alert, to_html, to_json, to_text


def _write_outputs(an: Analyzer, args: argparse.Namespace) -> None:
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            fh.write(to_json(an))
        print(f"JSON report written to {args.json}")
    if args.html:
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(to_html(an))
        print(f"HTML report written to {args.html}")


def _add_output_flags(p: argparse.ArgumentParser) -> None:
    p.add_argument("--json", metavar="FILE", help="write a JSON report")
    p.add_argument("--html", metavar="FILE", help="write a self-contained HTML report")
    p.add_argument("--log", metavar="FILE", help="append alerts to a log file")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="netanalyzr", description="Network traffic analyzer")
    parser.add_argument("--version", action="version", version=f"netanalyzr {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("pcap", help="analyze a .pcap/.pcapng file (no root needed)")
    p.add_argument("file")
    _add_output_flags(p)

    p = sub.add_parser("live", help="sniff a network interface (needs root)")
    p.add_argument("-i", "--interface", help="interface name (default: system default)")
    p.add_argument("-c", "--count", type=int, default=0, help="stop after N packets")
    p.add_argument("-t", "--timeout", type=int, default=None, help="stop after N seconds")
    p.add_argument("-f", "--filter", default=None, help="BPF filter, e.g. 'tcp port 80'")
    _add_output_flags(p)

    p = sub.add_parser("demo", help="write a synthetic pcap and analyze it")
    p.add_argument("--out", default="demo.pcap", help="where to write the pcap")
    _add_output_flags(p)
    return parser


def _make_analyzer(args: argparse.Namespace, echo: bool) -> Analyzer:
    log = open(args.log, "a", encoding="utf-8") if args.log else None

    def on_alert(alert: Alert) -> None:
        line = format_alert(alert)
        if echo:
            print(line, flush=True)
        if log:
            log.write(line + "\n")
            log.flush()

    return Analyzer(on_alert=on_alert)


def main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    from scapy.utils import rdpcap  # imported lazily: scapy is slow to load

    if args.command == "live":
        from scapy.sendrecv import sniff

        an = _make_analyzer(args, echo=True)
        print("Capturing... press Ctrl-C to stop.", file=sys.stderr)
        try:
            sniff(iface=args.interface, prn=an.feed, store=False, count=args.count,
                  timeout=args.timeout, filter=args.filter)
        except KeyboardInterrupt:
            pass
        except PermissionError:
            print("Permission denied: live capture needs root (try: sudo netanalyzr live).",
                  file=sys.stderr)
            return 1
        print()
    else:
        if args.command == "demo":
            from .demo import write_demo_pcap

            n = write_demo_pcap(args.out)
            print(f"Wrote {n} synthetic packets to {args.out}\n")
            path = args.out
        else:
            path = args.file
        try:
            packets = rdpcap(path)
        except (OSError, ValueError) as exc:
            print(f"Cannot read {path}: {exc}", file=sys.stderr)
            return 1
        an = _make_analyzer(args, echo=False)
        an.feed_all(packets)

    print(to_text(an))
    _write_outputs(an, args)
    return 0


if __name__ == "__main__":
    sys.exit(main())
