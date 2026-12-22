"""HTTP API: upload a capture (or run the demo) and get the analysis as JSON.

    uvicorn netanalyzr.api:app --port 8000

Uploaded captures are written to a temporary file only while they are parsed and are
deleted immediately afterwards. Live sniffing needs root and stays in the CLI.
"""
from __future__ import annotations

import os
import tempfile
from typing import List

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from scapy.error import Scapy_Exception
from scapy.utils import PcapReader

from . import __version__
from .analyzer import Analyzer
from .demo import build_demo_packets
from .detectors import default_detectors
from .report import to_dict

MAX_UPLOAD_BYTES = int(os.getenv("NETANALYZR_MAX_UPLOAD_MB", "25")) * 1024 * 1024
MAX_PACKETS = int(os.getenv("NETANALYZR_MAX_PACKETS", "200000"))
CORS_ORIGINS = [o.strip() for o in os.getenv(
    "NETANALYZR_CORS_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173").split(",") if o.strip()]

app = FastAPI(title="NetAnalyzr API", version=__version__)
app.add_middleware(CORSMiddleware, allow_origins=CORS_ORIGINS, allow_methods=["GET", "POST"], allow_headers=["*"])


def analyze_capture(path: str) -> dict:
    """Stream a pcap through the analyzer, stopping at MAX_PACKETS."""
    analyzer = Analyzer(detectors=default_detectors())
    notes: List[str] = []
    count = 0
    try:
        with PcapReader(path) as reader:
            for pkt in reader:
                analyzer.feed(pkt)
                count += 1
                if count >= MAX_PACKETS:
                    notes.append(f"Analysis stopped after {MAX_PACKETS:,} packets.")
                    break
    except (Scapy_Exception, OSError, ValueError, EOFError) as exc:
        raise HTTPException(400, f"Could not read the capture: {exc}") from exc
    if analyzer.stats.packets == 0:
        raise HTTPException(400, "The capture contains no analyzable packets.")
    return to_dict(analyzer, notes)


@app.get("/api/health")
def health():
    return {"status": "ok", "version": __version__, "max_upload_mb": MAX_UPLOAD_BYTES // (1024 * 1024)}


@app.post("/api/analyze")
async def analyze_upload(file: UploadFile = File(...)):
    data = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(413, f"File is larger than {MAX_UPLOAD_BYTES // (1024 * 1024)} MB.")
    if not data:
        raise HTTPException(400, "The file is empty.")
    fd, path = tempfile.mkstemp(suffix=".pcap")
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        return analyze_capture(path)
    finally:
        os.unlink(path)


@app.post("/api/demo")
def analyze_demo():
    """Analyze the built-in synthetic capture (documentation IP ranges, fake test secrets)."""
    return to_dict(Analyzer(detectors=default_detectors()).feed_all(build_demo_packets()))
