"""Importer for Pathwarden's own scan output (``scan-*.json``)."""

from __future__ import annotations

import json
from datetime import datetime

from pathwarden.ingest import ImportResult
from pathwarden.models import host_from_dict


def parse(data: bytes, source: str = "scan.json") -> ImportResult:
    doc = json.loads(data.decode("utf-8"))
    if doc.get("format") != "pathwarden-scan":
        raise ValueError(f"{source}: not a Pathwarden scan file")
    result = ImportResult(tool="pathwarden-scan", command=doc.get("command", ""))
    if doc.get("started"):
        result.started = datetime.fromisoformat(doc["started"])
    if doc.get("finished"):
        result.finished = datetime.fromisoformat(doc["finished"])
    result.hosts = [host_from_dict(h) for h in doc.get("hosts", [])]
    return result
