"""Importers for scanner output. Every importer returns an ``ImportResult``."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

from pathwarden.models import Finding, Host

MAX_XML_BYTES = 200 * 1024 * 1024
_DOCTYPE = re.compile(rb"<!DOCTYPE[^>]*\[|<!ENTITY", re.IGNORECASE)


class ImportError_(ValueError):
    """Raised when a file cannot be imported safely."""


@dataclass
class ImportResult:
    tool: str
    hosts: list[Host] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    started: datetime | None = None
    finished: datetime | None = None
    command: str = ""
    warnings: list[str] = field(default_factory=list)


def safe_parse(data: bytes, source: str) -> ET.Element:
    """Parse untrusted XML, refusing entity declarations (XXE and entity-expansion bombs)."""
    if len(data) > MAX_XML_BYTES:
        raise ImportError_(f"{source}: larger than {MAX_XML_BYTES} bytes")
    if _DOCTYPE.search(data[:65536]) or b"<!ENTITY" in data:
        raise ImportError_(f"{source}: contains a DTD with entity declarations; refusing to parse")
    try:
        return ET.fromstring(data)
    except ET.ParseError as exc:
        raise ImportError_(f"{source}: not well-formed XML ({exc})") from exc


def detect(path: str | Path) -> str:
    head = Path(path).read_bytes()[:4096].lower()
    if b"<nmaprun" in head:
        return "nmap"
    if b"<nessusclientdata_v2" in head:
        return "nessus"
    if head.lstrip().startswith(b"{") and b"pathwarden-scan" in head:
        return "pathwarden"
    if head.lstrip().startswith(b"{") and b'"template-id"' in head:
        return "nuclei"
    raise ImportError_(f"{path}: unrecognised format (expected Nmap XML, Nessus v2, Nuclei JSONL or a Pathwarden scan)")


def load(path: str | Path) -> ImportResult:
    from pathwarden.ingest import native, nessus, nmap, nuclei

    kind = detect(path)
    data = Path(path).read_bytes()
    if kind == "nmap":
        return nmap.parse(data, str(path))
    if kind == "nessus":
        return nessus.parse(data, str(path))
    if kind == "nuclei":
        return nuclei.parse(data, str(path))
    return native.parse(data, str(path))
