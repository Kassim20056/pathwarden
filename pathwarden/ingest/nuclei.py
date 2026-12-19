"""Nuclei JSON Lines (``-jsonl``) importer.

Nuclei templates actively confirm an issue rather than inferring it from a version
string, so its findings are imported with ``confidence = "confirmed"``. When a
template matches a CVE that Pathwarden flagged from a banner, the two share an
issue key and the merged finding is upgraded from tentative to confirmed.
"""

from __future__ import annotations

import json
from datetime import datetime
from urllib.parse import urlsplit

from pathwarden import cvss
from pathwarden.ingest import ImportResult
from pathwarden.models import Finding, Host, Service

_DEFAULT_VECTORS = {
    "critical": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "high": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "medium": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
    "low": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
}
MAX_LINES = 500_000


def _location(rec: dict) -> tuple[str, int | None, str]:
    ip = rec.get("ip") or ""
    port = rec.get("port")
    scheme = ""
    for url in (rec.get("matched-at"), rec.get("host")):
        if url and "://" in str(url):
            parts = urlsplit(str(url))
            scheme = parts.scheme
            ip = ip or (parts.hostname or "")
            if port in (None, ""):
                port = parts.port or {"http": 80, "https": 443}.get(parts.scheme)
            break
    try:
        port = int(port) if port not in (None, "") else None
    except (TypeError, ValueError):
        port = None
    return ip, port, scheme


def parse(data: bytes, source: str = "nuclei.jsonl") -> ImportResult:
    result = ImportResult(tool="nuclei")
    hosts: dict[str, Host] = {}
    for n, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
        if n > MAX_LINES:
            result.warnings.append(f"{source}: stopped after {MAX_LINES} lines")
            break
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            result.warnings.append(f"{source}:{n}: not JSON, skipped")
            continue
        info = rec.get("info") or {}
        severity = str(info.get("severity", "info")).lower()
        ip, port, scheme = _location(rec)
        if not ip:
            result.warnings.append(f"{source}:{n}: no target address, skipped")
            continue
        ts = rec.get("timestamp")
        if ts:
            try:
                when = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
                if result.started is None or when < result.started:
                    result.started = when
            except ValueError:
                pass
        host = hosts.setdefault(ip, Host(ip=ip, sources=["nuclei"]))
        if port:
            host.add_service(Service(port=port, name=scheme or "", tunnel="ssl" if scheme == "https" else "",
                                     sources=["nuclei"]))
        if severity in ("info", "unknown", ""):
            continue
        cls = info.get("classification") or {}
        vector = cls.get("cvss-metrics") or _DEFAULT_VECTORS.get(severity, _DEFAULT_VECTORS["low"])
        try:
            res = cvss.score(vector)
        except cvss.CVSSError:
            res = cvss.score(_DEFAULT_VECTORS.get(severity, _DEFAULT_VECTORS["low"]))
        cves = [c.upper() for c in (cls.get("cve-id") or []) if c]
        cwes = [c.upper() for c in (cls.get("cwe-id") or []) if c]
        template = str(rec.get("template-id", "unknown"))
        refs = info.get("reference") or []
        if isinstance(refs, str):
            refs = [refs]
        extracted = rec.get("extracted-results") or []
        proof = f"matched at {rec.get('matched-at', '')}"
        if extracted:
            proof += "\nextracted: " + "; ".join(str(x) for x in extracted[:5])
        result.findings.append(Finding(
            rule_id=f"nuclei-{template}",
            issue_key=cves[0].lower() if cves else f"nuclei-{template}",
            title=str(info.get("name") or template),
            host=ip,
            port=port,
            cvss_vector=res.vector,
            cvss_score=res.base_score,
            severity=res.severity,
            description=str(info.get("description") or "").strip(),
            remediation=str(info.get("remediation") or "See the referenced advisory.").strip(),
            cwe=cwes,
            cves=cves,
            references=[str(r) for r in refs][:5],
            proof=proof[:1500],
            confidence="confirmed",
            sources=["nuclei"],
        ))
    result.hosts = list(hosts.values())
    return result
