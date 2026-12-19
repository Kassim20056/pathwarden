"""Nessus v2 (``.nessus``) importer.

Nessus findings keep their own CVSS vector and plugin text. Where a plugin maps
to an issue Pathwarden also detects itself (for example plugin 57608, SMB signing
not required), the finding is given the same issue key so the two are merged
instead of reported twice.
"""

from __future__ import annotations

from datetime import datetime

from pathwarden import cvss
from pathwarden.ingest import ImportResult, safe_parse
from pathwarden.models import Finding, Host, Service

#: Nessus plugin id -> Pathwarden issue key, for cross-tool de-duplication.
PLUGIN_ISSUES = {
    "57608": "smb-signing-not-required",
    "51192": "tls-untrusted-certificate",
    "57582": "tls-untrusted-certificate",
    "97833": "smbv1-ms17-010",
    "100464": "smbv1-enabled",
    "42263": "cleartext-telnet",
    "34460": "cleartext-ftp",
    "10079": "ftp-anonymous",
    "100634": "redis-no-auth",
}

_SEVERITY_VECTORS = {  # used only when a plugin carries no CVSS v3 vector
    "4": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "3": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
    "2": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
    "1": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
}


def _text(el, tag: str) -> str:
    child = el.find(tag)
    return (child.text or "").strip() if child is not None else ""


def _parse_time(value: str) -> datetime | None:
    for fmt in ("%a %b %d %H:%M:%S %Y",):
        try:
            return datetime.strptime(value.strip(), fmt)
        except ValueError:
            continue
    return None


def parse(data: bytes, source: str = "scan.nessus") -> ImportResult:
    root = safe_parse(data, source)
    if root.tag != "NessusClientData_v2":
        raise ValueError(f"{source}: root element is {root.tag}, expected NessusClientData_v2")
    result = ImportResult(tool="nessus")
    for rh in root.iter("ReportHost"):
        props = {t.get("name"): (t.text or "") for t in rh.findall("HostProperties/tag")}
        ip = props.get("host-ip") or rh.get("name", "")
        host = Host(ip=ip, sources=["nessus"])
        fqdn = props.get("host-fqdn")
        if fqdn:
            host.hostnames.append(fqdn)
        host.os = props.get("operating-system", "")
        start = _parse_time(props.get("HOST_START", "")) if props.get("HOST_START") else None
        if start and (result.started is None or start < result.started):
            result.started = start
        for item in rh.findall("ReportItem"):
            port = int(item.get("port", "0") or 0)
            proto = item.get("protocol", "tcp")
            if port:
                host.add_service(Service(port=port, protocol=proto, name=item.get("svc_name", ""), sources=["nessus"]))
            sev = item.get("severity", "0")
            if sev == "0":
                continue  # informational plugins describe, they do not find
            plugin = item.get("pluginID", "")
            vector = _text(item, "cvss3_vector") or _SEVERITY_VECTORS.get(sev, _SEVERITY_VECTORS["1"])
            try:
                res = cvss.score(vector)
            except cvss.CVSSError:
                res = cvss.score(_SEVERITY_VECTORS.get(sev, _SEVERITY_VECTORS["1"]))
            cves = [c.text.strip() for c in item.findall("cve") if c.text]
            refs = [r.text.strip() for r in item.findall("see_also") if r.text]
            refs = [line for r in refs for line in r.splitlines() if line.strip()]
            cwe = [f"CWE-{c.text.strip()}" for c in item.findall("cwe") if c.text]
            finding = Finding(
                rule_id=f"nessus-{plugin}",
                issue_key=PLUGIN_ISSUES.get(plugin, f"nessus-{plugin}"),
                title=item.get("pluginName", f"Nessus plugin {plugin}"),
                host=ip,
                port=port or None,
                cvss_vector=res.vector,
                cvss_score=res.base_score,
                severity=res.severity,
                description=_text(item, "description") or _text(item, "synopsis"),
                remediation=_text(item, "solution") or "See the vendor advisory.",
                cwe=cwe,
                cves=cves,
                references=refs[:5],
                proof=_text(item, "plugin_output")[:2000],
                confidence="firm",
                sources=["nessus"],
            )
            result.findings.append(finding)
        result.hosts.append(host)
    return result
