"""Nmap XML (``-oX``) importer."""

from __future__ import annotations

from datetime import UTC, datetime

from pathwarden.ingest import ImportResult, safe_parse
from pathwarden.models import Host, Service


def _ts(value: str | None) -> datetime | None:
    if not value or not value.isdigit():
        return None
    return datetime.fromtimestamp(int(value), tz=UTC)


def parse(data: bytes, source: str = "nmap.xml") -> ImportResult:
    root = safe_parse(data, source)
    if root.tag != "nmaprun":
        raise ValueError(f"{source}: root element is {root.tag}, expected nmaprun")
    result = ImportResult(tool="nmap", command=root.get("args", ""), started=_ts(root.get("start")))
    finished = root.find("runstats/finished")
    if finished is not None:
        result.finished = _ts(finished.get("time"))
    for h in root.findall("host"):
        status = h.find("status")
        if status is not None and status.get("state") != "up":
            continue
        ip = None
        for addr in h.findall("address"):
            if addr.get("addrtype") in ("ipv4", "ipv6"):
                ip = addr.get("addr")
                break
        if not ip:
            result.warnings.append(f"{source}: host without an IP address skipped")
            continue
        host = Host(ip=ip, sources=["nmap"])
        for hn in h.findall("hostnames/hostname"):
            name = hn.get("name")
            if name and name not in host.hostnames:
                host.hostnames.append(name)
        best = None
        for match in h.findall("os/osmatch"):
            acc = int(match.get("accuracy", "0") or 0)
            if best is None or acc > best[0]:
                best = (acc, match.get("name", ""))
        if best:
            host.os = best[1]
        for p in h.findall("ports/port"):
            state = p.find("state")
            st = state.get("state") if state is not None else "unknown"
            if st not in ("open", "open|filtered"):
                continue
            svc_el = p.find("service")
            svc = Service(
                port=int(p.get("portid")),
                protocol=p.get("protocol", "tcp"),
                state=st,
                sources=["nmap"],
            )
            if svc_el is not None:
                svc.name = svc_el.get("name", "")
                svc.product = svc_el.get("product", "")
                svc.version = svc_el.get("version", "")
                svc.extrainfo = svc_el.get("extrainfo", "")
                svc.tunnel = svc_el.get("tunnel", "")
            for script in p.findall("script"):
                svc.scripts[script.get("id", "")] = script.get("output", "")
            host.add_service(svc)
        for script in h.findall("hostscript/script"):
            # host scripts (smb-protocols, smb2-security-mode...) belong to the SMB port when present
            target = host.services.get("445/tcp") or host.services.get("139/tcp")
            if target is not None:
                target.scripts[script.get("id", "")] = script.get("output", "")
        result.hosts.append(host)
    return result
