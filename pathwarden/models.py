"""Data model shared by the importers, the scanner, the rules and the report."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

SEVERITY_ORDER = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "None": 0, "Info": 0}


@dataclass
class Service:
    port: int
    protocol: str = "tcp"
    state: str = "open"
    name: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    banner: str = ""
    tunnel: str = ""
    scripts: dict[str, str] = field(default_factory=dict)
    http: dict[str, Any] = field(default_factory=dict)
    sources: list[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        return f"{self.port}/{self.protocol}"

    def label(self) -> str:
        bits = [b for b in (self.product, self.version) if b]
        name = self.name or "unknown"
        return f"{self.port}/{self.protocol} {name}" + (f" ({' '.join(bits)})" if bits else "")

    def merge(self, other: Service) -> None:
        for attr in ("name", "product", "version", "extrainfo", "banner", "tunnel"):
            if not getattr(self, attr) and getattr(other, attr):
                setattr(self, attr, getattr(other, attr))
        self.scripts.update({k: v for k, v in other.scripts.items() if k not in self.scripts})
        for k, v in other.http.items():
            self.http.setdefault(k, v)
        for s in other.sources:
            if s not in self.sources:
                self.sources.append(s)


@dataclass
class Host:
    ip: str
    hostnames: list[str] = field(default_factory=list)
    os: str = ""
    services: dict[str, Service] = field(default_factory=dict)
    sources: list[str] = field(default_factory=list)

    def add_service(self, svc: Service) -> Service:
        existing = self.services.get(svc.key)
        if existing:
            existing.merge(svc)
            return existing
        self.services[svc.key] = svc
        return svc

    def merge(self, other: Host) -> None:
        for name in other.hostnames:
            if name not in self.hostnames:
                self.hostnames.append(name)
        if not self.os and other.os:
            self.os = other.os
        for svc in other.services.values():
            self.add_service(svc)
        for s in other.sources:
            if s not in self.sources:
                self.sources.append(s)

    @property
    def name(self) -> str:
        return self.hostnames[0] if self.hostnames else self.ip


@dataclass
class Finding:
    rule_id: str
    issue_key: str
    title: str
    host: str
    port: int | None
    cvss_vector: str
    cvss_score: float
    severity: str
    description: str
    remediation: str
    cwe: list[str] = field(default_factory=list)
    attack: list[str] = field(default_factory=list)
    cves: list[str] = field(default_factory=list)
    references: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    proof: str = ""
    capability: str = "none"
    path_factor: float = 1.0
    confidence: str = "firm"
    sources: list[str] = field(default_factory=list)
    id: str = ""

    @property
    def dedupe_key(self) -> tuple:
        return (self.issue_key, self.host, self.port)

    @property
    def location(self) -> str:
        return f"{self.host}:{self.port}" if self.port else self.host

    def to_dict(self) -> dict:
        d = asdict(self)
        d["location"] = self.location
        return d


def host_to_dict(host: Host) -> dict:
    return {
        "ip": host.ip,
        "hostnames": host.hostnames,
        "os": host.os,
        "sources": host.sources,
        "services": [asdict(s) for s in sorted(host.services.values(), key=lambda s: (s.protocol, s.port))],
    }


def host_from_dict(d: dict) -> Host:
    host = Host(ip=d["ip"], hostnames=list(d.get("hostnames", [])), os=d.get("os", ""), sources=list(d.get("sources", [])))
    for s in d.get("services", []):
        host.add_service(Service(**s))
    return host


def finding_from_dict(d: dict) -> Finding:
    d = dict(d)
    d.pop("location", None)
    return Finding(**d)
