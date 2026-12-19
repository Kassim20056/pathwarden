"""Rules of engagement: the signed scope file every other module obeys.

A scope file is TOML. It is signed with HMAC-SHA256 over its exact bytes, and the
signature lives next to it in ``<scope>.sig``. Any edit after signing (a widened
CIDR, a removed exclusion, a moved end date) breaks the signature and Pathwarden
refuses to work with the file.
"""

from __future__ import annotations

import fnmatch
import hashlib
import hmac
import ipaddress
import json
import os
import tomllib
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

ACTIVITIES = ("discovery", "service-detection", "http-checks", "import", "analysis")
MIN_PREFIX_V4 = 16
MIN_PREFIX_V6 = 48
KEY_ENV = "PATHWARDEN_SCOPE_KEY"


class ScopeError(ValueError):
    """The scope file is invalid, unsigned or tampered with."""


@dataclass(frozen=True)
class CrownJewel:
    host: str
    label: str


@dataclass(frozen=True)
class Segment:
    name: str
    networks: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
    exposed: bool
    can_reach: tuple[str, ...]


@dataclass
class Scope:
    engagement_id: str
    client: str
    tester: str
    authorised_by: str
    start: datetime
    end: datetime
    include_networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network]
    include_domains: list[str]
    exclude_networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network]
    exclude_domains: list[str]
    ports: frozenset[int] | None
    activities: frozenset[str]
    max_rate: float
    max_concurrency: int
    crown_jewels: list[CrownJewel] = field(default_factory=list)
    segments: list[Segment] = field(default_factory=list)
    sha256: str = ""
    source: str = ""

    # ------------------------------------------------------------------ queries
    def ip_in_scope(self, ip: str) -> tuple[bool, str]:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False, f"{ip!r} is not an IP address"
        for net in self.exclude_networks:
            if addr in net:
                return False, f"{ip} is explicitly excluded ({net})"
        for net in self.include_networks:
            if addr in net:
                return True, f"{ip} is inside {net}"
        return False, f"{ip} is not inside any included network"

    def domain_in_scope(self, name: str) -> tuple[bool, str]:
        host = name.lower().rstrip(".")
        for pattern in self.exclude_domains:
            if _domain_match(host, pattern):
                return False, f"{host} is explicitly excluded ({pattern})"
        for pattern in self.include_domains:
            if _domain_match(host, pattern):
                return True, f"{host} matches {pattern}"
        return False, f"{host} does not match any included domain"

    def port_allowed(self, port: int) -> bool:
        return self.ports is None or port in self.ports

    def in_window(self, when: datetime | None = None) -> bool:
        when = when or datetime.now(UTC)
        return self.start <= when <= self.end

    def segment_of(self, ip: str) -> Segment | None:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        best: Segment | None = None
        best_len = -1
        for seg in self.segments:
            for net in seg.networks:
                if addr in net and net.prefixlen > best_len:
                    best, best_len = seg, net.prefixlen
        return best

    def crown_jewel(self, ip: str) -> CrownJewel | None:
        for jewel in self.crown_jewels:
            if jewel.host == ip:
                return jewel
        return None


def _domain_match(host: str, pattern: str) -> bool:
    pattern = pattern.lower().rstrip(".")
    if pattern.startswith("*."):
        base = pattern[2:]
        return host.endswith("." + base)
    return fnmatch.fnmatchcase(host, pattern) if "*" in pattern else host == pattern


def parse_ports(spec: str | list[int] | None) -> frozenset[int] | None:
    if spec is None:
        return None
    if isinstance(spec, list):
        items = [str(p) for p in spec]
    else:
        items = [s.strip() for s in str(spec).split(",") if s.strip()]
    ports: set[int] = set()
    for item in items:
        if "-" in item:
            lo, hi = (int(x) for x in item.split("-", 1))
            if lo > hi:
                raise ScopeError(f"bad port range {item!r}")
            ports.update(range(lo, hi + 1))
        else:
            ports.add(int(item))
    if any(p < 1 or p > 65535 for p in ports):
        raise ScopeError("ports must be between 1 and 65535")
    return frozenset(ports)


def _dt(value, name: str) -> datetime:
    if isinstance(value, datetime):
        dt = value
    else:
        try:
            dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        except ValueError as exc:
            raise ScopeError(f"engagement.{name} is not an ISO 8601 date-time") from exc
    if dt.tzinfo is None:
        raise ScopeError(f"engagement.{name} needs a time zone (for example a trailing Z)")
    return dt.astimezone(UTC)


def _network(text: str, allow_broad: bool):
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError as exc:
        raise ScopeError(f"{text!r} is not a network or address") from exc
    floor = MIN_PREFIX_V4 if net.version == 4 else MIN_PREFIX_V6
    if net.prefixlen < floor and not allow_broad:
        raise ScopeError(
            f"{net} is broader than /{floor}; set targets.allow_broad = true only if the "
            "authorisation really covers it"
        )
    return net


def parse_scope(data: bytes, source: str = "<memory>") -> Scope:
    try:
        doc = tomllib.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
        raise ScopeError(f"{source}: not valid TOML: {exc}") from exc
    eng = doc.get("engagement") or {}
    tgt = doc.get("targets") or {}
    rules = doc.get("rules") or {}
    for key in ("id", "client", "tester", "authorised_by", "start", "end"):
        if not eng.get(key):
            raise ScopeError(f"{source}: engagement.{key} is required")
    start, end = _dt(eng["start"], "start"), _dt(eng["end"], "end")
    if end <= start:
        raise ScopeError(f"{source}: engagement.end must be after engagement.start")
    allow_broad = bool(tgt.get("allow_broad", False))
    include_networks, include_domains = [], []
    for item in tgt.get("include", []):
        item = str(item).strip()
        if _looks_like_network(item):
            include_networks.append(_network(item, allow_broad))
        else:
            include_domains.append(item.lower())
    if not include_networks and not include_domains:
        raise ScopeError(f"{source}: targets.include must list at least one network or domain")
    exclude_networks, exclude_domains = [], []
    for item in tgt.get("exclude", []):
        item = str(item).strip()
        if _looks_like_network(item):
            exclude_networks.append(ipaddress.ip_network(item, strict=False))
        else:
            exclude_domains.append(item.lower())
    activities = frozenset(rules.get("allowed_activities", ["import", "analysis"])) | {"import", "analysis"}
    unknown = activities - set(ACTIVITIES)
    if unknown:
        raise ScopeError(f"{source}: unknown activities {sorted(unknown)}")
    max_rate = float(rules.get("max_rate", 20))
    max_conc = int(rules.get("max_concurrency", 32))
    if not (0 < max_rate <= 1000) or not (0 < max_conc <= 512):
        raise ScopeError(f"{source}: max_rate must be in (0, 1000] and max_concurrency in (0, 512]")
    jewels = [CrownJewel(str(j["host"]), str(j.get("label", j["host"]))) for j in doc.get("crown_jewels", [])]
    segments = []
    for seg in doc.get("segments", []):
        nets = tuple(ipaddress.ip_network(n, strict=False) for n in seg.get("networks", []))
        segments.append(
            Segment(str(seg["name"]), nets, bool(seg.get("exposed", False)), tuple(seg.get("can_reach", [])))
        )
    names = {s.name for s in segments}
    for seg in segments:
        missing = set(seg.can_reach) - names
        if missing:
            raise ScopeError(f"{source}: segment {seg.name} can_reach unknown segments {sorted(missing)}")
    scope = Scope(
        engagement_id=str(eng["id"]),
        client=str(eng["client"]),
        tester=str(eng["tester"]),
        authorised_by=str(eng["authorised_by"]),
        start=start,
        end=end,
        include_networks=include_networks,
        include_domains=include_domains,
        exclude_networks=exclude_networks,
        exclude_domains=exclude_domains,
        ports=parse_ports(tgt.get("ports")),
        activities=activities,
        max_rate=max_rate,
        max_concurrency=max_conc,
        crown_jewels=jewels,
        segments=segments,
        sha256=hashlib.sha256(data).hexdigest(),
        source=source,
    )
    for jewel in jewels:
        ok, why = scope.ip_in_scope(jewel.host)
        if not ok:
            raise ScopeError(f"{source}: crown jewel {jewel.host} is outside scope ({why})")
    return scope


def _looks_like_network(item: str) -> bool:
    try:
        ipaddress.ip_network(item, strict=False)
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------- signatures
def load_key(key_file: str | os.PathLike | None = None) -> bytes:
    if key_file:
        key = Path(key_file).read_bytes().strip()
    else:
        env = os.environ.get(KEY_ENV, "")
        if not env:
            raise ScopeError(f"no signing key: pass --key-file or set {KEY_ENV}")
        key = env.encode()
    if len(key) < 16:
        raise ScopeError("signing key must be at least 16 bytes")
    return key


def sign_bytes(data: bytes, key: bytes, signer: str) -> dict:
    return {
        "algorithm": "HMAC-SHA256",
        "scope_sha256": hashlib.sha256(data).hexdigest(),
        "mac": hmac.new(key, data, hashlib.sha256).hexdigest(),
        "signer": signer,
        "signed_at": datetime.now(UTC).isoformat(timespec="seconds"),
    }


def sign_file(path: str | os.PathLike, key: bytes, signer: str) -> Path:
    path = Path(path)
    data = path.read_bytes()
    parse_scope(data, str(path))  # never sign a scope that would not load
    sig_path = path.with_name(path.name + ".sig")
    sig_path.write_text(json.dumps(sign_bytes(data, key, signer), indent=2) + "\n", encoding="utf-8")
    return sig_path


def verify_bytes(data: bytes, signature: dict, key: bytes) -> None:
    if signature.get("algorithm") != "HMAC-SHA256":
        raise ScopeError("unsupported signature algorithm")
    expected = hmac.new(key, data, hashlib.sha256).hexdigest()
    if not hmac.compare_digest(expected, str(signature.get("mac", ""))):
        raise ScopeError("scope signature does not match: the file was changed after signing, or the key is wrong")


def load_signed(path: str | os.PathLike, key: bytes) -> tuple[Scope, dict]:
    path = Path(path)
    sig_path = path.with_name(path.name + ".sig")
    if not sig_path.exists():
        raise ScopeError(f"{path} is not signed (missing {sig_path.name}); run `pathwarden scope sign` first")
    data = path.read_bytes()
    try:
        signature = json.loads(sig_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ScopeError(f"{sig_path} is not valid JSON") from exc
    verify_bytes(data, signature, key)
    return parse_scope(data, str(path)), signature
