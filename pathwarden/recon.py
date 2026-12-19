"""Scope-enforced service discovery.

A deliberately polite TCP connect scanner: it completes ordinary handshakes,
reads what the service volunteers, sends at most one harmless HTTP ``HEAD``
probe, and stops. There is no SYN scanning, no fragmentation, no decoys and no
evasion of any kind. Speed is capped by the scope's ``max_rate`` and
``max_concurrency`` and every target is cleared by the scope guard first.
"""

from __future__ import annotations

import asyncio
import http.client
import json
import re
import ssl
import time
from dataclasses import asdict
from datetime import UTC, datetime
from html.parser import HTMLParser

from pathwarden.guard import ScopeGuard
from pathwarden.models import Host, Service, host_to_dict
from pathwarden.scope import parse_ports

TOP_PORTS = (
    "21,22,23,25,53,80,110,111,135,139,143,389,443,445,465,587,636,993,995,1433,1521,"
    "2049,2375,3000,3306,3389,5000,5432,5900,5985,6379,8000,8080,8443,8888,9200,11211,27017"
)
WELL_KNOWN = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 80: "http", 110: "pop3",
    111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap", 389: "ldap", 443: "https",
    445: "microsoft-ds", 465: "smtps", 587: "submission", 636: "ldaps", 993: "imaps", 995: "pop3s",
    1433: "ms-sql-s", 1521: "oracle", 2049: "nfs", 2375: "docker", 3000: "http", 3306: "mysql",
    3389: "ms-wbt-server", 5000: "http", 5432: "postgresql", 5900: "vnc", 5985: "wsman",
    6379: "redis", 8000: "http", 8080: "http-proxy", 8443: "https-alt", 8888: "http",
    9200: "elasticsearch", 11211: "memcache", 27017: "mongodb",
}
TLS_PORTS = {443, 465, 636, 993, 995, 8443}
NO_PROBE_PORTS = {6379, 11211, 9200, 27017, 2375}  # never send them anything, not even HTTP
BANNER_WAIT = 1.2
MAX_BANNER = 2048

_BANNER_RULES = [
    (re.compile(rb"^SSH-[\d.]+-OpenSSH_([\w.]+)"), "ssh", "OpenSSH"),
    (re.compile(rb"^SSH-[\d.]+-dropbear_([\w.]+)"), "ssh", "Dropbear sshd"),
    (re.compile(rb"^SSH-[\d.]+-"), "ssh", ""),
    (re.compile(rb"^220[ -].*vsFTPd ([\d.]+)", re.I), "ftp", "vsftpd"),
    (re.compile(rb"^220[ -].*ProFTPD ([\d.]+)", re.I), "ftp", "ProFTPD"),
    (re.compile(rb"^220[ -].*FTP", re.I), "ftp", ""),
    (re.compile(rb"^220[ -].*E?SMTP", re.I), "smtp", ""),
    (re.compile(rb"^\+OK"), "pop3", ""),
    (re.compile(rb"^\* OK"), "imap", ""),
    (re.compile(rb"^\xff[\xfb-\xfe]"), "telnet", ""),
]
_SERVER_RULES = [
    (re.compile(r"Apache/([\d.]+)"), "Apache httpd"),
    (re.compile(r"nginx/([\d.]+)"), "nginx"),
    (re.compile(r"Microsoft-IIS/([\d.]+)"), "Microsoft IIS httpd"),
    (re.compile(r"lighttpd/([\d.]+)"), "lighttpd"),
    (re.compile(r"SimpleHTTP/([\d.]+)"), "Python SimpleHTTPServer"),
]


class _RateLimiter:
    def __init__(self, rate: float):
        self.interval = 1.0 / rate
        self._next = time.monotonic()
        self._lock = asyncio.Lock()

    async def wait(self) -> None:
        async with self._lock:
            now = time.monotonic()
            if self._next > now:
                await asyncio.sleep(self._next - now)
            self._next = max(self._next, now) + self.interval


def _looks_like_tls(banner: str) -> bool:
    """A TLS alert record, or a web server complaining about plain HTTP on its TLS port."""
    if banner[:2] in ("\x15\x03", "\x16\x03") or "sent to HTTPS port" in banner or "speaking plain HTTP" in banner:
        return True
    head = banner[:64]
    binary = sum(1 for ch in head if not (ch.isprintable() or ch in "\r\n\t"))
    return bool(head) and binary / len(head) > 0.3  # unidentified binary reply: try a TLS hello once


def identify_banner(svc: Service, raw: bytes) -> None:
    svc.banner = raw[:MAX_BANNER].decode("latin-1").strip()
    if raw.startswith(b"HTTP/"):
        svc.name = "https" if svc.tunnel == "ssl" else "http"
        m = re.search(rb"\r\nServer:\s*([^\r\n]+)", raw, re.I)
        if m:
            server = m.group(1).decode("latin-1").strip()
            svc.extrainfo = server
            for rx, product in _SERVER_RULES:
                sm = rx.search(server)
                if sm:
                    svc.product, svc.version = product, sm.group(1)
                    break
        return
    if len(raw) > 5 and raw[4] == 0x0A and b"\x00" in raw[5:64]:  # MySQL handshake v10
        svc.name = "mysql"
        svc.product = "MySQL"
        svc.version = raw[5:raw.index(b"\x00", 5)].decode("latin-1")
        svc.banner = f"MySQL handshake, server version {svc.version}"
        return
    for rx, name, product in _BANNER_RULES:
        m = rx.search(raw)
        if m:
            svc.name = name
            if product:
                svc.product = product
                svc.version = m.group(1).decode("latin-1") if m.groups() else ""
            return


async def _grab(ip: str, port: int, timeout: float, use_tls: bool, probe: bool, host_header: str) -> Service | None:
    ctx = None
    if use_tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(ip, port, ssl=ctx), timeout)
    except (TimeoutError, OSError, ssl.SSLError):
        return None
    svc = Service(port=port, name=WELL_KNOWN.get(port, ""), sources=["pathwarden-scan"])
    if use_tls:
        svc.tunnel = "ssl"
    raw = b""
    try:
        try:
            raw = await asyncio.wait_for(reader.read(MAX_BANNER), BANNER_WAIT)
        except TimeoutError:
            raw = b""
        if not raw and probe:
            writer.write(
                f"HEAD / HTTP/1.0\r\nHost: {host_header}\r\nUser-Agent: pathwarden/0.1 (authorised test)\r\n\r\n".encode()
            )
            await writer.drain()
            try:
                raw = await asyncio.wait_for(reader.read(MAX_BANNER), timeout)
            except TimeoutError:
                raw = b""
    except (OSError, ssl.SSLError):
        pass
    finally:
        writer.close()
        try:
            await asyncio.wait_for(writer.wait_closed(), 1)
        except (TimeoutError, OSError, ssl.SSLError):
            pass
    if raw:
        identify_banner(svc, raw)
    return svc


def tls_check(ip: str, port: int, server_name: str, timeout: float = 5.0) -> dict:
    """Handshake twice: once to read the protocol, once with full verification."""
    info: dict = {}
    loose = ssl.create_default_context()
    loose.check_hostname = False
    loose.verify_mode = ssl.CERT_NONE
    try:
        import socket

        with socket.create_connection((ip, port), timeout=timeout) as raw:
            with loose.wrap_socket(raw, server_hostname=server_name) as tls:
                info["version"] = tls.version()
                info["cipher"] = tls.cipher()[0] if tls.cipher() else ""
        strict = ssl.create_default_context()
        strict.check_hostname = not _is_ip(server_name)
        with socket.create_connection((ip, port), timeout=timeout) as raw:
            with strict.wrap_socket(raw, server_hostname=server_name):
                info["verified"] = True
    except ssl.SSLCertVerificationError as exc:
        info["verified"] = False
        info["error"] = exc.verify_message or str(exc)
    except (OSError, ssl.SSLError) as exc:
        info.setdefault("verified", False)
        info["error"] = str(exc)
    return info


def _is_ip(text: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


class _TitleParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.title = ""
        self._in = False

    def handle_starttag(self, tag, attrs):
        self._in = tag == "title"

    def handle_endtag(self, tag):
        if tag == "title":
            self._in = False

    def handle_data(self, data):
        if self._in and len(self.title) < 200:
            self.title += data


def http_check(ip: str, port: int, tls: bool, host_header: str, timeout: float = 5.0) -> dict:
    """One ``GET /`` and an ``OPTIONS *``-free look at what the server tells everyone."""
    if tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        conn = http.client.HTTPSConnection(ip, port, timeout=timeout, context=ctx)
    else:
        conn = http.client.HTTPConnection(ip, port, timeout=timeout)
    try:
        conn.request("GET", "/", headers={"Host": host_header, "User-Agent": "pathwarden/0.1 (authorised test)"})
        resp = conn.getresponse()
        body = resp.read(256 * 1024)
        headers = {k.lower(): v for k, v in resp.getheaders()}
    except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
        return {"error": str(exc)}
    finally:
        conn.close()
    parser = _TitleParser()
    try:
        parser.feed(body.decode("utf-8", "replace"))
    except Exception:  # noqa: BLE001 - malformed HTML must never stop a scan
        pass
    text = body.decode("utf-8", "replace")
    return {
        "status": resp.status,
        "headers": headers,
        "title": parser.title.strip(),
        "directory_listing": bool(re.search(r"<title>\s*(Index of /|Directory listing for /)", text, re.I)),
        "scheme": "https" if tls else "http",
        "body_sha256": __import__("hashlib").sha256(body).hexdigest(),
    }


async def _scan_target(ip, ports, guard, limiter, sem, timeout, host_header, http_checks):
    host = Host(ip=ip, sources=["pathwarden-scan"])
    if host_header != ip:
        host.hostnames.append(host_header)

    async def one(port: int):
        async with sem:
            await limiter.wait()
            use_tls = port in TLS_PORTS
            probe = port not in NO_PROBE_PORTS and "service-detection" in guard.scope.activities
            return await _grab(ip, port, timeout, use_tls, probe, host_header)

    results = await asyncio.gather(*(one(p) for p in ports))
    for svc in results:
        if svc is not None:
            host.add_service(svc)

    async def retry_tls(svc: Service):
        # A silent service on a non-standard port is often TLS waiting for a ClientHello.
        async with sem:
            await limiter.wait()
            return await _grab(ip, svc.port, timeout, True, True, host_header)

    quiet = [s for s in host.services.values()
             if (not s.banner or _looks_like_tls(s.banner)) and s.tunnel != "ssl" and s.port not in NO_PROBE_PORTS
             and "service-detection" in guard.scope.activities]
    for svc, tls_svc in zip(quiet, await asyncio.gather(*(retry_tls(s) for s in quiet)), strict=True):
        if tls_svc is not None and tls_svc.banner:
            host.services[svc.key] = tls_svc
    loop = asyncio.get_running_loop()
    for svc in list(host.services.values()):
        if svc.tunnel == "ssl":
            await limiter.wait()
            svc.http.setdefault("tls", await loop.run_in_executor(None, tls_check, ip, svc.port, host_header, timeout))
        if http_checks and svc.name in ("http", "https", "http-proxy", "https-alt"):
            await limiter.wait()
            svc.http.update(await loop.run_in_executor(None, http_check, ip, svc.port, svc.tunnel == "ssl", host_header, timeout))
    return host


def scan(
    guard: ScopeGuard,
    targets: list[str],
    ports: str | None = None,
    timeout: float = 2.0,
) -> dict:
    """Scan ``targets`` (hosts or names) and return a Pathwarden scan document."""
    scope = guard.scope
    wanted = sorted(parse_ports(ports or TOP_PORTS) or [])
    allowed_ports = [p for p in wanted if scope.port_allowed(p)]
    dropped = len(wanted) - len(allowed_ports)
    http_checks = "http-checks" in scope.activities
    started = datetime.now(UTC)
    plan: list[tuple[str, str]] = []
    refused: list[dict] = []
    for target in targets:
        decision = guard.check(target, "discovery")
        if not decision.allowed:
            refused.append({"target": target, "reason": decision.reason})
            continue
        for addr in decision.addresses:
            plan.append((addr, target))
    guard.audit.append(
        "scan.start",
        targets=[p[0] for p in plan],
        ports=len(allowed_ports),
        ports_dropped_by_scope=dropped,
        max_rate=scope.max_rate,
        max_concurrency=scope.max_concurrency,
    )

    async def run():
        limiter = _RateLimiter(scope.max_rate)
        sem = asyncio.Semaphore(scope.max_concurrency)
        return await asyncio.gather(
            *(_scan_target(ip, allowed_ports, guard, limiter, sem, timeout, name, http_checks) for ip, name in plan)
        )

    hosts = asyncio.run(run()) if plan else []
    finished = datetime.now(UTC)
    hosts = [h for h in hosts if h.services]
    doc = {
        "format": "pathwarden-scan",
        "version": 1,
        "engagement": scope.engagement_id,
        "scope_sha256": scope.sha256,
        "command": f"pathwarden scan {' '.join(targets)} --ports {ports or 'top'}",
        "started": started.isoformat(),
        "finished": finished.isoformat(),
        "refused": refused,
        "hosts": [host_to_dict(h) for h in hosts],
    }
    guard.audit.append(
        "scan.finish",
        hosts_up=len(hosts),
        open_services=sum(len(h.services) for h in hosts),
        refused=len(refused),
        seconds=round((finished - started).total_seconds(), 3),
    )
    return doc


def dumps(doc: dict) -> str:
    return json.dumps(doc, indent=2, default=lambda o: asdict(o) if hasattr(o, "__dataclass_fields__") else str(o))
