"""Live tests against throwaway services on the loopback interface.

Nothing here leaves the machine: every server binds to 127.0.0.1 (or 127.0.0.2 for
the out-of-scope tripwire) on an ephemeral port and is torn down afterwards.
"""

import http.server
import shutil
import socket
import ssl
import subprocess
import threading
import time
from datetime import UTC, datetime, timedelta

import pytest

from pathwarden.scope import sign_file
from pathwarden.workspace import Workspace
from tests.conftest import KEY, scope_text


class _Banner(threading.Thread):
    """Accepts connections, records what clients send, optionally sends a banner first."""

    def __init__(self, banner: bytes = b"", host="127.0.0.1"):
        super().__init__(daemon=True)
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, 0))
        self.sock.listen(16)
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self.banner = banner
        self.accepted = 0
        self.received: list[bytes] = []
        self._stop = threading.Event()

    def run(self):
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except (TimeoutError, OSError):
                continue
            self.accepted += 1
            with conn:
                conn.settimeout(3)
                if self.banner:
                    conn.sendall(self.banner)
                try:
                    data = conn.recv(4096)
                    if data:
                        self.received.append(data)
                except OSError:
                    pass

    def stop(self):
        self._stop.set()
        self.sock.close()


@pytest.fixture
def lab(tmp_path):
    webroot = tmp_path / "www"
    webroot.mkdir()
    (webroot / "backup-2026.sql").write_text("-- synthetic\n")
    handler = lambda *a, **kw: http.server.SimpleHTTPRequestHandler(*a, directory=str(webroot), **kw)  # noqa: E731
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    ssh = _Banner(b"SSH-2.0-OpenSSH_9.6p1\r\n")
    ftp = _Banner(b"220 (vsFTPd 2.3.4)\r\n")
    quiet = _Banner(b"")
    for srv in (ssh, ftp, quiet):
        srv.start()
    servers = {"http": httpd.server_address[1], "ssh": ssh.port, "ftp": ftp.port, "quiet": quiet.port}
    yield servers, {"ssh": ssh, "ftp": ftp, "quiet": quiet}
    httpd.shutdown()
    for srv in (ssh, ftp, quiet):
        srv.stop()


def _workspace(tmp_path, ports, include=("127.0.0.1/32",), **kw):
    scope = tmp_path / "lab-scope.toml"
    scope.write_text(scope_text(include=include, ports=",".join(str(p) for p in ports), **kw))
    sign_file(scope, KEY, "lab")
    return Workspace.init(tmp_path / "ws", scope, KEY, resolver=lambda n: ["127.0.0.1"] if n == "lab.test" else [])


def test_live_scan_identifies_lab_services(tmp_path, lab):
    ports, servers = lab
    ws = _workspace(tmp_path, ports.values())
    summary = ws.scan(["127.0.0.1"], ports=",".join(str(p) for p in ports.values()), timeout=2)
    assert summary["hosts_in_scope"] == 1 and not summary["refused"]
    host = ws.hosts()[0]
    by_port = {s.port: s for s in host.services.values()}
    assert by_port[ports["ssh"]].product == "OpenSSH" and by_port[ports["ssh"]].version == "9.6p1"
    assert by_port[ports["ftp"]].product == "vsftpd" and by_port[ports["ftp"]].version == "2.3.4"
    web = by_port[ports["http"]]
    assert web.name == "http" and web.http["status"] == 200 and web.http["directory_listing"]
    # the silent service got one plain HTTP probe that names the tool, then one TLS hello, and nothing else
    probes = servers["quiet"].received
    assert servers["quiet"].accepted == 2 and len(probes) == 2
    assert probes[0].startswith(b"HEAD / HTTP/1.0") and b"pathwarden" in probes[0]
    assert probes[1][:2] == b"\x16\x03"  # TLS handshake record
    assert servers["ssh"].received == []  # services that speak first are only listened to

    findings = {f["issue_key"] for f in ws.analyze()["findings"]}
    assert {"cve-2024-6387", "cve-2011-2523", "cleartext-ftp", "http-directory-listing",
            "http-version-disclosure", "http-missing-security-headers"} <= findings


def test_out_of_scope_target_gets_no_packets(tmp_path, lab):
    ports, _ = lab
    tripwire = _Banner(b"SSH-2.0-tripwire\r\n", host="127.0.0.2")
    tripwire.start()
    try:
        ws = _workspace(tmp_path, list(ports.values()) + [tripwire.port])
        summary = ws.scan(["127.0.0.2", "198.51.100.7", "example.org"], ports=str(tripwire.port), timeout=1)
        time.sleep(0.3)
        assert tripwire.accepted == 0
        assert len(summary["refused"]) == 3
        refusals = [r for r in ws.audit.records if r["event"] == "scope.decision" and not r["data"]["allowed"]]
        assert len(refusals) == 3
    finally:
        tripwire.stop()


def test_hostname_is_pinned_through_the_guard(tmp_path, lab):
    ports, _ = lab
    ws = _workspace(tmp_path, ports.values(), include=("127.0.0.1/32", "lab.test"))
    ws.scan(["lab.test"], ports=str(ports["http"]), timeout=2)
    host = ws.hosts()[0]
    assert host.ip == "127.0.0.1" and host.hostnames == ["lab.test"]


def test_closed_window_blocks_live_scanning(tmp_path, lab):
    ports, servers = lab
    past = datetime.now(UTC) - timedelta(days=10)
    ws = _workspace(tmp_path, ports.values(), start=past - timedelta(days=1), end=past)
    summary = ws.scan(["127.0.0.1"], ports=str(ports["ssh"]), timeout=1)
    assert summary["refused"] and "window" in summary["refused"][0]["reason"]
    assert servers["ssh"].accepted == 0


def test_ports_outside_scope_are_not_scanned(tmp_path, lab):
    ports, servers = lab
    ws = _workspace(tmp_path, [ports["http"]])
    ws.scan(["127.0.0.1"], ports=f"{ports['http']},{ports['ssh']}", timeout=1)
    assert servers["ssh"].accepted == 0
    start = next(r for r in ws.audit.records if r["event"] == "scan.start")
    assert start["data"]["ports_dropped_by_scope"] == 1


def test_rate_limit_is_respected(tmp_path, lab):
    ports, _ = lab
    ws = _workspace(tmp_path, range(1, 65536))
    ws.scope.max_rate = 20.0  # tighter than the test scope's 200/s
    t0 = time.monotonic()
    ws.scan(["127.0.0.1"], ports="40000-40019", timeout=0.5)
    assert time.monotonic() - t0 >= 0.9  # 20 connection attempts at 20/s


@pytest.mark.skipif(shutil.which("openssl") is None, reason="openssl CLI not available")
def test_tls_service_with_self_signed_certificate(tmp_path):
    key, cert = tmp_path / "k.pem", tmp_path / "c.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(cert),
                    "-days", "2", "-subj", "/CN=lab.test"], check=True, capture_output=True)
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), http.server.SimpleHTTPRequestHandler)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    port = httpd.server_address[1]
    try:
        ws = _workspace(tmp_path, [port])
        ws.scan(["127.0.0.1"], ports=str(port), timeout=3)
        svc = ws.hosts()[0].services[f"{port}/tcp"]
        assert svc.tunnel == "ssl", f"not detected as TLS: banner={svc.banner[:60]!r} name={svc.name!r}"
        assert svc.http["tls"]["verified"] is False
        keys = {f["issue_key"] for f in ws.analyze()["findings"]}
        assert {"tls-untrusted-certificate", "http-missing-security-headers"} <= keys
    finally:
        httpd.shutdown()
