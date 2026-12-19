"""Turns normalised hosts and services into findings.

Two kinds of knowledge live here:

* ``VULNERABLE_VERSIONS`` is a small, offline table of well-known CVEs matched by
  product and version. Version matching from banners cannot see vendor
  backports, so a match on a distribution build (Ubuntu, Debian, RHEL...) is
  reported with ``confidence = "tentative"`` and a note to confirm with an
  authenticated check. Honest confidence beats a long list of false positives.
* ``SERVICE_RULES`` are configuration checks (cleartext protocols, missing
  authentication, SMB signing, HTTP security headers, TLS trust...).

Every finding carries a CVSS v3.1 vector (scored by ``pathwarden.cvss``), CWE
and MITRE ATT&CK identifiers, remediation advice and the exact observation that
triggered it. ``capability`` and ``path_factor`` feed the attack-path graph.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass

from pathwarden import cvss
from pathwarden.models import SEVERITY_ORDER, Finding, Host, Service

BACKPORT_HINT = re.compile(r"ubuntu|debian|deb\d|el\d|rhel|centos|rocky|alma|suse|fedora|amzn", re.I)


def version_tuple(text: str) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", text or ""))


@dataclass(frozen=True)
class KnownVuln:
    cve: str
    product: str  # lower-case substring matched against the service product
    ranges: tuple[tuple[str, str], ...]  # [min, max) pairs; "" means unbounded
    title: str
    vector: str
    cwe: tuple[str, ...]
    attack: tuple[str, ...]
    capability: str
    remediation: str
    references: tuple[str, ...]
    path_factor: float = 1.0
    note: str = ""

    def affects(self, version: str) -> bool:
        v = version_tuple(version)
        if not v:
            return False
        for lo, hi in self.ranges:
            if (not lo or v >= version_tuple(lo)) and (not hi or v < version_tuple(hi)):
                return True
        return False


VULNERABLE_VERSIONS: tuple[KnownVuln, ...] = (
    KnownVuln(
        cve="CVE-2024-6387",
        product="openssh",
        ranges=(("", "4.4p1"), ("8.5p1", "9.8p1")),
        title="OpenSSH signal handler race condition (regreSSHion)",
        vector="CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cwe=("CWE-364",),
        attack=("T1190", "T1210"),
        capability="code-execution",
        path_factor=0.5,
        remediation="Upgrade OpenSSH to 9.8p1 or later (or the distribution's patched package). "
        "Until then, LoginGraceTime 0 in sshd_config removes the race at the cost of easier connection exhaustion.",
        references=("https://nvd.nist.gov/vuln/detail/CVE-2024-6387", "https://www.openssh.com/txt/release-9.8"),
        note="Exploitation depends on winning a timing race and is slow and unreliable in practice.",
    ),
    KnownVuln(
        cve="CVE-2021-41773",
        product="apache httpd",
        ranges=(("2.4.49", "2.4.50"),),
        title="Apache HTTP Server 2.4.49 path traversal and file disclosure",
        vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        cwe=("CWE-22",),
        attack=("T1190", "T1083"),
        capability="file-read",
        remediation="Upgrade Apache HTTP Server to 2.4.51 or later and keep `Require all denied` on the filesystem root.",
        references=("https://nvd.nist.gov/vuln/detail/CVE-2021-41773", "https://httpd.apache.org/security/vulnerabilities_24.html"),
    ),
    KnownVuln(
        cve="CVE-2021-42013",
        product="apache httpd",
        ranges=(("2.4.49", "2.4.51"),),
        title="Apache HTTP Server 2.4.49/2.4.50 path traversal leading to remote code execution",
        vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cwe=("CWE-22",),
        attack=("T1190",),
        capability="code-execution",
        path_factor=0.6,
        remediation="Upgrade Apache HTTP Server to 2.4.51 or later. Disable mod_cgi where it is not needed.",
        references=("https://nvd.nist.gov/vuln/detail/CVE-2021-42013", "https://httpd.apache.org/security/vulnerabilities_24.html"),
        note="Code execution needs mod_cgi (or mod_cgid) enabled; without it the impact is file disclosure.",
    ),
    KnownVuln(
        cve="CVE-2011-2523",
        product="vsftpd",
        ranges=(("2.3.4", "2.3.5"),),
        title="vsftpd 2.3.4 backdoored release",
        vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        cwe=("CWE-506",),
        attack=("T1190", "T1195.002"),
        capability="code-execution",
        remediation="Remove this build immediately, rebuild the host from a trusted image and install vsftpd from a "
        "verified source. Treat the host as possibly compromised.",
        references=("https://nvd.nist.gov/vuln/detail/CVE-2011-2523",),
    ),
)


# ---------------------------------------------------------------- helpers
def _mk(rule_id, issue_key, host, svc, title, vector, description, remediation, *, cwe=(), attack=(),
        cves=(), refs=(), proof="", capability="none", path_factor=1.0, confidence="firm") -> Finding:
    res = cvss.score(vector)
    return Finding(
        rule_id=rule_id,
        issue_key=issue_key,
        title=title,
        host=host.ip,
        port=svc.port if svc else None,
        cvss_vector=res.vector,
        cvss_score=res.base_score,
        severity=res.severity if res.base_score > 0 else "Info",
        description=description,
        remediation=remediation,
        cwe=list(cwe),
        attack=list(attack),
        cves=list(cves),
        references=list(refs),
        proof=proof[:1500],
        capability=capability,
        path_factor=path_factor,
        confidence=confidence,
        sources=list(svc.sources if svc else host.sources),
    )


def _headers(svc: Service) -> dict[str, str] | None:
    if isinstance(svc.http.get("headers"), dict):
        return svc.http["headers"]
    out = svc.scripts.get("http-headers")
    if out:
        hdrs = {}
        for line in out.splitlines():
            if ":" in line:
                k, v = line.strip().split(":", 1)
                hdrs[k.strip().lower()] = v.strip()
        return hdrs
    return None


def _is_http(svc: Service) -> bool:
    return svc.name.startswith("http") or svc.name in ("https", "https-alt") or bool(svc.http.get("status"))


def _is_tls(svc: Service) -> bool:
    return svc.tunnel == "ssl" or svc.name in ("https", "https-alt", "ldaps", "imaps", "pop3s", "smtps") or "tls" in svc.http


# ---------------------------------------------------------------- rules
def rule_known_versions(host: Host, svc: Service) -> list[Finding]:
    out = []
    product = (svc.product or "").lower()
    if not product or not svc.version:
        return out
    for vuln in VULNERABLE_VERSIONS:
        if vuln.product in product and vuln.affects(svc.version):
            build = f"{svc.product} {svc.version} {svc.extrainfo}".strip()
            tentative = bool(BACKPORT_HINT.search(svc.extrainfo or "") or BACKPORT_HINT.search(svc.version))
            desc = (
                f"The service on port {svc.port} identifies itself as {build}, a version affected by {vuln.cve}. "
                + (vuln.note + " " if vuln.note else "")
                + (
                    "The build string names a distribution package, and distributions often backport fixes "
                    "without changing the upstream version, so confirm the installed package version with an "
                    "authenticated check before treating this as confirmed."
                    if tentative
                    else ""
                )
            ).strip()
            out.append(_mk(
                f"version-{vuln.cve.lower()}", vuln.cve.lower(), host, svc,
                f"{vuln.title} ({vuln.cve})", vuln.vector, desc, vuln.remediation,
                cwe=vuln.cwe, attack=vuln.attack, cves=(vuln.cve,), refs=vuln.references,
                proof=f"version string: {build}", capability=vuln.capability,
                path_factor=vuln.path_factor, confidence="tentative" if tentative else "firm",
            ))
    return out


def rule_cleartext(host: Host, svc: Service) -> list[Finding]:
    if svc.name == "telnet":
        return [_mk(
            "cleartext-telnet", "cleartext-telnet", host, svc, "Telnet exposes credentials in cleartext",
            "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
            "Telnet sends usernames, passwords and the whole session unencrypted. Anyone on the network path "
            "can capture administrator credentials.",
            "Disable Telnet and use SSH with key-based authentication.",
            cwe=("CWE-319",), attack=("T1040", "T1021"), proof=f"open service: {svc.label()}",
        )]
    if svc.name == "ftp" and svc.tunnel != "ssl":
        return [_mk(
            "cleartext-ftp", "cleartext-ftp", host, svc, "FTP transfers credentials and files in cleartext",
            "CVSS:3.1/AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
            "FTP authenticates and transfers data without encryption, so credentials and files can be read on the network path.",
            "Replace FTP with SFTP, or require explicit FTPS (AUTH TLS) for every session.",
            cwe=("CWE-319",), attack=("T1040",), proof=f"open service: {svc.label()}",
        )]
    return []


def rule_ftp_anonymous(host: Host, svc: Service) -> list[Finding]:
    out = svc.scripts.get("ftp-anon", "")
    if "anonymous ftp login allowed" not in out.lower():
        return []
    writable = "writeable" in out.lower() or re.search(r"\bd?rwxrwxrwx\b", out) is not None
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N" if writable else "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
    return [_mk(
        "ftp-anonymous", "ftp-anonymous", host, svc,
        "Anonymous FTP access" + (" with a writable directory" if writable else ""), vector,
        "The FTP server accepts the anonymous account. Anyone who can reach it can list and download files"
        + (" and upload new ones." if writable else "."),
        "Disable anonymous login (anonymous_enable=NO for vsftpd) unless a public download area is required, "
        "and never allow anonymous writes.",
        cwe=("CWE-284",), attack=("T1083", "T1078"), proof=out, capability="file-read",
    )]


def rule_smb(host: Host, svc: Service) -> list[Finding]:
    findings = []
    proto = svc.scripts.get("smb-protocols", "")
    if "smbv1" in proto.lower() or "nt lm 0.12" in proto.lower():
        findings.append(_mk(
            "smbv1-enabled", "smbv1-enabled", host, svc, "SMBv1 protocol enabled",
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L",
            "The host still negotiates SMBv1, the protocol version abused by EternalBlue-era worms. It offers no "
            "protection that later versions lack and Microsoft has deprecated it.",
            "Disable SMBv1 (Set-SmbServerConfiguration -EnableSMB1Protocol $false) after checking no legacy client needs it.",
            cwe=("CWE-693",), attack=("T1210",), proof=proto,
        ))
    sec = svc.scripts.get("smb2-security-mode", "") + "\n" + svc.scripts.get("smb-security-mode", "")
    if "not required" in sec.lower() or "message_signing: disabled" in sec.lower():
        findings.append(_mk(
            "smb-signing-not-required", "smb-signing-not-required", host, svc, "SMB message signing not required",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
            "The SMB server does not require signing, so an attacker who can capture an authentication attempt "
            "(for example through name-resolution poisoning) can relay it to this host and act as that user.",
            "Require SMB signing on servers and clients (Group Policy: 'Microsoft network server: Digitally sign "
            "communications (always)').",
            cwe=("CWE-347",), attack=("T1557.001",), proof=sec.strip(), capability="code-execution", path_factor=0.25,
        ))
    return findings


_DATASTORES = {"mysql", "postgresql", "ms-sql-s", "mongodb", "redis", "elasticsearch", "memcache", "oracle", "oracle-tns"}


def rule_datastores(host: Host, svc: Service) -> list[Finding]:
    out = []
    if svc.name in _DATASTORES:
        out.append(_mk(
            "datastore-exposed", "datastore-exposed", host, svc,
            f"Database service reachable from the tester's network ({svc.name})",
            "CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:L/I:N/A:N",
            "A database listener is reachable from the tester's position. Databases should only accept "
            "connections from the application tier that needs them.",
            "Restrict the listener with host firewall rules or network segmentation to the application servers only.",
            cwe=("CWE-284",), attack=("T1046",), proof=f"open service: {svc.label()}",
        ))
    info = svc.scripts.get("redis-info", "")
    if svc.name == "redis" and re.search(r"version", info, re.I) and "authentication required" not in info.lower():
        out.append(_mk(
            "redis-no-auth", "redis-no-auth", host, svc, "Redis accepts commands without authentication",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "The Redis server answered an INFO request without credentials. Anyone who can reach it can read and "
            "change every key, and Redis features such as CONFIG SET are a well-known route to code execution "
            "on the host.",
            "Enable authentication (requirepass or ACL users), bind Redis to localhost or the application network "
            "only, and rename or disable dangerous commands such as CONFIG.",
            cwe=("CWE-306",), attack=("T1190", "T1005"), proof=info, capability="data-access",
        ))
    mongo = svc.scripts.get("mongodb-databases", "")
    if svc.name == "mongodb" and "databases" in mongo.lower() and "unauthorized" not in mongo.lower():
        out.append(_mk(
            "mongodb-no-auth", "mongodb-no-auth", host, svc, "MongoDB lists databases without authentication",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "The MongoDB server returned its database list to an unauthenticated client.",
            "Enable access control (security.authorization: enabled) and bind to the application network only.",
            cwe=("CWE-306",), attack=("T1190", "T1005"), proof=mongo, capability="data-access",
        ))
    if svc.name == "docker" or "docker-version" in svc.scripts:
        out.append(_mk(
            "docker-api-exposed", "docker-api-exposed", host, svc, "Docker Engine API exposed without TLS",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
            "The Docker Engine API is listening on the network. Control of the API is equivalent to root on the host.",
            "Stop exposing the API on TCP, or require mutual TLS (--tlsverify) and firewall it to management hosts.",
            cwe=("CWE-306",), attack=("T1610", "T1190"), proof=svc.scripts.get("docker-version", svc.label()),
            capability="code-execution",
        ))
    return out


def rule_remote_admin(host: Host, svc: Service) -> list[Finding]:
    if svc.name in ("ms-wbt-server", "rdp", "vnc"):
        what = "RDP" if svc.name != "vnc" else "VNC"
        return [_mk(
            f"{what.lower()}-exposed", "remote-admin-exposed", host, svc, f"{what} remote administration exposed",
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
            f"{what} is reachable from the tester's network, which invites password spraying and exposes the host "
            "to any future pre-authentication vulnerability.",
            f"Put {what} behind a VPN or a jump host with multi-factor authentication, and enable Network Level "
            "Authentication for RDP.",
            cwe=("CWE-284",), attack=("T1021.001" if what == "RDP" else "T1021.005", "T1110.003"),
            proof=f"open service: {svc.label()}",
        )]
    return []


_SECURITY_HEADERS = {
    "content-security-policy": "Content-Security-Policy",
    "x-content-type-options": "X-Content-Type-Options",
    "x-frame-options": "X-Frame-Options",
}


def rule_http(host: Host, svc: Service) -> list[Finding]:
    if not _is_http(svc):
        return []
    out = []
    headers = _headers(svc)
    if headers is not None:
        missing = [label for key, label in _SECURITY_HEADERS.items() if key not in headers]
        if "X-Frame-Options" in missing and "frame-ancestors" in headers.get("content-security-policy", ""):
            missing.remove("X-Frame-Options")
        if _is_tls(svc) and "strict-transport-security" not in headers:
            missing.append("Strict-Transport-Security")
        if missing:
            out.append(_mk(
                "http-missing-security-headers", "http-missing-security-headers", host, svc,
                "HTTP security headers missing", "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
                "The web server does not send " + ", ".join(missing) + ". These headers are cheap defence in depth "
                "against cross-site scripting, clickjacking, MIME sniffing and protocol downgrade.",
                "Add the missing headers at the web server or reverse proxy, starting with a report-only CSP.",
                cwe=("CWE-693",), attack=("T1189",), proof="missing: " + ", ".join(missing),
            ))
        server = headers.get("server", "") or svc.scripts.get("http-server-header", "")
        if re.search(r"\d", server):
            out.append(_mk(
                "http-version-disclosure", "http-version-disclosure", host, svc,
                "Web server discloses its software version", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
                f"The Server header reads '{server}', which tells an attacker exactly which advisories to try.",
                "Hide the version (ServerTokens Prod for Apache, server_tokens off for nginx).",
                cwe=("CWE-200",), attack=("T1592.002",), proof=f"Server: {server}",
            ))
    title = svc.http.get("title", "") or svc.scripts.get("http-title", "")
    if svc.http.get("directory_listing") or re.search(r"Index of /|Directory listing for", title, re.I):
        out.append(_mk(
            "http-directory-listing", "http-directory-listing", host, svc, "Directory listing enabled",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
            "The web server lists directory contents, exposing file names, backups and other content never meant to be linked.",
            "Disable automatic indexes (Options -Indexes for Apache, autoindex off for nginx).",
            cwe=("CWE-548",), attack=("T1083",), proof=f"page title: {title}", capability="file-read",
        ))
    return out


def rule_tls(host: Host, svc: Service) -> list[Finding]:
    out = []
    tls = svc.http.get("tls") or {}
    cert = svc.scripts.get("ssl-cert", "")
    untrusted_reason = ""
    if tls and tls.get("verified") is False and tls.get("error"):
        untrusted_reason = tls["error"]
    elif cert:
        subj = re.search(r"Subject:\s*(.+)", cert)
        iss = re.search(r"Issuer:\s*(.+)", cert)
        if subj and iss and subj.group(1).strip() == iss.group(1).strip():
            untrusted_reason = "self-signed certificate (subject equals issuer)"
    if untrusted_reason:
        out.append(_mk(
            "tls-untrusted-certificate", "tls-untrusted-certificate", host, svc, "TLS certificate is not trusted",
            "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
            f"The certificate presented on port {svc.port} does not validate ({untrusted_reason}). Users learn to click "
            "through warnings, which makes interception attacks practical.",
            "Issue a certificate from a trusted (public or internal enterprise) CA and deploy that CA to clients.",
            cwe=("CWE-295",), attack=("T1557",), proof=untrusted_reason,
        ))
    version = tls.get("version", "")
    enum = svc.scripts.get("ssl-enum-ciphers", "")
    legacy = [v for v in ("SSLv3", "TLSv1.0", "TLSv1.1") if v in enum] or (
        [version] if version in ("SSLv3", "TLSv1", "TLSv1.1") else []
    )
    if legacy:
        out.append(_mk(
            "tls-legacy-protocol", "tls-legacy-protocol", host, svc, "Deprecated TLS/SSL protocol versions accepted",
            "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:N",
            "The service accepts " + ", ".join(legacy) + ", which RFC 8996 deprecated.",
            "Allow only TLS 1.2 and TLS 1.3.",
            cwe=("CWE-327",), attack=("T1557",), proof="accepted: " + ", ".join(legacy),
        ))
    return out


SERVICE_RULES: tuple[Callable[[Host, Service], list[Finding]], ...] = (
    rule_known_versions,
    rule_cleartext,
    rule_ftp_anonymous,
    rule_smb,
    rule_datastores,
    rule_remote_admin,
    rule_http,
    rule_tls,
)


def evaluate(hosts: list[Host]) -> list[Finding]:
    findings: list[Finding] = []
    for host in hosts:
        for svc in host.services.values():
            for rule in SERVICE_RULES:
                findings.extend(rule(host, svc))
    return findings


_CONFIDENCE_RANK = {"tentative": 0, "firm": 1, "confirmed": 2}


def merge(findings: list[Finding]) -> list[Finding]:
    """Correlate findings from all sources: one finding per issue, host and port."""
    merged: dict[tuple, Finding] = {}
    for f in findings:
        key = f.dedupe_key
        if key not in merged:
            merged[key] = f
            continue
        cur = merged[key]
        for attr in ("cwe", "attack", "cves", "references", "sources", "evidence"):
            vals = getattr(cur, attr)
            for v in getattr(f, attr):
                if v not in vals:
                    vals.append(v)
        if f.capability != "none" and cur.capability == "none":
            cur.capability, cur.path_factor = f.capability, f.path_factor
        if f.cvss_score > cur.cvss_score:
            cur.cvss_vector, cur.cvss_score, cur.severity = f.cvss_vector, f.cvss_score, f.severity
        if f.proof and f.proof not in cur.proof:
            cur.proof = (cur.proof + "\n" + f.proof).strip()[:3000]
        if _CONFIDENCE_RANK.get(f.confidence, 0) > _CONFIDENCE_RANK.get(cur.confidence, 0):
            cur.confidence = f.confidence  # an active check outranks a banner match
    ordered = sorted(
        merged.values(),
        key=lambda f: (-f.cvss_score, -SEVERITY_ORDER.get(f.severity, 0), f.host, f.port or 0, f.title),
    )
    for i, f in enumerate(ordered, 1):
        f.id = f"PW-{i:03d}"
    return ordered
