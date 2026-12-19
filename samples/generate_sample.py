"""Generate the synthetic lab engagement used by the demo, the tests and CI.

The client, hosts and data are fictional. Addresses come from the documentation
ranges (RFC 5737): 192.0.2.0/24 is the authorised lab, while 203.0.113.0/24 and
198.51.100.0/24 stand in for systems the scanners touched but nobody authorised.

Run from the repository root:  python samples/generate_sample.py
"""

from __future__ import annotations

import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from xml.sax.saxutils import quoteattr

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from pathwarden.scope import sign_bytes  # noqa: E402

DEMO_KEY = "pathwarden-demo-key-NOT-FOR-REAL-ENGAGEMENTS-0001"

SCOPE = """\
# Rules of engagement for the bundled demo. Fictional client, documentation IP ranges.
[engagement]
id = "PW-DEMO-2026-001"
client = "Harbor Diagnostics Lab (fictional)"
tester = "Kassim Galeb Mahamound"
authorised_by = "Lab owner (synthetic engagement)"
start = "2026-12-01T00:00:00Z"
end = "2027-03-31T23:59:59Z"

[targets]
include = ["192.0.2.0/24", "*.harbor.example"]
exclude = ["192.0.2.254"]           # the lab router belongs to the ISP
ports = "1-1024,3306,3389,5432,6379,8080,8443"

[rules]
allowed_activities = ["discovery", "service-detection", "http-checks"]
max_rate = 20
max_concurrency = 32

[[crown_jewels]]
host = "192.0.2.20"
label = "Patient results database"

[[crown_jewels]]
host = "192.0.2.30"
label = "Lab manager workstation"

[[segments]]
name = "dmz"
networks = ["192.0.2.0/28"]
exposed = true
can_reach = ["internal"]

[[segments]]
name = "internal"
networks = ["192.0.2.16/28"]
can_reach = ["internal", "legacy"]

[[segments]]
name = "legacy"
networks = ["192.0.2.32/28"]
can_reach = ["internal"]
"""

START = int(datetime(2026, 12, 10, 8, 0, tzinfo=UTC).timestamp())


def port(portid, name, product="", version="", extrainfo="", tunnel="", scripts=()):
    attrs = f'name={quoteattr(name)}'
    for key, val in (("product", product), ("version", version), ("extrainfo", extrainfo), ("tunnel", tunnel)):
        if val:
            attrs += f" {key}={quoteattr(val)}"
    body = "".join(f"<script id={quoteattr(sid)} output={quoteattr(out)}/>" for sid, out in scripts)
    return (
        f'<port protocol="tcp" portid="{portid}"><state state="open" reason="syn-ack"/>'
        f"<service {attrs} method=\"probed\" conf=\"10\"/>{body}</port>"
    )


def host(ip, name, ports, os_name="", hostscripts=()):
    hs = ""
    if hostscripts:
        hs = "<hostscript>" + "".join(f"<script id={quoteattr(s)} output={quoteattr(o)}/>" for s, o in hostscripts) + "</hostscript>"
    osx = f'<os><osmatch name={quoteattr(os_name)} accuracy="96"/></os>' if os_name else ""
    return (
        f'<host starttime="{START}" endtime="{START + 300}"><status state="up" reason="echo-reply"/>'
        f'<address addr="{ip}" addrtype="ipv4"/><hostnames><hostname name="{name}" type="PTR"/></hostnames>'
        f"<ports>{''.join(ports)}</ports>{osx}{hs}</host>"
    )


HEADERS_APACHE = (
    "\n  Date: Thu, 10 Dec 2026 08:01:12 GMT\n  Server: Apache/2.4.49 (Unix)\n  Last-Modified: Mon, 07 Dec 2026 10:00:00 GMT\n"
    "  Content-Type: text/html\n  Connection: close\n  \n  (Request type: HEAD)\n"
)
SMB_V1 = "\n  dialects: \n    NT LM 0.12 (SMBv1) [dangerous, but default]\n    2:0:2\n    2:1:0\n    3:0:0\n    3:1:1"
SMB_SIGNING = "\n  3:1:1: \n    Message signing enabled but not required"
FTP_ANON = (
    "Anonymous FTP login allowed (FTP code 230)\n"
    "drwxrwxrwx    2 0        0            4096 Dec 01 09:00 incoming [NSE: writeable]\n"
    "-rw-r--r--    1 0        0           18233 Nov 30 17:44 results-export-template.csv"
)
REDIS_INFO = "\n  Version: 7.0.15\n  Operating System: Linux 5.15.0-91-generic x86_64\n  Architecture: 64 bits\n  Process ID: 811\n  Used CPU (sys): 2.31\n  Connected clients: 3\n  Role: master"
SSL_CERT = (
    "Subject: commonName=web01.harbor.example/organizationName=Harbor Diagnostics\n"
    "Issuer: commonName=web01.harbor.example/organizationName=Harbor Diagnostics\n"
    "Public Key type: rsa\nPublic Key bits: 2048\nNot valid before: 2025-01-01T00:00:00\nNot valid after:  2027-01-01T00:00:00"
)
SSL_ENUM = "\n  TLSv1.0: \n    ciphers: \n      TLS_RSA_WITH_AES_128_CBC_SHA (rsa 2048) - A\n  TLSv1.2: \n    ciphers: \n      TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (secp256r1) - A\n  least strength: A"


def nmap_xml() -> str:
    hosts = [
        host("192.0.2.10", "web01.harbor.example", [
            port(22, "ssh", "OpenSSH", "8.9p1 Ubuntu 3ubuntu0.1", "Ubuntu Linux; protocol 2.0"),
            port(80, "http", "Apache httpd", "2.4.49", "(Unix)", scripts=[("http-headers", HEADERS_APACHE), ("http-title", "Harbor Diagnostics - Results portal"), ("http-server-header", "Apache/2.4.49 (Unix)")]),
            port(443, "http", "Apache httpd", "2.4.49", "(Unix)", tunnel="ssl", scripts=[("ssl-cert", SSL_CERT), ("ssl-enum-ciphers", SSL_ENUM), ("http-headers", HEADERS_APACHE)]),
        ], "Linux 5.15"),
        host("192.0.2.11", "files01.harbor.example", [
            port(21, "ftp", "vsftpd", "2.3.4", scripts=[("ftp-anon", FTP_ANON)]),
            port(139, "netbios-ssn", "Samba smbd", "4.6.2"),
            port(445, "microsoft-ds", "Samba smbd", "4.6.2"),
        ], "Linux 4.15", hostscripts=[("smb-protocols", SMB_V1), ("smb2-security-mode", SMB_SIGNING)]),
        host("192.0.2.20", "db01.harbor.example", [
            port(22, "ssh", "OpenSSH", "9.8p1", "protocol 2.0"),
            port(3306, "mysql", "MySQL", "5.7.44"),
            port(6379, "redis", "Redis key-value store", "7.0.15", scripts=[("redis-info", REDIS_INFO)]),
        ], "Linux 5.15"),
        host("192.0.2.30", "ws01.harbor.example", [
            port(135, "msrpc", "Microsoft Windows RPC"),
            port(445, "microsoft-ds"),
            port(3389, "ms-wbt-server", "Microsoft Terminal Services"),
        ], "Microsoft Windows 10 22H2", hostscripts=[("smb2-security-mode", SMB_SIGNING)]),
        host("192.0.2.40", "legacy-ctl.harbor.example", [
            port(23, "telnet", "BusyBox telnetd"),
        ], "Linux 2.6.32"),
        # Not authorised: the scanner was given a /24 too many. Pathwarden must drop it on import.
        host("203.0.113.50", "portal.vendor.example", [
            port(443, "https", "nginx", "1.24.0", tunnel="ssl"),
        ]),
    ]
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        f'<nmaprun scanner="nmap" args="nmap -sV -sC -oX lab-nmap.xml 192.0.2.0/24 203.0.113.0/24" start="{START}" version="7.94" xmloutputversion="1.05">\n'
        + "\n".join(hosts)
        + f'\n<runstats><finished time="{START + 900}" elapsed="900" exit="success"/></runstats>\n</nmaprun>\n'
    )


def nessus_item(port_, svc, sev, plugin, name, vector, synopsis, solution, output, cwe=None):
    cwe_xml = f"<cwe>{cwe}</cwe>" if cwe else ""
    vec = f"<cvss3_vector>{vector}</cvss3_vector>" if vector else ""
    return (
        f'<ReportItem port="{port_}" svc_name="{svc}" protocol="tcp" severity="{sev}" pluginID="{plugin}" pluginName={quoteattr(name)} pluginFamily="General">'
        f"<synopsis>{synopsis}</synopsis><description>{synopsis}</description><solution>{solution}</solution>"
        f"{vec}{cwe_xml}<plugin_output>{output}</plugin_output></ReportItem>"
    )


def nessus_host(ip, fqdn, os_name, items):
    return (
        f'<ReportHost name="{ip}"><HostProperties><tag name="host-ip">{ip}</tag><tag name="host-fqdn">{fqdn}</tag>'
        f'<tag name="operating-system">{os_name}</tag><tag name="HOST_START">Thu Dec 10 09:12:01 2026</tag>'
        f"</HostProperties>{''.join(items)}</ReportHost>"
    )


def nessus_xml() -> str:
    hosts = [
        nessus_host("192.0.2.30", "ws01.harbor.example", "Microsoft Windows 10 Pro", [
            nessus_item(445, "cifs", 2, 57608, "SMB Signing not required",
                        "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N",
                        "Signing is not required on the remote SMB server.",
                        "Enforce message signing in the host's configuration.", "", cwe=None),
            nessus_item(0, "general", 0, 19506, "Nessus Scan Information", "", "Information about this scan.", "n/a", "Scan type : Normal"),
        ]),
        nessus_host("192.0.2.10", "web01.harbor.example", "Linux Kernel 5.15", [
            nessus_item(443, "www", 2, 51192, "SSL Certificate Cannot Be Trusted",
                        "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                        "The SSL certificate for this service cannot be trusted.",
                        "Purchase or generate a proper SSL certificate for this service.",
                        "The certificate chain ends in an unrecognized self-signed certificate.", cwe="295"),
        ]),
        nessus_host("198.51.100.7", "backup.othercompany.example", "Linux", [
            nessus_item(22, "ssh", 1, 70658, "SSH Server CBC Mode Ciphers Enabled",
                        "CVSS:3.0/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N",
                        "The SSH server is configured to use CBC mode.", "Disable CBC mode ciphers.", "aes128-cbc"),
        ]),
    ]
    return (
        '<?xml version="1.0" ?>\n<NessusClientData_v2><Policy><policyName>Lab basic network scan</policyName></Policy>'
        '<Report name="Harbor lab">' + "".join(hosts) + "</Report></NessusClientData_v2>\n"
    )


def nuclei_jsonl() -> str:
    def rec(**kw):
        return json.dumps(kw, separators=(",", ":"))

    lines = [
        rec(**{
            "template-id": "CVE-2021-41773",
            "info": {
                "name": "Apache 2.4.49 - Path Traversal",
                "severity": "high",
                "description": "A path traversal flaw in Apache HTTP Server 2.4.49 lets an attacker map URLs to files outside the document root.",
                "reference": ["https://nvd.nist.gov/vuln/detail/CVE-2021-41773"],
                "classification": {"cvss-metrics": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "cvss-score": 7.5,
                                   "cve-id": ["CVE-2021-41773"], "cwe-id": ["CWE-22"]},
                "remediation": "Upgrade to Apache HTTP Server 2.4.51 or later.",
            },
            "type": "http", "host": "http://192.0.2.10", "port": "80", "ip": "192.0.2.10",
            "matched-at": "http://192.0.2.10/icons/.%2e/%2e%2e/%2e%2e/%2e%2e/etc/hosts",
            "extracted-results": ["127.0.0.1 localhost"], "timestamp": "2026-12-10T10:04:11.512Z",
        }),
        rec(**{
            "template-id": "apache-detect",
            "info": {"name": "Apache Detection", "severity": "info"},
            "type": "http", "host": "http://192.0.2.10", "port": "80", "ip": "192.0.2.10",
            "matched-at": "http://192.0.2.10", "timestamp": "2026-12-10T10:04:09.001Z",
        }),
        rec(**{
            "template-id": "exposed-git-config",
            "info": {"name": "Git Config Exposure", "severity": "medium",
                     "description": "The .git/config file is publicly readable.",
                     "classification": {"cwe-id": ["CWE-538"]}},
            "type": "http", "host": "https://portal.vendor.example", "port": "443", "ip": "203.0.113.50",
            "matched-at": "https://portal.vendor.example/.git/config", "timestamp": "2026-12-10T10:05:00.000Z",
        }),
    ]
    return "\n".join(lines) + "\n"


def main(out: Path = HERE) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / "demo.key").write_text(DEMO_KEY + "\n", encoding="utf-8")
    scope_bytes = SCOPE.encode()
    (out / "scope.toml").write_bytes(scope_bytes)
    sig = sign_bytes(scope_bytes, DEMO_KEY.encode(), "Lab owner (synthetic engagement)")
    sig["signed_at"] = "2026-11-30T12:00:00+00:00"
    (out / "scope.toml.sig").write_text(json.dumps(sig, indent=2) + "\n", encoding="utf-8")
    (out / "lab-nmap.xml").write_text(nmap_xml(), encoding="utf-8")
    (out / "lab-nessus.nessus").write_text(nessus_xml(), encoding="utf-8")
    (out / "lab-nuclei.jsonl").write_text(nuclei_jsonl(), encoding="utf-8")
    print(f"wrote demo engagement files to {out}")


if __name__ == "__main__":
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else HERE)
