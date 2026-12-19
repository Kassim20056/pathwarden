import pytest

from pathwarden import ingest
from pathwarden.ingest import ImportError_, nessus, nmap, nuclei
from tests.conftest import SAMPLES


def test_detects_formats():
    assert ingest.detect(SAMPLES / "lab-nmap.xml") == "nmap"
    assert ingest.detect(SAMPLES / "lab-nessus.nessus") == "nessus"
    assert ingest.detect(SAMPLES / "lab-nuclei.jsonl") == "nuclei"


def test_nmap_sample():
    res = nmap.parse((SAMPLES / "lab-nmap.xml").read_bytes())
    ips = [h.ip for h in res.hosts]
    assert ips == ["192.0.2.10", "192.0.2.11", "192.0.2.20", "192.0.2.30", "192.0.2.40", "203.0.113.50"]
    web = res.hosts[0]
    assert web.hostnames == ["web01.harbor.example"]
    assert web.services["80/tcp"].product == "Apache httpd"
    assert web.services["443/tcp"].tunnel == "ssl"
    files = res.hosts[1]
    assert "smb-protocols" in files.services["445/tcp"].scripts  # host script attached to SMB port
    assert res.started.year == 2026 and "nmap -sV" in res.command


def test_nessus_sample():
    res = nessus.parse((SAMPLES / "lab-nessus.nessus").read_bytes())
    keys = {(f.host, f.issue_key) for f in res.findings}
    assert ("192.0.2.30", "smb-signing-not-required") in keys
    assert ("192.0.2.10", "tls-untrusted-certificate") in keys
    assert all(f.rule_id != "nessus-19506" for f in res.findings)  # informational plugins skipped
    smb = next(f for f in res.findings if f.issue_key == "smb-signing-not-required")
    assert smb.cvss_score == 5.3 and smb.port == 445


@pytest.mark.parametrize("payload", [
    b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x SYSTEM "file:///etc/passwd">]><nmaprun>&x;</nmaprun>',
    b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;">]><nmaprun>&b;</nmaprun>',
])
def test_refuses_entity_declarations(payload):
    with pytest.raises(ImportError_, match="entity"):
        nmap.parse(payload)


def test_malformed_xml():
    with pytest.raises(ImportError_):
        nmap.parse(b"<nmaprun><host>")


def test_down_hosts_and_closed_ports_ignored():
    xml = b"""<nmaprun start="1"><host><status state="down"/><address addr="192.0.2.1" addrtype="ipv4"/></host>
    <host><status state="up"/><address addr="192.0.2.2" addrtype="ipv4"/><ports>
    <port protocol="tcp" portid="22"><state state="closed"/></port>
    <port protocol="tcp" portid="80"><state state="open"/><service name="http"/></port></ports></host></nmaprun>"""
    res = nmap.parse(xml)
    assert [h.ip for h in res.hosts] == ["192.0.2.2"]
    assert list(res.hosts[0].services) == ["80/tcp"]


def test_nuclei_sample():
    res = nuclei.parse((SAMPLES / "lab-nuclei.jsonl").read_bytes())
    assert {h.ip for h in res.hosts} == {"192.0.2.10", "203.0.113.50"}
    assert [f.issue_key for f in res.findings] == ["cve-2021-41773", "nuclei-exposed-git-config"]  # info skipped
    cve = res.findings[0]
    assert cve.port == 80 and cve.confidence == "confirmed" and cve.cvss_score == 7.5 and cve.cwe == ["CWE-22"]
    git = res.findings[1]
    assert git.port == 443 and git.severity == "Medium"


def test_nuclei_tolerates_bad_lines():
    data = b'not json\n{"template-id":"x","info":{"severity":"low"},"matched-at":"http://192.0.2.5:8080/a"}\n'
    res = nuclei.parse(data)
    assert res.findings[0].port == 8080 and res.findings[0].host == "192.0.2.5"
    assert any("not JSON" in w for w in res.warnings)
