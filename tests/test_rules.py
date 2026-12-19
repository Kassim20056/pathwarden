import pytest

from pathwarden import rules
from pathwarden.models import Finding, Host, Service


def _eval(svc: Service) -> list[Finding]:
    h = Host(ip="192.0.2.1")
    h.add_service(svc)
    return rules.evaluate([h])


@pytest.mark.parametrize("version,hit", [("8.5p1", True), ("9.7p1", True), ("9.8p1", False), ("8.4p1", False),
                                         ("4.3p2", True), ("9.9p1", False)])
def test_regresshion_range(version, hit):
    found = [f for f in _eval(Service(22, name="ssh", product="OpenSSH", version=version)) if "CVE-2024-6387" in f.cves]
    assert bool(found) is hit


def test_distribution_builds_are_tentative():
    f = _eval(Service(22, name="ssh", product="OpenSSH", version="8.9p1 Ubuntu 3ubuntu0.10"))[0]
    assert f.confidence == "tentative" and "backport" in f.description
    f = _eval(Service(22, name="ssh", product="OpenSSH", version="9.1p1"))[0]
    assert f.confidence == "firm"


def test_apache_versions():
    ids = lambda v: {c for f in _eval(Service(80, name="http", product="Apache httpd", version=v)) for c in f.cves}
    assert ids("2.4.49") == {"CVE-2021-41773", "CVE-2021-42013"}
    assert ids("2.4.50") == {"CVE-2021-42013"}
    assert ids("2.4.51") == set()


def test_redis_without_auth_is_critical_data_access():
    fs = _eval(Service(6379, name="redis", scripts={"redis-info": "Version: 7.0.15\nRole: master"}))
    redis = next(f for f in fs if f.issue_key == "redis-no-auth")
    assert redis.severity == "Critical" and redis.capability == "data-access"
    fs = _eval(Service(6379, name="redis", scripts={"redis-info": "ERR: Authentication required"}))
    assert not any(f.issue_key == "redis-no-auth" for f in fs)


def test_http_headers_and_frame_ancestors():
    svc = Service(443, name="https", tunnel="ssl", http={"status": 200, "headers": {
        "server": "nginx", "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
        "x-content-type-options": "nosniff"}})
    fs = _eval(svc)
    hdr = next(f for f in fs if f.issue_key == "http-missing-security-headers")
    assert "Strict-Transport-Security" in hdr.proof and "X-Frame-Options" not in hdr.proof
    assert not any(f.issue_key == "http-version-disclosure" for f in fs)  # "nginx" without a version


def test_directory_listing_and_version_disclosure():
    svc = Service(8000, name="http", http={"status": 200, "headers": {"server": "SimpleHTTP/0.6 Python/3.12.1"},
                                           "title": "Directory listing for /", "directory_listing": True})
    keys = {f.issue_key for f in _eval(svc)}
    assert {"http-directory-listing", "http-version-disclosure", "http-missing-security-headers"} <= keys


def test_smb_rules():
    svc = Service(445, name="microsoft-ds", scripts={
        "smb-protocols": "dialects:\n  NT LM 0.12 (SMBv1) [dangerous, but default]",
        "smb2-security-mode": "3:1:1:\n  Message signing enabled but not required"})
    keys = {f.issue_key for f in _eval(svc)}
    assert keys == {"smbv1-enabled", "smb-signing-not-required"}


def test_merge_correlates_tools_and_numbers_findings():
    a = rules.evaluate([_host_with(Service(445, name="microsoft-ds", sources=["nmap:E-0001"],
                                          scripts={"smb2-security-mode": "signing enabled but not required"}))])
    a[0].sources = ["nmap:E-0001"]
    nessus = Finding(rule_id="nessus-57608", issue_key="smb-signing-not-required", title="SMB Signing not required",
                     host="192.0.2.1", port=445, cvss_vector=a[0].cvss_vector, cvss_score=5.3, severity="Medium",
                     description="", remediation="", sources=["nessus:E-0002"], cves=[], evidence=["E-0002"])
    merged = rules.merge(a + [nessus])
    assert len(merged) == 1
    m = merged[0]
    assert m.id == "PW-001" and m.capability == "code-execution"
    assert set(m.sources) == {"nmap:E-0001", "nessus:E-0002"}


def _host_with(svc):
    h = Host(ip="192.0.2.1")
    h.add_service(svc)
    return h


def test_tls_alert_banner_triggers_tls_retry():
    from pathwarden.recon import _looks_like_tls

    assert _looks_like_tls("\x15\x03\x03\x00\x02\x02\x46")
    assert _looks_like_tls("HTTP/1.1 400 Bad Request ... The plain HTTP request was sent to HTTPS port")
    assert _looks_like_tls("\x00\x01\x02\x03\x04\x05garbage")
    assert not _looks_like_tls("SSH-2.0-OpenSSH_9.6p1")
    assert not _looks_like_tls("220 (vsFTPd 2.3.4)")
