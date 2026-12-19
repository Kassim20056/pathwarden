import json
import os

import pytest

from pathwarden import audit, diff, report
from pathwarden.scope import ScopeError
from pathwarden.workspace import Workspace
from tests.conftest import SAMPLES


def test_out_of_scope_data_is_dropped(demo_ws):
    ips = {h["ip"] for h in demo_ws.state["hosts"]}
    assert ips == {"192.0.2.10", "192.0.2.11", "192.0.2.20", "192.0.2.30", "192.0.2.40"}
    dropped = [d["host"] for d in demo_ws.state["out_of_scope"]]
    assert sorted(dropped) == ["198.51.100.7", "203.0.113.50", "203.0.113.50"]  # nmap + nuclei both strayed
    assert not any(f["host"] == "198.51.100.7" for f in demo_ws.state["analysis"]["findings"])


def test_findings_are_correlated_across_tools(demo_ws):
    findings = demo_ws.state["analysis"]["findings"]
    smb_ws01 = [f for f in findings if f["issue_key"] == "smb-signing-not-required" and f["host"] == "192.0.2.30"]
    assert len(smb_ws01) == 1
    assert {s.split(":")[0] for s in smb_ws01[0]["sources"]} == {"nmap", "nessus"}
    assert smb_ws01[0]["evidence"] == ["E-0001", "E-0002"]
    assert [f["id"] for f in findings] == [f"PW-{i:03d}" for i in range(1, len(findings) + 1)]
    scores = [f["cvss_score"] for f in findings]
    assert scores == sorted(scores, reverse=True)


def test_every_finding_cites_evidence(demo_ws):
    for f in demo_ws.state["analysis"]["findings"]:
        assert f["evidence"], f["title"]
        assert f["cwe"], f["title"]


def test_reimport_is_idempotent_for_evidence(demo_ws):
    before = len(demo_ws.evidence.items)
    demo_ws.import_file(SAMPLES / "lab-nmap.xml")
    assert len(demo_ws.evidence.items) == before


def test_reports_written_and_audit_intact(demo_ws):
    files = report.write_reports(demo_ws)
    names = {p.suffix for p in files}
    assert names == {".md", ".html", ".json", ".csv"}
    layer = json.loads(next(p for p in files if p.name.endswith("attack-layer.json")).read_text())
    techniques = {t["techniqueID"]: t for t in layer["techniques"]}
    assert techniques["T1190"]["score"] == 9.8 and "T1557.001" in techniques
    md = next(p for p in files if p.suffix == ".md").read_text()
    assert "```mermaid" in md and "Fix-first plan" in md and "Appendix B" in md
    assert "Audit log: verified" in md
    html = next(p for p in files if p.suffix == ".html").read_text()
    assert html.startswith("<!DOCTYPE html>") and '<pre class="mermaid">' in html and "<table>" in html
    assert "<script>" not in md
    data = json.loads(next(p for p in files if p.suffix == ".json").read_text())
    assert data["findings"] and data["fix_plan"]
    ok, n, _ = audit.verify(demo_ws.root / "audit.jsonl")
    assert ok and n >= 10


def test_html_escapes_untrusted_text(demo_ws):
    demo_ws.state["analysis"]["findings"][0]["title"] = "<img src=x onerror=alert(1)>"
    html = report.markdown_to_html(report.build_markdown(demo_ws), "t")
    assert "<img src=x" not in html and "&lt;img src=x" in html
    assert report._inline("[x](javascript:alert(1))") == "[x](javascript:alert(1))"
    assert report._inline("[x](https://example.org/a)") == '<a href="https://example.org/a">x</a>'


def test_scope_tampering_after_init_stops_work(demo_ws):
    key = (SAMPLES / "demo.key").read_bytes().strip()
    scope_file = demo_ws.root / "scope.toml"
    scope_file.write_text(scope_file.read_text().replace("192.0.2.0/24", "0.0.0.0/0"))
    with pytest.raises(ScopeError):
        Workspace.open(demo_ws.root, key)


def test_evidence_tampering_detected(demo_ws):
    item = demo_ws.evidence.items[0]
    path = demo_ws.evidence.root / item["file"]
    os.chmod(path, 0o644)
    path.write_bytes(path.read_bytes() + b"<!-- edited -->")
    problems = demo_ws.evidence.verify()
    assert problems and item["id"] in problems[0]


def test_init_refuses_unsigned_scope(tmp_path):
    scope = tmp_path / "scope.toml"
    scope.write_text((SAMPLES / "scope.toml").read_text())
    with pytest.raises(ScopeError, match="not signed"):
        Workspace.init(tmp_path / "ws", scope, b"0123456789abcdef0123")
    assert not (tmp_path / "ws").exists()


def test_retest_diff(demo_ws, tmp_path):
    before = demo_ws.state["analysis"]["findings"]
    after = [f for f in before if f["issue_key"] != "redis-no-auth"]
    after.append(dict(before[-1], issue_key="new-issue", title="New thing"))
    res = diff.compare(before, after)
    assert [f["issue_key"] for f in res["fixed"]] == ["redis-no-auth"]
    assert [f["title"] for f in res["new"]] == ["New thing"]
    assert "FIXED (1)" in diff.render(res)


def test_active_check_confirms_banner_finding(demo_ws):
    f = next(f for f in demo_ws.state["analysis"]["findings"]
             if f["issue_key"] == "cve-2021-41773" and f["port"] == 80)
    assert f["confidence"] == "confirmed"
    assert {s.split(":")[0] for s in f["sources"]} == {"nmap", "nuclei"}
    assert "etc/hosts" in f["proof"]
    tls = next(f for f in demo_ws.state["analysis"]["findings"]
               if f["issue_key"] == "cve-2021-41773" and f["port"] == 443)
    assert tls["confidence"] == "firm"  # nuclei did not test 443, so it stays a version match
