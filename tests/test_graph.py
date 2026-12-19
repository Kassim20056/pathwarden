import math

from pathwarden import graph
from pathwarden.models import Finding, Host, Service
from pathwarden.scope import parse_scope
from tests.conftest import scope_text


def _f(fid, host, port, capability, vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", factor=1.0, conf="firm"):
    from pathwarden import cvss

    r = cvss.score(vector)
    return Finding(rule_id=fid, issue_key=fid, title=fid, host=host, port=port, cvss_vector=r.vector,
                   cvss_score=r.base_score, severity=r.severity, description="", remediation="",
                   capability=capability, path_factor=factor, confidence=conf, id=fid)


def _hosts(*specs):
    hosts = []
    for ip, ports in specs:
        h = Host(ip=ip)
        for p in ports:
            h.add_service(Service(p, name="svc"))
        hosts.append(h)
    return hosts


def test_edge_probability_uses_exploitability_and_modifiers():
    easy = _f("a", "192.0.2.1", 80, "code-execution", conf="confirmed")
    assert graph.edge_probability(easy) == 1.0
    hard = _f("b", "192.0.2.1", 80, "code-execution", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", 0.5, "tentative")
    assert math.isclose(graph.edge_probability(hard), 0.44 / 0.77 * 0.5 * 0.6, rel_tol=1e-3)


def test_flat_network_best_path_and_fix():
    hosts = _hosts(("192.0.2.1", [80]), ("192.0.2.2", [6379]))
    findings = [_f("RCE", "192.0.2.1", 80, "code-execution"), _f("NOAUTH", "192.0.2.2", 6379, "data-access")]
    g = graph.build(hosts, findings, None)
    best = g.best_path("data:192.0.2.2")
    assert best.findings == ["NOAUTH"]  # flat network: the direct route wins
    assert g.minimal_fix_set()[0]["finding"] in ("NOAUTH", "RCE")


def test_segmentation_forces_a_pivot():
    extra = """
[[crown_jewels]]
host = "192.0.2.20"
label = "DB"
[[segments]]
name = "dmz"
networks = ["192.0.2.0/28"]
exposed = true
can_reach = ["internal"]
[[segments]]
name = "internal"
networks = ["192.0.2.16/28"]
"""
    scope = parse_scope(scope_text(extra=extra).encode())
    hosts = _hosts(("192.0.2.10", [80]), ("192.0.2.20", [6379]))
    findings = [_f("RCE", "192.0.2.10", 80, "code-execution", factor=0.5), _f("NOAUTH", "192.0.2.20", 6379, "data-access")]
    g = graph.build(hosts, findings, scope)
    assert ("attacker", "svc:192.0.2.20:6379") not in {(e.src, e.dst) for e in g.edges}
    best = g.best_path("data:192.0.2.20")
    assert best.findings == ["RCE", "NOAUTH"]
    assert math.isclose(best.probability, 0.5 * 0.9 * 0.9, rel_tol=1e-6)
    chokes = {c["finding"]: c for c in g.chokepoints()}
    assert chokes["RCE"]["targets_cut_off"] == ["data:192.0.2.20"]
    assert chokes["NOAUTH"]["targets_cut_off"] == ["data:192.0.2.20"]
    assert len(g.minimal_fix_set()) == 1


def test_info_findings_create_no_edges():
    hosts = _hosts(("192.0.2.1", [80]))
    g = graph.build(hosts, [_f("HDR", "192.0.2.1", 80, "none")], None)
    assert g.finding_ids() == []
    assert g.best_path("data:192.0.2.1") is None


def test_demo_attack_paths(demo_ws):
    a = demo_ws.state["analysis"]
    by_id = {f["id"]: f for f in a["findings"]}
    db = a["targets"]["data:192.0.2.20"]
    best = db["paths"][0]
    titles = [by_id[f]["title"] for f in best["findings"]]
    assert "vsftpd" in titles[0] and "Redis" in titles[1]
    assert abs(db["best_probability"] - 0.81) < 0.01
    fix = [by_id[s["finding"]]["issue_key"] for s in a["fix_plan"]]
    assert fix == ["redis-no-auth", "smb-signing-not-required"]
    assert by_id[a["fix_plan"][1]["finding"]]["host"] == "192.0.2.30"
    # no path through the redis exposure skips the redis finding
    assert all(any(by_id[f]["issue_key"] == "redis-no-auth" for f in p["findings"]) for p in db["paths"])


def test_mermaid_and_dot_render(demo_ws):
    assert demo_ws.state["analysis"]["mermaid"].startswith("flowchart LR")
    dot = (demo_ws.root / "attack-graph.dot").read_text()
    assert dot.startswith("digraph") and "data:192.0.2.20" in dot
