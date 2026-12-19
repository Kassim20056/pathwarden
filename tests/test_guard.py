from datetime import timedelta

import pytest

from pathwarden.guard import ScopeGuard, ScopeViolation


def _guard(scope, log, resolver=None, clock=None):
    return ScopeGuard(scope, log, resolver=resolver or (lambda n: []), clock=clock)


def test_ip_decisions_and_audit(make_scope, memlog):
    g = _guard(make_scope(exclude=("192.0.2.9",)), memlog)
    assert g.check("192.0.2.5", "discovery").allowed
    assert not g.check("192.0.2.9", "discovery").allowed
    assert not g.check("8.8.8.8", "discovery").allowed
    assert g.refusals == 2
    decisions = [r for r in memlog.records if r["event"] == "scope.decision"]
    assert [d["data"]["allowed"] for d in decisions] == [True, False, False]


def test_hostname_pinned_to_in_scope_addresses(make_scope, memlog):
    g = _guard(make_scope(include=("192.0.2.0/24", "*.lab.example")), memlog,
               resolver=lambda n: ["192.0.2.10", "192.0.2.11"])
    d = g.check("web.lab.example", "discovery")
    assert d.allowed and d.addresses == ["192.0.2.10", "192.0.2.11"]


def test_hostname_resolving_outside_scope_is_refused(make_scope, memlog):
    # one in-scope answer plus one outside (e.g. a rebinding or a mistaken record)
    g = _guard(make_scope(include=("192.0.2.0/24", "*.lab.example")), memlog,
               resolver=lambda n: ["192.0.2.10", "203.0.113.5"])
    d = g.check("web.lab.example", "discovery")
    assert not d.allowed and "203.0.113.5" in d.reason and d.addresses == []


def test_domain_outside_scope_never_resolved(make_scope, memlog):
    calls = []
    g = _guard(make_scope(include=("192.0.2.0/24",)), memlog, resolver=lambda n: calls.append(n) or ["192.0.2.1"])
    assert not g.check("example.com", "discovery").allowed
    assert calls == []


def test_window_port_activity_and_cidr_rules(make_scope, memlog):
    scope = make_scope(ports="22,80", activities=["discovery"])
    g = _guard(scope, memlog, clock=lambda: scope.end + timedelta(minutes=1))
    assert "window" in g.check("192.0.2.5", "discovery").reason
    assert g.check("192.0.2.5", "import", live=False).allowed  # offline import ignores the clock
    g = _guard(scope, memlog)
    assert "port 443" in g.check("192.0.2.5", "discovery", port=443).reason
    assert "not authorised" in g.check("192.0.2.5", "http-checks").reason
    assert "networks" in g.check("192.0.2.0/28", "discovery").reason


def test_require_raises(make_scope, memlog):
    with pytest.raises(ScopeViolation):
        _guard(make_scope(), memlog).require("198.51.100.1", "discovery")


def test_expand_skips_excluded(make_scope, memlog):
    g = _guard(make_scope(include=("192.0.2.0/29",), exclude=("192.0.2.3",)), memlog)
    assert g.expand("192.0.2.0/29") == ["192.0.2.1", "192.0.2.2", "192.0.2.4", "192.0.2.5", "192.0.2.6"]
