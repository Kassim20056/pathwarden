import json

import pytest

from pathwarden.scope import ScopeError, load_signed, parse_scope, sign_file
from tests.conftest import KEY, scope_text


def test_parses_networks_domains_and_ports(make_scope):
    s = make_scope(include=("192.0.2.0/24", "*.lab.example", "app.example"), exclude=("192.0.2.7",), ports="22,80-81")
    assert s.ip_in_scope("192.0.2.5")[0]
    assert not s.ip_in_scope("192.0.2.7")[0]
    assert not s.ip_in_scope("198.51.100.1")[0]
    assert s.domain_in_scope("a.lab.example")[0]
    assert not s.domain_in_scope("lab.example")[0]  # wildcard needs a label
    assert not s.domain_in_scope("evil-lab.example")[0]
    assert s.domain_in_scope("APP.example.")[0]
    assert s.ports == frozenset({22, 80, 81})


def test_refuses_overly_broad_networks():
    with pytest.raises(ScopeError, match="broader"):
        parse_scope(scope_text(include=("10.0.0.0/8",)).encode())
    s = parse_scope(scope_text(include=("10.0.0.0/8",), extra="").replace("[targets]", "[targets]\nallow_broad = true").encode())
    assert s.ip_in_scope("10.1.2.3")[0]


def test_requires_timezone_and_order():
    with pytest.raises(ScopeError, match="time zone"):
        parse_scope(scope_text().replace("+00:00", "").encode())
    text = scope_text()
    start = text.split('start = "')[1].split('"')[0]
    end = text.split('end = "')[1].split('"')[0]
    with pytest.raises(ScopeError, match="after"):
        parse_scope(text.replace(start, "TMP").replace(end, start).replace("TMP", end).encode())


def test_crown_jewel_must_be_in_scope():
    extra = '[[crown_jewels]]\nhost = "198.51.100.9"\nlabel = "x"\n'
    with pytest.raises(ScopeError, match="crown jewel"):
        parse_scope(scope_text(extra=extra).encode())


def test_unknown_activity_rejected():
    with pytest.raises(ScopeError, match="unknown activities"):
        parse_scope(scope_text(activities=["exploitation"]).encode())


def test_sign_and_verify_roundtrip(signed_scope):
    path = signed_scope()
    scope, sig = load_signed(path, KEY)
    assert sig["algorithm"] == "HMAC-SHA256"
    assert sig["scope_sha256"] == scope.sha256


def test_any_edit_breaks_signature(signed_scope):
    path = signed_scope()
    path.write_text(path.read_text().replace("192.0.2.0/24", "192.0.2.0/23"))
    with pytest.raises(ScopeError, match="does not match"):
        load_signed(path, KEY)


def test_wrong_key_and_missing_signature(signed_scope, tmp_path):
    path = signed_scope()
    with pytest.raises(ScopeError):
        load_signed(path, b"another-key-0123456789")
    (tmp_path / "scope.toml.sig").unlink()
    with pytest.raises(ScopeError, match="not signed"):
        load_signed(path, KEY)


def test_will_not_sign_invalid_scope(tmp_path):
    path = tmp_path / "bad.toml"
    path.write_text("[engagement]\nid='x'\n")
    with pytest.raises(ScopeError):
        sign_file(path, KEY, "me")
    assert not (tmp_path / "bad.toml.sig").exists()


def test_demo_scope_signature_is_valid():
    from tests.conftest import SAMPLES

    key = (SAMPLES / "demo.key").read_bytes().strip()
    scope, sig = load_signed(SAMPLES / "scope.toml", key)
    assert scope.engagement_id == "PW-DEMO-2026-001"
    assert [j.host for j in scope.crown_jewels] == ["192.0.2.20", "192.0.2.30"]
    assert scope.segment_of("192.0.2.20").name == "internal"
    assert json.loads((SAMPLES / "scope.toml.sig").read_text())["signer"]
