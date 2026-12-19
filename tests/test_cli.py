import pytest

from pathwarden.cli import main
from tests.conftest import KEY, SAMPLES, scope_text


def test_keygen_sign_verify_check(tmp_path, capsys):
    key = tmp_path / "k"
    assert main(["keygen", str(key)]) == 0
    assert oct(key.stat().st_mode)[-3:] == "600"
    assert main(["keygen", str(key)]) == 1  # never overwrites a key
    scope = tmp_path / "s.toml"
    scope.write_text(scope_text(include=("192.0.2.0/24",)))
    assert main(["scope", "sign", str(scope), "--key-file", str(key), "--signer", "Owner"]) == 0
    assert main(["scope", "verify", str(scope), "--key-file", str(key)]) == 0
    assert main(["scope", "check", str(scope), "192.0.2.4", "--key-file", str(key)]) == 0
    assert main(["scope", "check", str(scope), "192.0.2.4", "203.0.113.1", "--key-file", str(key)]) == 2
    out = capsys.readouterr().out
    assert "ALLOW  192.0.2.4" in out and "DENY   203.0.113.1" in out


def test_env_key_and_tamper_message(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PATHWARDEN_SCOPE_KEY", KEY.decode())
    scope = tmp_path / "s.toml"
    scope.write_text(scope_text())
    assert main(["scope", "sign", str(scope), "--signer", "Owner"]) == 0
    scope.write_text(scope.read_text() + "\n# widened later\n")
    assert main(["scope", "verify", str(scope)]) == 1
    assert "does not match" in capsys.readouterr().err


def test_demo_end_to_end(tmp_path, capsys):
    out = tmp_path / "demo"
    assert main(["demo", str(out), "--samples", str(SAMPLES)]) == 0
    assert (out / "reports" / "PW-DEMO-2026-001-report.md").exists()
    assert main(["verify", str(out), "--key-file", str(SAMPLES / "demo.key")]) == 0
    assert main(["analyze", str(out), "--key-file", str(SAMPLES / "demo.key")]) == 0
    text = capsys.readouterr().out
    assert "fix first" in text
    assert main(["diff", str(out), str(out)]) == 0


def test_verify_flags_tampered_audit(tmp_path):
    out = tmp_path / "demo"
    main(["demo", str(out), "--samples", str(SAMPLES)])
    log = out / "audit.jsonl"
    log.write_text(log.read_text().replace('"allowed":true', '"allowed":false', 1).replace('"allowed": true', '"allowed": false', 1))
    assert main(["verify", str(out), "--key-file", str(SAMPLES / "demo.key")]) == 3


def test_version(capsys):
    with pytest.raises(SystemExit):
        main(["--version"])
    assert "pathwarden" in capsys.readouterr().out
