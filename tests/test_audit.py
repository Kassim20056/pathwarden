import json

from pathwarden.audit import AuditLog, verify


def _log(tmp_path, n=5):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)
    for i in range(n):
        log.append("event", i=i)
    return path


def test_chain_verifies(tmp_path):
    ok, n, _ = verify(_log(tmp_path))
    assert ok and n == 5


def test_reopening_continues_the_chain(tmp_path):
    path = _log(tmp_path, 2)
    AuditLog(path).append("later")
    ok, n, _ = verify(path)
    assert ok and n == 3


def test_edit_is_detected(tmp_path):
    path = _log(tmp_path)
    lines = path.read_text().splitlines()
    rec = json.loads(lines[2])
    rec["data"]["i"] = 99
    lines[2] = json.dumps(rec)
    path.write_text("\n".join(lines) + "\n")
    ok, seq, msg = verify(path)
    assert not ok and seq == 3 and "modified" in msg


def test_deletion_is_detected(tmp_path):
    path = _log(tmp_path)
    lines = path.read_text().splitlines()
    del lines[1]
    path.write_text("\n".join(lines) + "\n")
    ok, seq, _ = verify(path)
    assert not ok and seq == 2


def test_rehashing_an_edit_still_breaks_the_link(tmp_path):
    from pathwarden.audit import record_hash

    path = _log(tmp_path)
    lines = path.read_text().splitlines()
    rec = json.loads(lines[1])
    rec["data"]["i"] = 42
    rec["hash"] = record_hash(rec)  # attacker recomputes this record's hash...
    lines[1] = json.dumps(rec)
    path.write_text("\n".join(lines) + "\n")
    ok, seq, msg = verify(path)
    assert not ok and seq == 3 and "link" in msg  # ...but the next record no longer links to it
