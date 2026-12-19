import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from pathwarden.audit import AuditLog  # noqa: E402
from pathwarden.scope import parse_scope, sign_file  # noqa: E402

SAMPLES = ROOT / "samples"
KEY = b"test-key-0123456789abcdef"


def scope_text(include=("192.0.2.0/24",), exclude=(), ports=None, start=None, end=None, extra="", activities=None):
    now = datetime.now(UTC)
    start = start or (now - timedelta(hours=1))
    end = end or (now + timedelta(hours=1))
    acts = activities or ["discovery", "service-detection", "http-checks"]
    lines = [
        "[engagement]",
        'id = "PW-TEST-1"',
        'client = "Test client"',
        'tester = "Tester"',
        'authorised_by = "Owner"',
        f'start = "{start.isoformat()}"',
        f'end = "{end.isoformat()}"',
        "[targets]",
        "include = [" + ", ".join(f'"{i}"' for i in include) + "]",
        "exclude = [" + ", ".join(f'"{e}"' for e in exclude) + "]",
    ]
    if ports:
        lines.append(f'ports = "{ports}"')
    lines += ["[rules]", "allowed_activities = [" + ", ".join(f'"{a}"' for a in acts) + "]", "max_rate = 200", "max_concurrency = 64"]
    return "\n".join(lines) + "\n" + extra


@pytest.fixture
def make_scope():
    def _make(**kw):
        return parse_scope(scope_text(**kw).encode(), "test")
    return _make


@pytest.fixture
def signed_scope(tmp_path):
    def _make(**kw):
        path = tmp_path / "scope.toml"
        path.write_text(scope_text(**kw))
        sign_file(path, KEY, "tester")
        return path
    return _make


@pytest.fixture
def memlog():
    return AuditLog(None)


@pytest.fixture
def demo_ws(tmp_path):
    from pathwarden.workspace import Workspace

    key = (SAMPLES / "demo.key").read_bytes().strip()
    ws = Workspace.init(tmp_path / "ws", SAMPLES / "scope.toml", key)
    ws.import_file(SAMPLES / "lab-nmap.xml")
    ws.import_file(SAMPLES / "lab-nessus.nessus")
    ws.import_file(SAMPLES / "lab-nuclei.jsonl")
    ws.analyze()
    return ws
