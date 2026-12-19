"""Evidence locker: every raw artefact stored once, hashed and catalogued.

Findings cite evidence IDs (E-0001...), the manifest records SHA-256 and size,
and ``verify`` re-hashes everything so the report can state that the evidence
behind it has not changed since collection.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
from datetime import UTC, datetime
from pathlib import Path

from pathwarden.audit import AuditLog


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _safe(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", name)[:80] or "artefact"


class EvidenceLocker:
    def __init__(self, root: Path, audit: AuditLog):
        self.root = Path(root)
        self.audit = audit
        self.root.mkdir(parents=True, exist_ok=True)
        self.manifest_path = self.root / "manifest.json"
        self.items: list[dict] = (
            json.loads(self.manifest_path.read_text(encoding="utf-8")) if self.manifest_path.exists() else []
        )

    def _next_id(self) -> str:
        return f"E-{len(self.items) + 1:04d}"

    def _save(self) -> None:
        tmp = self.manifest_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.items, indent=2) + "\n", encoding="utf-8")
        tmp.replace(self.manifest_path)

    def find(self, sha256: str) -> dict | None:
        return next((i for i in self.items if i["sha256"] == sha256), None)

    def add_file(self, src: Path, kind: str, description: str) -> dict:
        src = Path(src)
        digest = sha256_file(src)
        existing = self.find(digest)
        if existing:
            return existing
        eid = self._next_id()
        dest = self.root / f"{eid}_{_safe(src.name)}"
        shutil.copyfile(src, dest)
        dest.chmod(0o444)
        return self._register(eid, dest, digest, src.name, kind, description)

    def add_bytes(self, data: bytes, name: str, kind: str, description: str) -> dict:
        digest = hashlib.sha256(data).hexdigest()
        existing = self.find(digest)
        if existing:
            return existing
        eid = self._next_id()
        dest = self.root / f"{eid}_{_safe(name)}"
        dest.write_bytes(data)
        dest.chmod(0o444)
        return self._register(eid, dest, digest, name, kind, description)

    def _register(self, eid, dest: Path, digest, original, kind, description) -> dict:
        item = {
            "id": eid,
            "file": dest.name,
            "original_name": original,
            "sha256": digest,
            "size": dest.stat().st_size,
            "kind": kind,
            "description": description,
            "collected": datetime.now(UTC).isoformat(timespec="seconds"),
        }
        self.items.append(item)
        self._save()
        self.audit.append("evidence.add", id=eid, sha256=digest, kind=kind, file=dest.name)
        return item

    def verify(self) -> list[str]:
        problems = []
        for item in self.items:
            path = self.root / item["file"]
            if not path.exists():
                problems.append(f"{item['id']}: file {item['file']} is missing")
            elif sha256_file(path) != item["sha256"]:
                problems.append(f"{item['id']}: SHA-256 no longer matches the manifest")
        return problems
