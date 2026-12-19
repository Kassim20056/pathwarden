"""Tamper-evident, hash-chained audit log.

Every decision the scope guard makes and every action the toolkit takes is
appended as one JSON line. Each record carries the SHA-256 of the previous
record, so deleting, reordering or editing any line breaks the chain from that
point on. It is the same idea as a forensic chain of custody, applied to the
tester's own activity.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
from datetime import UTC, datetime
from pathlib import Path

GENESIS = "0" * 64


def _canonical(record: dict) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def record_hash(record: dict) -> str:
    body = {k: v for k, v in record.items() if k != "hash"}
    return hashlib.sha256(_canonical(body)).hexdigest()


class AuditLog:
    def __init__(self, path: str | os.PathLike | None):
        self.path = Path(path) if path else None
        self._lock = threading.Lock()
        self._records: list[dict] = []
        self._seq = 0
        self._head = GENESIS
        if self.path and self.path.exists():
            for rec in read_records(self.path):
                self._seq, self._head = rec["seq"], rec["hash"]

    @property
    def head(self) -> str:
        return self._head

    @property
    def records(self) -> list[dict]:
        """Records written by this instance (in-memory logs keep all of them)."""
        return list(self._records)

    def append(self, event: str, **data) -> dict:
        with self._lock:
            record = {
                "seq": self._seq + 1,
                "ts": datetime.now(UTC).isoformat(timespec="microseconds"),
                "event": event,
                "data": data,
                "prev": self._head,
            }
            record["hash"] = record_hash(record)
            if self.path:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
                    fh.flush()
                    os.fsync(fh.fileno())
            self._records.append(record)
            self._seq, self._head = record["seq"], record["hash"]
            return record


def read_records(path: str | os.PathLike) -> list[dict]:
    records = []
    with Path(path).open(encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if line:
                records.append(json.loads(line))
    return records


def verify(path: str | os.PathLike) -> tuple[bool, int, str]:
    """Check the whole chain.

    Returns ``(ok, records_checked_or_bad_seq, message)``. On failure the second
    item is the sequence number of the first record that does not verify.
    """
    prev = GENESIS
    expected_seq = 1
    try:
        records = read_records(path)
    except (OSError, json.JSONDecodeError) as exc:
        return False, 0, f"cannot read audit log: {exc}"
    for rec in records:
        seq = rec.get("seq")
        if seq != expected_seq:
            return False, expected_seq, f"record {expected_seq} missing or out of order (found seq {seq})"
        if rec.get("prev") != prev:
            return False, seq, f"record {seq} does not link to the previous record"
        if record_hash(rec) != rec.get("hash"):
            return False, seq, f"record {seq} was modified after it was written"
        prev = rec["hash"]
        expected_seq += 1
    return True, len(records), f"{len(records)} records verified, head {prev[:16]}"
