"""Retest comparison: what was fixed, what is new and what persists between two runs."""

from __future__ import annotations


def _key(f: dict) -> tuple:
    return (f["issue_key"], f["host"], f["port"])


def compare(before: list[dict], after: list[dict]) -> dict:
    old = {_key(f): f for f in before}
    new = {_key(f): f for f in after}
    return {
        "fixed": [old[k] for k in old if k not in new],
        "new": [new[k] for k in new if k not in old],
        "persisting": [new[k] for k in new if k in old],
    }


def render(result: dict) -> str:
    lines = []
    for label in ("fixed", "persisting", "new"):
        items = result[label]
        lines.append(f"{label.upper()} ({len(items)})")
        for f in items:
            lines.append(f"  {f['severity']:<8} {f['cvss_score']:>4.1f}  {f['title']}  [{f['location']}]")
    return "\n".join(lines)
