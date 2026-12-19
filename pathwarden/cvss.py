"""CVSS v3.1 base score calculator, implemented from the FIRST specification.

Only the base metric group is needed for a pentest report. The rounding function
follows the specification's Appendix A so results match the FIRST calculator.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

_WEIGHTS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}
_REQUIRED = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")

#: Highest possible exploitability sub-score (AV:N/AC:L/PR:N/UI:N).
MAX_EXPLOITABILITY = 8.22 * 0.85 * 0.77 * 0.85 * 0.85


class CVSSError(ValueError):
    """Raised for a malformed CVSS v3.x vector."""


def roundup(value: float) -> float:
    """Round up to one decimal place, as defined in CVSS v3.1 Appendix A."""
    int_input = round(value * 100000)
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


@dataclass(frozen=True)
class CVSSResult:
    vector: str
    base_score: float
    impact: float
    exploitability: float
    severity: str


def parse_vector(vector: str) -> dict[str, str]:
    parts = vector.strip().split("/")
    if parts and parts[0].startswith("CVSS:"):
        if parts[0] not in ("CVSS:3.0", "CVSS:3.1"):
            raise CVSSError(f"unsupported CVSS version: {parts[0]}")
        parts = parts[1:]
    metrics: dict[str, str] = {}
    for part in parts:
        if ":" not in part:
            raise CVSSError(f"bad metric {part!r} in {vector!r}")
        key, value = part.split(":", 1)
        if key in metrics:
            raise CVSSError(f"metric {key} repeated in {vector!r}")
        metrics[key] = value
    for key in _REQUIRED:
        if key not in metrics:
            raise CVSSError(f"metric {key} missing from {vector!r}")
    if metrics["S"] not in ("U", "C"):
        raise CVSSError(f"bad scope value in {vector!r}")
    for key in ("AV", "AC", "UI", "C", "I", "A"):
        if metrics[key] not in _WEIGHTS[key]:
            raise CVSSError(f"bad value {metrics[key]!r} for {key} in {vector!r}")
    if metrics["PR"] not in _PR["U"]:
        raise CVSSError(f"bad value {metrics['PR']!r} for PR in {vector!r}")
    return metrics


def severity(score: float) -> str:
    if score == 0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"


def score(vector: str) -> CVSSResult:
    m = parse_vector(vector)
    changed = m["S"] == "C"
    iss = 1 - (1 - _WEIGHTS["C"][m["C"]]) * (1 - _WEIGHTS["I"][m["I"]]) * (1 - _WEIGHTS["A"][m["A"]])
    if changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    exploitability = (
        8.22
        * _WEIGHTS["AV"][m["AV"]]
        * _WEIGHTS["AC"][m["AC"]]
        * _PR[m["S"]][m["PR"]]
        * _WEIGHTS["UI"][m["UI"]]
    )
    if impact <= 0:
        base = 0.0
    elif changed:
        base = roundup(min(1.08 * (impact + exploitability), 10))
    else:
        base = roundup(min(impact + exploitability, 10))
    canonical = "CVSS:3.1/" + "/".join(f"{k}:{m[k]}" for k in _REQUIRED)
    return CVSSResult(canonical, base, impact, exploitability, severity(base))
