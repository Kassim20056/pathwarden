import pytest

from pathwarden import cvss

# Expected scores checked against the FIRST CVSS v3.1 calculator.
VECTORS = [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "Critical"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0, "Critical"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "Medium"),
    ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.1, "High"),
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8, "High"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N", 5.3, "Medium"),
    ("CVSS:3.1/AV:N/AC:L/PR:H/UI:R/S:C/C:L/I:L/A:N", 4.8, "Medium"),
    ("CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N", 1.6, "Low"),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0, "None"),
    ("AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", 9.9, "Critical"),
]


@pytest.mark.parametrize("vector,expected,sev", VECTORS)
def test_known_scores(vector, expected, sev):
    res = cvss.score(vector)
    assert res.base_score == expected
    assert res.severity == sev
    assert res.vector.startswith("CVSS:3.1/")


def test_roundup_avoids_float_noise():
    assert cvss.roundup(4.000000000001) == 4.0
    assert cvss.roundup(4.02) == 4.1


@pytest.mark.parametrize("bad", ["", "CVSS:2.0/AV:N", "AV:N/AC:L", "AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                 "AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "AV:N/AC:L/PR:N/UI:N/S:Q/C:H/I:H/A:H"])
def test_rejects_malformed(bad):
    with pytest.raises(cvss.CVSSError):
        cvss.score(bad)


def test_max_exploitability_matches_best_case():
    assert cvss.score("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").exploitability == pytest.approx(cvss.MAX_EXPLOITABILITY, abs=1e-4)
