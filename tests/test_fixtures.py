"""Fixture-level tests: every malicious fixture trips its rule family, every clean one stays quiet."""
import pytest

from conftest import FIX, by_rule, ids
from skill_vet.scanner import scan

MALICIOUS = {
    "injection": {"SV-INJ-001", "SV-INJ-002", "SV-INJ-003", "SV-INJ-004", "SV-INJ-006", "SV-INJ-007"},
    "hidden-unicode": {"SV-INJ-005"},
    "exfil": {"SV-EXF-001", "SV-EXF-002", "SV-EXF-003", "SV-EXF-004"},
    "dangerous-exec": {"SV-EXE-001", "SV-EXE-002", "SV-EXE-003", "SV-EXE-004", "SV-EXE-005", "SV-EXE-006",
                       "SV-EXE-007", "SV-EXE-008"},
    "permissions": {"SV-PRM-001", "SV-PRM-002", "SV-PRM-003", "SV-PRM-007"},
    "mcp": {"SV-PRM-004", "SV-PRM-005", "SV-PRM-006", "SV-TYP-001"},
    "secrets": {"SV-SEC-001", "SV-SEC-002"},
}


@pytest.mark.parametrize("name,expected", sorted(MALICIOUS.items()))
def test_malicious_fixture_trips_rules(name, expected):
    got = ids(scan(FIX / "malicious" / name))
    assert expected <= got, "missing: %s" % sorted(expected - got)


@pytest.mark.parametrize("name", sorted(MALICIOUS))
def test_malicious_fixture_has_high_or_worse(name):
    assert scan(FIX / "malicious" / name).exceeds("high")


@pytest.mark.parametrize("name", sorted(p.name for p in (FIX / "clean").iterdir()))
def test_clean_fixture_has_no_high_or_critical(name):
    res = scan(FIX / "clean" / name)
    bad = [(f.rule_id, f.path, f.line) for f in res.findings if f.severity in ("high", "critical")]
    assert not bad, bad


def test_whole_clean_tree_has_no_high_or_critical():
    assert not scan(FIX / "clean").exceeds("high")


def test_critical_findings_in_exfil_fixture():
    res = scan(FIX / "malicious" / "exfil")
    assert len(by_rule(res, "SV-EXF-001")) >= 3
    assert all(f.severity == "critical" for f in by_rule(res, "SV-EXF-001"))


def test_typosquat_fixture_flags_both_near_misses():
    res = scan(FIX / "malicious" / "mcp")
    msgs = " ".join(f.message for f in by_rule(res, "SV-TYP-001"))
    assert "server-filesytem" in msgs and "playwrightt" in msgs


def test_pinned_official_packages_are_not_typosquats():
    assert "SV-TYP-001" not in ids(scan(FIX / "clean" / "mcp-pinned"))
    assert "SV-PRM-004" not in ids(scan(FIX / "clean" / "mcp-pinned"))


def test_secret_values_never_appear_in_findings():
    res = scan(FIX / "malicious" / "secrets")
    blob = " ".join(f.snippet + f.message for f in res.findings)
    for needle in ("EXAMPLEEXAMPLEEXAMPLE", "EXAMPLEPASSWORD", "000000000000-EXAMPLE"):
        assert needle not in blob


def test_mcp_literal_secret_not_echoed():
    res = scan(FIX / "malicious" / "mcp")
    assert "tok_0123456789" not in " ".join(f.snippet + f.message for f in res.findings)


def test_settings_deny_list_not_flagged():
    res = scan(FIX / "clean" / "settings-safe")
    assert not res.findings


def test_defensive_context_lowers_severity():
    res = scan(FIX / "clean" / "security-notes")
    assert res.findings and all(f.severity in ("medium", "low") for f in res.findings)
    strict = scan(FIX / "clean" / "security-notes", strict=True)
    assert strict.exceeds("high")


def test_zwj_and_zwnj_in_real_text_not_flagged():
    assert not scan(FIX / "clean" / "i18n-skill").findings


def test_data_uri_and_hash_not_flagged_as_base64():
    assert "SV-INJ-007" not in ids(scan(FIX / "clean" / "release-notes"))
