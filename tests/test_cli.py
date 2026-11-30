"""CLI, output formats, allowlists, git handling."""
import json
import subprocess
import sys

import pytest

from conftest import FIX
from skill_vet import __version__
from skill_vet.cli import main
from skill_vet.gitfetch import FetchError, clone, looks_like_url
from skill_vet.scanner import scan

MAL = str(FIX / "malicious" / "exfil")
CLEAN = str(FIX / "clean" / "pdf-helper")


def test_exit_0_when_clean(capsys):
    assert main(["scan", CLEAN, "--no-color"]) == 0


def test_exit_1_on_findings(capsys):
    assert main(["scan", MAL, "--no-color"]) == 1


def test_fail_on_threshold(capsys):
    assert main(["scan", CLEAN, "--fail-on", "medium"]) == 1
    assert main(["scan", MAL, "--fail-on", "none"]) == 0


def test_exit_2_missing_path(capsys):
    assert main(["scan", str(FIX / "nope")]) == 2


def test_exit_2_bad_args(capsys):
    assert main(["scan", MAL, "--fail-on", "bogus"]) == 2
    assert main([]) == 2


def test_json_output_shape(capsys):
    main(["scan", MAL, "--json"])
    doc = json.loads(capsys.readouterr().out)
    assert doc["tool"] == "skill-vet" and doc["version"] == __version__
    f = doc["findings"][0]
    for key in ("rule_id", "severity", "message", "path", "line", "snippet", "remediation"):
        assert key in f
    assert doc["summary"]["critical"] >= 1


def test_sarif_output_is_valid_shape(capsys):
    main(["scan", MAL, "--sarif"])
    doc = json.loads(capsys.readouterr().out)
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert run["results"]
    for r in run["results"]:
        assert r["ruleId"] in rule_ids
        loc = r["locations"][0]["physicalLocation"]
        assert loc["region"]["startLine"] >= 1 and not loc["artifactLocation"]["uri"].startswith("/")
        assert r["level"] in ("error", "warning", "note")


def test_output_file(tmp_path, capsys):
    out = tmp_path / "r.sarif"
    assert main(["scan", MAL, "--sarif", "-o", str(out)]) == 1
    assert json.loads(out.read_text(encoding="utf-8"))["version"] == "2.1.0"
    assert capsys.readouterr().out == ""


def test_pretty_output_mentions_rule_and_fix(capsys):
    main(["scan", MAL, "--no-color"])
    out = capsys.readouterr().out
    assert "SV-EXF-001" in out and "fix:" in out and "Summary:" in out


def test_rules_command_lists_every_rule(capsys):
    from skill_vet.rules.catalog import RULES
    assert main(["rules"]) == 0
    out = capsys.readouterr().out
    assert all(rid in out for rid in RULES)


def test_every_rule_has_remediation_and_valid_severity():
    from skill_vet.rules.catalog import RULES
    for r in RULES.values():
        assert r.remediation and r.severity in ("low", "medium", "high", "critical")


def test_python_dash_m_works():
    p = subprocess.run([sys.executable, "-m", "skill_vet", "--version"], capture_output=True, text=True)
    assert p.returncode == 0 and __version__ in p.stdout


def test_inline_ignore_same_line_and_next_line(tmp_path):
    (tmp_path / "a.sh").write_text("# skill-vet-ignore SV-EXE-004\nchmod 777 x\nchmod 777 y\n", encoding="utf-8")
    res = scan(tmp_path)
    assert [f.line for f in res.findings] == [3]
    assert len(res.suppressed) == 1


def test_inline_html_ignore(tmp_path):
    (tmp_path / "SKILL.md").write_text("Use webhook.site <!-- skill-vet-ignore SV-EXF-002 -->\n", encoding="utf-8")
    assert not scan(tmp_path).findings


def test_skillvetignore_rule_and_glob(tmp_path):
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "a.sh").write_text("chmod 777 x\nrm -rf ~\n", encoding="utf-8")
    (tmp_path / ".skillvetignore").write_text("SV-EXE-004 scripts/*.sh\n# comment\n", encoding="utf-8")
    res = scan(tmp_path)
    assert {f.rule_id for f in res.findings} == {"SV-EXE-003"}


def test_skillvetignore_whole_path(tmp_path):
    (tmp_path / "vendor").mkdir()
    (tmp_path / "vendor" / "a.sh").write_text("rm -rf ~\n", encoding="utf-8")
    (tmp_path / ".skillvetignore").write_text("vendor/\n", encoding="utf-8")
    assert not scan(tmp_path).findings


def test_no_ignore_flag_shows_everything(tmp_path):
    (tmp_path / "a.sh").write_text("chmod 777 x # skill-vet-ignore SV-EXE-004\n", encoding="utf-8")
    assert not scan(tmp_path).findings
    assert scan(tmp_path, honor_ignores=False).findings


def test_symlinks_are_not_followed(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "evil.sh").write_text("rm -rf ~\n", encoding="utf-8")
    inside = tmp_path / "skill"
    inside.mkdir()
    (inside / "ok.md").write_text("fine\n", encoding="utf-8")
    try:
        (inside / "link").symlink_to(outside, target_is_directory=True)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks unavailable")
    assert not scan(inside).findings


def test_single_file_target(capsys):
    assert main(["scan", str(FIX / "malicious" / "mcp" / ".mcp.json"), "--json"]) == 1
    doc = json.loads(capsys.readouterr().out)
    assert doc["files_scanned"] == 1


def test_git_url_validation():
    assert looks_like_url("https://github.com/a/b") and looks_like_url("git@github.com:a/b.git")
    assert not looks_like_url("ext::sh -c 'touch /tmp/x'") and not looks_like_url("file:///etc")
    with pytest.raises(FetchError):
        clone("ext::sh -c id")


def test_git_url_ignores_in_tree_allowlist_by_default(tmp_path, monkeypatch, capsys):
    """An untrusted clone must not be able to allowlist itself."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.sh").write_text("chmod 777 x\n", encoding="utf-8")
    (repo / ".skillvetignore").write_text("all\n", encoding="utf-8")
    import skill_vet.cli as cli
    monkeypatch.setattr(cli, "clone", lambda url: (repo, tmp_path / "t"))
    (tmp_path / "t").mkdir()
    assert cli.main(["scan", "https://example.invalid/x.git", "--json", "--fail-on", "medium"]) == 1
    assert cli.main(["scan", "https://example.invalid/x.git", "--trust-ignores", "--fail-on", "medium"]) == 0


def test_unreadable_binary_skipped(tmp_path):
    (tmp_path / "a.md").write_bytes(b"abc\x00\x01\x02" * 10)
    res = scan(tmp_path)
    assert res.files_skipped == 1 and not res.findings
