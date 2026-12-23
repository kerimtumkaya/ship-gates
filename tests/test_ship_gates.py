"""ship_gates.py: the pull request checks."""
import os
import subprocess
import sys

import pytest

from conftest import CLEAN, CLEAN_TEST, ROOT, load

HEAD = "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d"
RECORD = """Text

## Ship-gates
- quality-gate: PASS
- security-gate: PASS
- pr-review: ONAY, major 0, minor 0
- commit: 1a2b3c4d
"""


@pytest.fixture(scope="module")
def sg():
    return load("ship_gates", ROOT / "ci" / "ship_gates.py")


def failed(results):
    return [name for name, ok, _ in results if not ok]


@pytest.fixture
def tools(tmp_path, monkeypatch):
    """Stand-ins for the scanners: each logs its arguments and exits with the code in its file."""
    folder = tmp_path / "bin"
    folder.mkdir()
    for name in ("gitleaks", "semgrep", "osv-scanner"):
        tool = folder / name
        tool.write_text(f'#!/bin/sh\necho "$@" >> "{folder}/{name}.log"\nexit $(cat "{folder}/{name}.code")\n')
        tool.chmod(0o755)
        (folder / f"{name}.code").write_text("0")
    monkeypatch.setenv("PATH", f"{folder}{os.pathsep}{os.environ['PATH']}")
    return folder


@pytest.fixture
def branch(repo):
    repo.write("calc.py", CLEAN)
    repo.write("test_calc.py", CLEAN_TEST)
    repo.commit()
    repo.git("checkout", "-q", "-b", "work")
    return repo


def test_complete_record_passes(sg):
    assert not failed(sg.record_checks(RECORD, HEAD))
    line = "* **pr-review**: `APPROVE` (2 rounds) · Majör: 0 · Minör: 0"
    styled = RECORD.replace("- pr-review: ONAY, major 0, minor 0", line).replace("\n", "\r\n")
    assert not failed(sg.record_checks(styled, HEAD))


@pytest.mark.parametrize("old, new, gate", [
    ("ONAY, major 0, minor 0", "ONAY", "open findings"),
    ("minor 0", "minor 2", "open findings"),
    ("major 0, ", "", "open findings"),
    ("pr-review: ONAY", "pr-review: RET", "pr-review"),
    ("security-gate: PASS", "security-gate: BLOCK", "security-gate"),
    ("- quality-gate: PASS", "- quality-gate: PASS\n- quality-gate: FAIL", "quality-gate"),
    ("- quality-gate: PASS", "<!-- \n- quality-gate: PASS\n-->", "quality-gate"),
    ("commit: 1a2b3c4d", "commit: 9f8e7d6c", "commit"),
    ("commit: 1a2b3c4d", "commit: 1a2b", "commit"),
    ("- commit: 1a2b3c4d\n", "", "commit"),
])
def test_incomplete_or_stale_record_fails(sg, old, new, gate):
    assert old in RECORD
    assert failed(sg.record_checks(RECORD.replace(old, new), HEAD)) == [gate]


def test_empty_description_fails_every_check(sg):
    assert len(failed(sg.record_checks("", HEAD))) == 5


def test_record_command_writes_the_job_summary(sg, tmp_path, monkeypatch):
    body, summary = tmp_path / "body.md", tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    body.write_text(RECORD, encoding="utf-8")
    assert sg.main(["record", "--body", str(body), "--head", HEAD]) == 0
    body.write_text("", encoding="utf-8")
    assert sg.main(["record", "--body", str(body), "--head", HEAD]) == 1
    text = summary.read_text(encoding="utf-8")
    assert "record: PASS" in text and "record: FAIL" in text


def test_clean_change_passes_and_scanners_see_only_the_change(sg, branch, tools):
    fork = branch.git("rev-parse", "main").strip()
    branch.write("calc.py", CLEAN + "\n\ndef double(a):\n    return add(a, a)\n")
    branch.commit()
    assert sg.main(["code", "--base", "main", "--repo", str(branch.path)]) == 0
    assert f"--log-opts={fork}..HEAD" in (tools / "gitleaks.log").read_text()
    assert f"--baseline-commit={fork}" in (tools / "semgrep.log").read_text()
    assert not (tools / "osv-scanner.log").exists()


def test_quality_findings_and_failing_test_command_fail(sg, branch, tools, capsys):
    branch.write("calc.py", CLEAN + "\n\ndef broken():\n    return missing_name\n")
    branch.commit()
    assert failed(sg.code_checks(branch.path, "main")) == ["quality-gate"]
    assert "undefined name 'missing_name'" in capsys.readouterr().out    # the log says what to fix
    branch.git("checkout", "-q", "main")
    assert failed(sg.code_checks(branch.path, "main", "python -m pytest no_such_file.py")) == ["quality-gate"]


def test_scanner_finding_fails_and_dependency_change_runs_osv(sg, branch, tools):
    branch.write("sub/requirements.txt", "requests==2.0\n")
    branch.commit()
    (tools / "gitleaks.code").write_text("1")
    (tools / "osv-scanner.code").write_text("1")
    assert failed(sg.code_checks(branch.path, "main")) == ["gitleaks", "osv-scanner"]
    assert (tools / "osv-scanner.log").read_text().split() == ["scan", "source", "./sub"]
    (tools / "osv-scanner.code").write_text("128")                      # its exit code for "no packages found"
    assert failed(sg.code_checks(branch.path, "main")) == ["gitleaks"]


def test_missing_tool_and_bad_base_are_failures(sg, branch, monkeypatch, capsys):
    real = sg.shutil.which
    monkeypatch.setattr(sg.shutil, "which", lambda c: None if c in ("gitleaks", "semgrep") else real(c))
    assert failed(sg.code_checks(branch.path, "main")) == ["gitleaks", "semgrep"]
    assert sg.main(["code", "--base", "nope", "--repo", str(branch.path)]) == 1
    assert "TOOL ERROR" in capsys.readouterr().err


def test_runs_as_a_script(tmp_path):
    body = tmp_path / "body.md"
    body.write_text(RECORD, encoding="utf-8")
    r = subprocess.run([sys.executable, str(ROOT / "ci" / "ship_gates.py"), "record", "--body", str(body),
                        "--head", HEAD], capture_output=True, text=True, check=False)
    assert r.returncode == 0 and "| pr-review | ✅ | ONAY |" in r.stdout
