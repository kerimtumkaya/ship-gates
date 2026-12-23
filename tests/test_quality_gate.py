"""quality_gate.py on real throwaway repositories."""
import json
import subprocess
import sys

import pytest

from conftest import CLEAN, CLEAN_TEST, SKILLS, block

SCRIPT = SKILLS / "quality-gate" / "scripts" / "quality_gate.py"


def run(qg, monkeypatch, repo, *args, out=None):
    out = out or repo.path.parent / "report"
    monkeypatch.setattr(sys, "argv", ["quality_gate.py", "--repo", str(repo.path), "--out", str(out), *args])
    code = qg.main()
    return code, json.loads((out / "report.json").read_text(encoding="utf-8")), (out / "report.md").read_text()


def test_clean_repository_passes_with_full_coverage(qg, monkeypatch, repo, capsys):
    repo.write("calc.py", CLEAN)
    repo.write("test_calc.py", CLEAN_TEST)
    repo.commit()
    code, res, md = run(qg, monkeypatch, repo, "--all")
    assert code == 0 and res["status"] == "PASS"
    assert res["overall"]["coverage"] == 100.0 and res["overall"]["duplication"] == 0.0
    assert "# Quality gate: **PASS**" in md and "| Condition | Value | Target | Result |" in md
    out_text = capsys.readouterr().out
    assert "Issues: 0 major, 0 minor" in out_text and "Full report:" in out_text
    assert not (repo.path / ".coverage").exists()                       # nothing left in the repo


def test_duplication_and_style_fail_the_gate_and_are_reported(qg, monkeypatch, repo):
    repo.write("a.py", block("calc_a"))
    repo.write("b.py", block("calc_b") + "x=1\n")
    repo.write("test_ab.py", "from a import calc_a\nfrom b import calc_b\n\n\ndef test_same():\n"
                             "    assert calc_a(1) == calc_b(1)\n")
    repo.commit()
    code, res, md = run(qg, monkeypatch, repo, "--all")
    assert code == 1 and res["status"] == "FAIL"
    assert res["overall"]["duplication"] > 50
    assert res["duplicate_blocks"] and "## Duplicated blocks" in md
    assert any(i["code"] == "E225" and i["severity"] == "minor" for i in res["issues"])


def test_only_new_lines_count_and_untracked_files_are_new(qg, monkeypatch, repo):
    repo.write("old.py", "import os\n")                                   # unused import, already committed
    repo.commit()
    repo.write("new.py", "def f(x):\n    y=x\n    return y\n")              # untracked: entirely new
    code, res, _ = run(qg, monkeypatch, repo, "--base", "HEAD", "--no-coverage")
    paths = {i["path"] for i in res["issues"]}
    assert code == 1 and paths == {"new.py"} and res["small_change"]
    assert not any(c["name"].startswith("Tests") for c in res["conditions"])


def test_single_commit_scope_and_major_issue(qg, monkeypatch, repo):
    repo.write("calc.py", CLEAN)
    repo.commit()
    repo.write("bug.py", "def f():\n    return undefined_name\n")
    sha = repo.commit("add bug")
    code, res, _ = run(qg, monkeypatch, repo, "--commit", sha, "--no-coverage")
    assert code == 1 and res["files"] == 1
    assert any(i["severity"] == "major" and "F821" in i["code"] for i in res["issues"])


def test_coverage_below_target_fails_and_lists_lines(qg, monkeypatch, repo):
    body = "\n".join(f"def f{i}(x):\n    if x > {i}:\n        return x * {i}\n    return {i}\n\n" for i in range(8))
    repo.write("mod.py", body)
    repo.write("test_mod.py", "from mod import f0\n\n\ndef test_f0():\n    assert f0(1) == 0\n")
    repo.commit()
    code, res, md = run(qg, monkeypatch, repo, "--all", "--min-coverage", "90")
    cond = next(c for c in res["conditions"] if c["name"] == "Coverage on new code")
    assert code == 1 and not cond["ok"] and "mod.py" in res["uncovered"]
    assert "## New lines not run by any test" in md


def test_failing_tests_and_allow_minor(qg, monkeypatch, repo):
    repo.write("calc.py", "def add(a, b):\n    return a+b\n")
    repo.write("test_calc.py", "from calc import add\n\n\ndef test_add():\n    assert add(1, 1) == 3\n")
    repo.commit()
    code, res, md = run(qg, monkeypatch, repo, "--all", "--allow-minor")
    tests = next(c for c in res["conditions"] if c["name"] == "Tests pass")
    minor = next(c for c in res["conditions"] if c["name"].startswith("New minor"))
    assert code == 1 and tests["value"] == "NO" and minor["ok"] and "## Test output" in md


def test_repository_settings_are_respected(qg, monkeypatch, repo):
    repo.write(".flake8", "[flake8]\nmax-line-length = 40\n")
    repo.write("calc.py", "def add(first_number, second_number, third_number):\n    return first_number\n")
    repo.commit()
    _, res, _ = run(qg, monkeypatch, repo, "--all", "--no-coverage")
    assert any(i["code"] == "E501" for i in res["issues"])


def test_no_python_files_and_not_a_repository(qg, monkeypatch, repo, tmp_path, capsys):
    repo.write("README.md", "hello\n")
    repo.commit()
    code, res, _ = run(qg, monkeypatch, repo, "--all")
    assert code == 0 and res["note"] == "No Python files"
    monkeypatch.setattr(sys, "argv", ["quality_gate.py", "--repo", str(tmp_path)])
    assert qg.main() == 2 and "git repository" in capsys.readouterr().err


def test_tool_errors_exit_with_code_two(qg, monkeypatch, repo, capsys):
    repo.write("calc.py", CLEAN)
    repo.commit()

    def broken():
        raise RuntimeError("no network")

    monkeypatch.setattr(qg, "ensure_tools", broken)
    monkeypatch.setattr(sys, "argv", ["quality_gate.py", "--repo", str(repo.path), "--all"])
    assert qg.main() == 2 and "TOOL ERROR: no network" in capsys.readouterr().err


def test_helpers(qg):
    assert qg.flake8_severity("F821") == "major" and qg.flake8_severity("E501") == "minor"
    assert qg.flake8_severity("F503") == "major" and qg.flake8_severity("F401") == "minor"
    assert qg._ranges([1, 2, 3, 7, 9, 10]) == "1-3, 7, 9-10"
    assert qg._merge([(5, 9), (1, 3), (4, 6)]) == [(1, 9)]
    assert qg.pct(1, 3) == 33.3 and qg.pct(1, 0) is None
    assert qg.is_test("tests/test_x.py") and not qg.is_test("pkg/x.py")


def test_runs_as_a_script(repo):
    repo.write("calc.py", CLEAN)
    repo.commit()
    r = subprocess.run([sys.executable, str(SCRIPT), "--all", "--no-coverage"], cwd=repo.path,
                       capture_output=True, text=True, check=False)
    assert r.returncode == 0 and "Quality gate: **PASS**" in r.stdout


@pytest.mark.parametrize("ref", ["HEAD"])
def test_default_base_without_upstream_is_head(qg, repo, ref):
    repo.write("calc.py", CLEAN)
    repo.commit()
    assert qg.default_base(str(repo.path)) == ref


def test_refs_that_look_like_options_are_rejected(qg, monkeypatch, repo, capsys):
    """A ref such as '--output=<file>' must never reach git as an option (it would overwrite the file)."""
    repo.write("calc.py", CLEAN)
    repo.commit()
    target = repo.path.parent / "overwritten.txt"
    for flag in ("--base", "--commit"):
        monkeypatch.setattr(sys, "argv", ["quality_gate.py", "--repo", str(repo.path), f"{flag}=--output={target}",
                                          "--no-coverage"])
        assert qg.main() == 2 and "Not a valid git ref" in capsys.readouterr().err
    assert not target.exists()


def test_names_with_spaces_and_other_letters_are_measured(qg, repo):
    repo.write("ölçüm raporu.py", "a = 1\n")
    repo.commit()
    repo.write("ölçüm raporu.py", "a = 1\nb = 2\n")
    repo.write("yeni dosya ğ.py", "c = 3\n")
    assert qg.py_files(repo.path) == ["yeni dosya ğ.py", "ölçüm raporu.py"]
    assert qg.changed_lines(repo.path, "HEAD") == {"ölçüm raporu.py": {2}, "yeni dosya ğ.py": {1}}
    assert qg.is_test("games/x/test/flow.py")


def test_a_file_that_no_test_imports_counts_as_not_covered(qg, monkeypatch, repo):
    repo.write("calc.py", CLEAN)
    repo.write("test_calc.py", CLEAN_TEST)
    repo.write(".gitignore", "sub/venv/\n")
    repo.write("sub/venv/library.py", block("library"))
    repo.write("tools/script.py", block("forgotten") + block("also").replace("factor", "other"))
    code, res, _ = run(qg, monkeypatch, repo, "--all")
    assert code == 1 and list(res["uncovered"]) == ["tools/script.py"]
