"""review_context.py on real throwaway repositories."""
import sys

from conftest import CLEAN, CLEAN_TEST


def run(rc, monkeypatch, repo, *args):
    out = repo.path.parent / "review"
    monkeypatch.setattr(sys, "argv", ["review_context.py", "--repo", str(repo.path), "--out", str(out), *args])
    assert rc.main() == 0
    return (out / "context.md").read_text(encoding="utf-8"), (out / "diff.patch").read_text(encoding="utf-8")


def test_flags_secrets_debug_todo_schema_and_sensitive_files(rc, monkeypatch, repo):
    repo.write("app.py", CLEAN)
    repo.commit("base")
    fake_key = "sk-" + "ant-api03-" + "ABCDEFGHIJKLMNOP"         # built at runtime: no key-shaped literal in git
    repo.write("app.py", CLEAN + f'\nAPI_KEY = "{fake_key}"\nbreakpoint()\n# TODO: later\n'
               'SQL = "ALTER TABLE users ADD COLUMN x"\n')
    repo.write(".env", "TOKEN=abc\n")
    repo.write("big.bin", "x" * 600_000)
    repo.commit("a very long commit subject that keeps going well beyond the seventy two characters")
    md, diff = run(rc, monkeypatch, repo, "--no-gate")
    assert "secret key or password" in md and "leftover debugging code" in md
    assert "new TODO/FIXME" in md and "schema change" in md
    assert "may contain secrets was committed" in md and "large file" in md
    assert "commit subject is" in md and "(skipped: --no-gate)" in md
    assert "source code changed but no test file changed" in md
    assert fake_key in diff and fake_key not in md                   # the diff is complete; the summary only flags it


def test_removed_names_are_checked_against_callers(rc, monkeypatch, repo):
    repo.write("lib.py", "def helper():\n    return 1\n\n\ndef all():\n    return []\n\n\ndef gone():\n    return 2\n")
    repo.write("use.py", "from lib import helper\n\nprint(helper())\n")
    repo.commit("base")
    repo.write("lib.py", "def renamed():\n    return 1\n")
    repo.commit("rename")
    md, _ = run(rc, monkeypatch, repo, "--commit", "HEAD", "--no-gate")
    assert "removed/renamed name is still used" in md and "helper" in md
    assert "named like a built-in" in md
    assert "does anything outside use it" in md


def test_gate_runs_when_quality_gate_sits_next_to_it(rc, monkeypatch, repo):
    repo.write("calc.py", CLEAN)
    repo.write("test_calc.py", CLEAN_TEST)
    repo.commit("base")
    repo.write("calc.py", CLEAN + "\n\ndef sub(a, b):\n    return a - b\n")
    repo.commit("add sub")
    md, _ = run(rc, monkeypatch, repo, "--range", "HEAD~1..HEAD")
    assert "## Quality gate" in md and "Quality gate: **PASS**" in md


def test_missing_gate_and_first_commit(rc, monkeypatch, repo, tmp_path):
    repo.write("calc.py", CLEAN)
    repo.commit("first")
    monkeypatch.setattr(rc, "GATE_CANDIDATES", [tmp_path / "nowhere.py"])
    md, _ = run(rc, monkeypatch, repo, "--commit", "HEAD")
    assert "Quality gate script not found" in md and "first" in md


def test_default_range_and_dirty_tree_warning(rc, monkeypatch, repo):
    repo.write("calc.py", CLEAN)
    repo.commit("one")
    repo.write("calc.py", CLEAN + "\n# two\n")
    repo.commit("two")
    repo.write("calc.py", CLEAN + "\n# dirty\n")
    md, _ = run(rc, monkeypatch, repo, "--no-gate")
    assert "two" in md and "uncommitted changes" in md


def test_helpers(rc):
    diff = "+++ b/x.py\n@@ -0,0 +1,2 @@\n+a = 1\n+b = 2\n"
    assert rc.added_lines(diff) == [("x.py", 1, "a = 1"), ("x.py", 2, "b = 2")]
    assert rc.removed_defs("-def gone():\n+def other():\n-def _private():\n") == ["gone"]


def test_refs_that_look_like_options_are_rejected(rc, monkeypatch, repo, capsys):
    repo.write("calc.py", CLEAN)
    repo.commit("one")
    target = repo.path.parent / "overwritten.txt"
    for args in ([f"--range=--output={target}..HEAD"], [f"--commit=--output={target}"]):
        monkeypatch.setattr(sys, "argv", ["review_context.py", "--repo", str(repo.path), "--no-gate", *args])
        assert rc.main() == 2 and "Not a valid git ref" in capsys.readouterr().err
    assert not target.exists()


def test_names_with_spaces_and_a_discord_token(rc, repo):
    repo.write("a.txt", "a")
    repo.commit()
    token = ".".join(["MTk4NjIyNDgzNDcxOTI1MjQ4", "Cl2FMQ", "ZnCjm1XVW7vRze4b7Cq4se7kKWs" + "x"])
    repo.write("gizli ş.py", f'BOT = "{token}"\n')
    repo.commit()
    diff = rc.git(repo.path, "diff", "HEAD~1..HEAD")
    assert ("MAJOR?", "gizli ş.py:1", "value that looks like a secret key or password") in \
        rc.flags(repo.path, "HEAD~1", "HEAD", diff)
