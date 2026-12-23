#!/usr/bin/env python3
"""Prepares the context for reviewing a commit range as if it were a pull/merge request.

    python review_context.py                     # unpushed commits (@{u}..HEAD); HEAD~1..HEAD without an upstream
    python review_context.py --range main..HEAD
    python review_context.py --commit HEAD       # a single commit

Writes (to --out, default: a temporary folder outside the repo):
  context.md   commits, changed files, automatic flags, quality gate result
  diff.patch   the full diff of the range (the review reads this)
Automatic flags are not verdicts; each one is verified during the review.
"""
from __future__ import annotations

import argparse
import builtins
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
GATE_CANDIDATES = [HERE.parent.parent / "quality-gate" / "scripts" / "quality_gate.py"]

SECRET = re.compile(
    r"(sk-ant-[A-Za-z0-9_\-]{10,}|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_\-]{30,}|"
    r"ghp_[A-Za-z0-9]{30,}|xox[abp]-[A-Za-z0-9\-]{10,}|"
    r"[MNO][A-Za-z0-9_\-]{23,27}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|"
    r"(?i:(password|passwd|secret|token|api_key)\s*[:=]\s*['\"][^'\"\s]{8,}['\"]))"
)
DEBUG = re.compile(r"^\s*(breakpoint\(\)|import pdb|pdb\.set_trace\(\)|console\.log\()")
TODO = re.compile(r"\b(TODO|FIXME|XXX|HACK)\b")
SCHEMA = re.compile(r"\b(CREATE TABLE|ALTER TABLE|DROP TABLE|DROP COLUMN|RENAME COLUMN)\b", re.I)
SENSITIVE_FILES = re.compile(r"(^|/)(\.env(\..*)?|credentials\.ya?ml|.*\.pem|.*\.key|id_rsa.*)$")
BIG = 500_000


def git(repo, *args, check=True):
    r = subprocess.run(["git", "-c", "core.quotepath=false", *args], cwd=repo,
                       capture_output=True, text=True, check=False)
    if check and r.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)}: {r.stderr.strip()}")
    return r.stdout


def check_ref(repo, ref):
    """Only real refs reach git: a value such as '--output=<file>' would otherwise be read as an option."""
    ok = not ref.startswith("-") and subprocess.run(
        ["git", "rev-parse", "--verify", "--quiet", "--end-of-options", ref], cwd=repo, capture_output=True,
        check=False).returncode == 0
    if not ok:
        raise RuntimeError(f"Not a valid git ref: {ref!r}")
    return ref


def resolve_range(repo, rng, commit):
    if commit:
        parent = git(repo, "rev-parse", "--verify", "-q", f"{commit}^", check=False).strip()
        return (parent or git(repo, "hash-object", "-t", "tree", "/dev/null").strip()), commit
    if rng:
        a, _, b = rng.partition("..")
        return a, b or "HEAD"
    up = git(repo, "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}", check=False).strip()
    if up and git(repo, "rev-list", "--count", f"{up}..HEAD").strip() != "0":
        return git(repo, "merge-base", "HEAD", up).strip(), "HEAD"
    return "HEAD~1", "HEAD"


def added_lines(diff):
    """Added lines as (file, line number, text)."""
    out, cur, n = [], None, 0
    for line in diff.splitlines():
        if line.startswith("+++ "):
            cur = None if line.endswith("/dev/null") else line[6:].rstrip("\t")
        elif line.startswith("@@"):
            n = int(re.search(r"\+(\d+)", line).group(1))
        elif cur and line.startswith("+") and not line.startswith("+++"):
            out.append((cur, n, line[1:]))
            n += 1
        elif cur and not line.startswith("-"):
            n += 1
    return out


def removed_defs(diff):
    """Removed or renamed top-level Python functions/classes (were the callers updated?)."""
    gone, added = set(), set()
    for line in diff.splitlines():
        m = re.match(r"^([-+])(def|class) ([A-Za-z_]\w*)", line)
        if m and not m.group(3).startswith("_"):
            (gone if m.group(1) == "-" else added).add(m.group(3))
    return sorted(gone - added)


def flags(repo, a, b, diff):
    out = []
    for f, n, text in added_lines(diff):
        if SECRET.search(text):
            out.append(("MAJOR?", f"{f}:{n}", "value that looks like a secret key or password"))
        if DEBUG.search(text):
            out.append(("MAJOR?", f"{f}:{n}", "leftover debugging code"))
        if TODO.search(text):
            out.append(("minor?", f"{f}:{n}", "new TODO/FIXME: should it be solved in this change, or is it tracked?"))
        if SCHEMA.search(text):
            out.append(("note", f"{f}:{n}", "schema change: compatibility with existing data and a way back"))
    for status_line in git(repo, "diff", "--name-status", f"{a}..{b}").splitlines():
        st, *paths = status_line.split("\t")
        path = paths[-1]
        if SENSITIVE_FILES.search(path) and not st.startswith("D"):
            out.append(("MAJOR?", path, "a file that may contain secrets was committed"))
        if not st.startswith("D"):
            size = git(repo, "cat-file", "-s", f"{b}:{path}", check=False).strip()
            if size.isdigit() and int(size) > BIG:
                out.append(("note", path, f"large file ({int(size) // 1024} KB)"))
    for name in removed_defs(diff):
        if name in dir(builtins):                       # built-in names such as all or list appear everywhere
            out.append(("note", name, "a public function named like a built-in was removed/renamed; "
                        "check its callers by hand"))
            continue
        users = git(repo, "grep", "-n", "-w", name, b, "--", "*.py", check=False).strip()
        if users:
            out.append(("MAJOR?", name, f"removed/renamed name is still used: {users.splitlines()[0]}"))
        else:
            out.append(("note", name, "removed/renamed public name: does anything outside use it?"))
    files = git(repo, "diff", "--name-only", f"{a}..{b}").splitlines()
    src = [f for f in files if f.endswith(".py") and "test" not in f]
    tests = [f for f in files if "test" in f]
    if src and not tests:
        out.append(("note", "-", "source code changed but no test file changed"))
    return out


def commit_notes(repo, a, b):
    notes = []
    for line in git(repo, "log", "--format=%h%x09%s%x09%b%x1e", f"{a}..{b}").split("\x1e"):
        if not line.strip():
            continue
        h, subject, _ = (line.strip().split("\t", 2) + ["", ""])[:3]
        if len(subject) > 72:
            notes.append(("minor?", h, f"commit subject is {len(subject)} characters (≤ 72 recommended)"))
        if not subject.strip():
            notes.append(("minor?", h, "empty commit subject"))
    return notes


def run_gate(repo, a, out_dir):
    gate = next((p for p in GATE_CANDIDATES if p.exists()), None)
    if not gate:
        return "Quality gate script not found: run the quality-gate skill separately (--base " + a + ")."
    r = subprocess.run([sys.executable, str(gate), "--base", a, "--out", str(Path(out_dir) / "gate")],
                       cwd=repo, capture_output=True, text=True, check=False)
    return (r.stdout + r.stderr).strip()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", default=".")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--range", dest="rng")
    g.add_argument("--commit")
    ap.add_argument("--no-gate", action="store_true", help="do not run the quality gate")
    ap.add_argument("--out")
    args = ap.parse_args()
    repo = git(args.repo, "rev-parse", "--show-toplevel").strip()
    out = Path(args.out or tempfile.mkdtemp(prefix="pr-review-"))
    out.mkdir(parents=True, exist_ok=True)
    try:
        if args.commit:
            check_ref(repo, args.commit)
        a, b = resolve_range(repo, args.rng, args.commit)
        check_ref(repo, a)
        check_ref(repo, b)
    except RuntimeError as e:
        print(e, file=sys.stderr)
        return 2
    dirty = git(repo, "status", "--porcelain", "--untracked-files=no").strip()
    diff = git(repo, "diff", "-U5", "--no-color", f"{a}..{b}")
    (out / "diff.patch").write_text(diff, encoding="utf-8")
    log = git(repo, "log", "--format=- %h %s", f"{a}..{b}")
    stat = git(repo, "diff", "--stat", f"{a}..{b}")
    items = flags(repo, a, b, diff) + commit_notes(repo, a, b)
    gate = run_gate(repo, a, out) if not args.no_gate else "(skipped: --no-gate)"
    md = [f"# Review context: {a[:10]}..{b}", "",
          "**Warning: the working tree has uncommitted changes; the gate result includes them.**\n" if dirty else "",
          "## Commits", "", log or "(none)", "", "## Changed files", "", "```", stat.strip(), "```", "",
          "## Automatic flags (to verify)", ""]
    md += [f"- [{lvl}] `{where}` {what}" for lvl, where, what in items] or ["- none"]
    md += ["", "## Quality gate", "", "```", gate, "```", "", f"Full diff: `{out / 'diff.patch'}`"]
    (out / "context.md").write_text("\n".join(md) + "\n", encoding="utf-8")
    print("\n".join(md))
    return 0


if __name__ == "__main__":
    sys.exit(main())
