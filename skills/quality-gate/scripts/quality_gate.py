#!/usr/bin/env python3
"""Pre-commit quality gate for Python repositories (modelled on SonarQube's "Sonar way").

Measures flake8, pylint, code duplication and test coverage. Conditions apply to "new code" (lines changed since
the base); with --all the whole repository counts as new code.

    python quality_gate.py                    # everything not yet pushed (committed or not)
    python quality_gate.py --base origin/main # changes since this ref
    python quality_gate.py --commit HEAD      # only the code a single commit introduced (for review)
    python quality_gate.py --all              # the whole repository

Exit code: 0 PASS, 1 FAIL, 2 tool/setup error. The report is written to --out (default: a temporary folder outside
the repo) as report.md and report.json; a summary is printed to stdout.
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
ASSETS = HERE.parent / "assets"
EXCLUDE = [".venv/*", "venv/*", "env/*", "build/*", "dist/*", "node_modules/*", "*/migrations/*", ".git/*",
           "*/__pycache__/*", ".tox/*", "site-packages/*"]
TEST_GLOBS = ["tests/*", "test/*", "*/tests/*", "*/test/*", "test_*.py", "*/test_*.py", "*_test.py",
              "conftest.py", "*/conftest.py"]
GIT = ["git", "-c", "core.quotepath=false"]
DUP_WINDOW = 10          # SonarQube: blocks of at least 10 lines
MIN_NEW_LINES = 20       # SonarQube: coverage and duplication are not applied to under 20 new lines
TOOLS = {"flake8": "flake8", "pylint": "pylint", "pytest_cov": "pytest-cov", "coverage": "coverage"}


def sh(cmd, cwd, check=False, env=None):
    r = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, env=env, check=False)
    if check and r.returncode != 0:
        raise RuntimeError(f"{' '.join(cmd)}\n{r.stderr.strip() or r.stdout.strip()}")
    return r


def ensure_tools():
    import importlib.util
    missing = [pkg for mod, pkg in TOOLS.items() if importlib.util.find_spec(mod) is None]
    if missing:
        cmd = [sys.executable, "-m", "pip", "install", "-q", *missing]
        r = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if r.returncode != 0:              # sistem Python'u (PEP 668)
            r = subprocess.run(cmd + ["--break-system-packages"], capture_output=True, text=True, check=False)
        if r.returncode != 0:
            raise RuntimeError("Could not install tools: pip install " + " ".join(missing) + "\n" + r.stderr[-800:])


def matches(path, globs):
    return any(fnmatch.fnmatch(path, g) for g in globs)


def is_test(path):
    return matches(path, TEST_GLOBS)


# --- scope: which files, which lines are new ------------------------------------------------------------------
def ls_files(repo, *args):
    """File names as they are: without -z git quotes names such as 'ölçüm.py', and they would drop out silently."""
    return [p for p in sh(["git", "ls-files", "-z", *args], repo, check=True).stdout.split("\0") if p]


def py_files(repo):
    out = ls_files(repo, "-co", "--exclude-standard", "*.py")
    return sorted(p for p in out if not matches(p, EXCLUDE) and (Path(repo) / p).is_file())


def check_ref(repo, ref):
    """Only real refs reach git: a value such as '--output=<file>' would otherwise be read as an option."""
    ok = not ref.startswith("-") and \
        sh(["git", "rev-parse", "--verify", "--quiet", "--end-of-options", ref], repo).returncode == 0
    if not ok:
        raise RuntimeError(f"Not a valid git ref: {ref!r}")
    return ref


def default_base(repo):
    """Unpushed commits + working tree: merge base with the upstream; HEAD if there is no upstream."""
    up = sh(["git", "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"], repo)
    if up.returncode == 0:
        mb = sh(["git", "merge-base", "HEAD", up.stdout.strip()], repo)
        if mb.returncode == 0:
            return mb.stdout.strip()
    return "HEAD"


def changed_lines(repo, base, commit=None, patterns=("*.py",)):
    """{file: set(line)} of new or changed lines. With a commit, only what that commit introduced."""
    if commit:
        cmd = [*GIT, "diff", "-U0", "--no-color", "--no-ext-diff", f"{commit}^!", "--", *patterns]
        if sh(["git", "rev-parse", "--verify", "-q", f"{commit}^"], repo).returncode != 0:   # ilk commit
            cmd = [*GIT, "show", "-U0", "--no-color", "--format=", commit, "--", *patterns]
    else:
        cmd = [*GIT, "diff", "-U0", "--no-color", "--no-ext-diff", base, "--", *patterns]
    diff = sh(cmd, repo, check=True).stdout
    out, cur = defaultdict(set), None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            line = line.rstrip("\t")              # git ends a name that holds a space with a tab
            cur = None if line.endswith("/dev/null") else line[6:] if line.startswith("+++ b/") else line[4:]
        elif line.startswith("@@") and cur:
            m = re.search(r"\+(\d+)(?:,(\d+))?", line)
            start, n = int(m.group(1)), int(m.group(2) or 1)
            out[cur].update(range(start, start + n))
    if not commit:                         # untracked new files are entirely new
        for p in ls_files(repo, "-o", "--exclude-standard", *patterns):
            fp = Path(repo) / p
            if fp.is_file():
                out[p].update(range(1, len(fp.read_text(encoding="utf-8", errors="replace").splitlines()) + 1))
    return {p: s for p, s in out.items() if s and not matches(p, EXCLUDE) and (Path(repo) / p).exists()}


# --- flake8 and pylint ----------------------------------------------------------------------------------------
def has_cfg(repo, section_names, files):
    for f in files:
        p = Path(repo) / f
        if p.exists():
            txt = p.read_text(encoding="utf-8", errors="replace")
            if f in (".flake8", ".pylintrc", "pylintrc") or any(s in txt for s in section_names):
                return True
    return False


MAJOR_FLAKE8 = {"F811", "F402", *(f"F5{n:02d}" for n in range(2, 10)), *(f"F52{n}" for n in range(1, 6))}


def flake8_severity(code):
    """Syntax errors, undefined or redefined names, broken comparisons or format strings: major (bugs).
    Style and unused things: minor."""
    return "major" if code.startswith(("E9", "F63", "F7", "F82")) or code in MAJOR_FLAKE8 else "minor"


def run_flake8(repo, files):
    tests = [f for f in files if is_test(f)]
    return _flake8(repo, [f for f in files if not is_test(f)], []) + \
        _flake8(repo, tests, [f"--extend-ignore={TEST_FLAKE8_IGNORE}"])


def _flake8(repo, files, extra):
    if not files:
        return []
    cmd = [sys.executable, "-m", "flake8", "--format=%(path)s\t%(row)d\t%(col)d\t%(code)s\t%(text)s"]
    if not has_cfg(repo, ["[flake8]"], [".flake8", "setup.cfg", "tox.ini"]):
        cmd += ["--config", str(ASSETS / "flake8.cfg")]
    cmd += extra
    issues = []
    for i in range(0, len(files), 200):
        r = sh(cmd + files[i:i + 200], repo)
        if r.returncode not in (0, 1):
            raise RuntimeError("flake8 failed:\n" + (r.stderr or r.stdout)[-1500:])
        for line in r.stdout.splitlines():
            parts = line.split("\t")
            if len(parts) == 5:
                path, row, col, code, text = parts
                issues.append({"tool": "flake8", "path": os.path.normpath(path), "line": int(row), "col": int(col),
                               "code": code, "msg": text, "severity": flake8_severity(code)})
    return issues


PYLINT_SEVERITY = {"fatal": "major", "error": "major", "warning": "major", "refactor": "minor",
                   "convention": "minor", "info": "minor"}
# Warnings that carry no bug risk (a "code smell" in SonarQube terms): minor
SMELL_WARNINGS = {"unused-import", "unused-variable", "unused-argument", "protected-access", "redefined-outer-name",
                  "global-statement", "unnecessary-pass", "unnecessary-lambda", "pointless-string-statement",
                  "useless-parent-delegation", "reimported", "unused-wildcard-import", "wildcard-import"}
# Normal patterns in tests (fixture names, monkeypatch, testing internals, imports after sys.path setup)
TEST_DISABLE = ("protected-access,redefined-outer-name,unused-argument,invalid-name,too-many-locals,"
                "too-many-statements,wrong-import-position,import-error,attribute-defined-outside-init,"
                "too-many-arguments,too-many-positional-arguments,unused-variable,missing-timeout,"
                "use-implicit-booleaness-not-comparison,comparison-with-callable,consider-using-with,"
                "wrong-import-order,no-member,unsubscriptable-object,unsupported-membership-test,"
                "unbalanced-tuple-unpacking")
TEST_FLAKE8_IGNORE = "E203,W503,E731,E402"


def run_pylint(repo, files):
    tests = [f for f in files if is_test(f)]
    return _pylint(repo, [f for f in files if not is_test(f)], []) + \
        _pylint(repo, tests, [f"--disable={TEST_DISABLE}"])


def _pylint(repo, files, extra):
    if not files:
        return []
    cmd = [sys.executable, "-m", "pylint", "--output-format=json", "--score=n", "--jobs=0", "--disable=duplicate-code",
           *extra]
    if not has_cfg(repo, ["[tool.pylint", "[pylint", "[MASTER]", "[MAIN]"],
                   [".pylintrc", "pylintrc", "pyproject.toml", "setup.cfg", "tox.ini"]):
        cmd += ["--rcfile", str(ASSETS / "pylintrc")]
    env = dict(os.environ, PYTHONPATH=os.pathsep.join([repo, os.environ.get("PYTHONPATH", "")]))
    issues = []
    for i in range(0, len(files), 150):
        r = sh(cmd + files[i:i + 150], repo, env=env)
        if r.returncode & 32 or (r.returncode and not r.stdout.strip().startswith("[")):
            raise RuntimeError("pylint failed:\n" + (r.stderr or r.stdout)[-1500:])
        for m in json.loads(r.stdout or "[]"):
            issues.append({"tool": "pylint", "path": os.path.normpath(m["path"]), "line": m["line"],
                           "col": m["column"], "code": f"{m['message-id']} {m['symbol']}", "msg": m["message"],
                           "severity": "minor" if m["symbol"] in SMELL_WARNINGS
                           else PYLINT_SEVERITY.get(m["type"], "minor")})
    return issues


# --- duplication ---------------------------------------------------------------------------------------------------
SKIP_LINE = re.compile(r"^(#.*|import .*|from \S+ import .*|[\)\]\}],?|\"\"\"|''')$")


def normalized(path):
    """(line number, normalised text) pairs; blank lines, comments, imports and lone closing brackets are skipped."""
    out, in_doc = [], False
    for i, raw in enumerate(Path(path).read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        s = raw.strip()
        if s.startswith(('"""', "'''")) and (s.count('"""') + s.count("'''")) == 1:
            in_doc = not in_doc
            continue
        if in_doc or not s or SKIP_LINE.match(s):
            continue
        out.append((i, re.sub(r"\s+", " ", s)))
    return out


def duplication(repo, files):
    """{file: set(duplicated lines)} and {file: code lines}, from identical windows of 10 normalised lines."""
    norm = {f: normalized(Path(repo) / f) for f in files}
    seen = defaultdict(list)
    for f, lines in norm.items():
        for k in range(len(lines) - DUP_WINDOW + 1):
            block = "\n".join(t for _, t in lines[k:k + DUP_WINDOW])
            seen[hashlib.sha1(block.encode(), usedforsecurity=False).hexdigest()].append((f, k))   # not crypto
    dup = defaultdict(set)
    for hits in seen.values():
        if len(hits) > 1:
            for f, k in hits:
                dup[f].update(n for n, _ in norm[f][k:k + DUP_WINDOW])
    groups = defaultdict(lambda: defaultdict(list))        # windows over the same set of files merge into one block
    for hits in seen.values():
        if len(hits) > 1:
            key = tuple(sorted({f for f, _ in hits}))
            for f, k in hits:
                groups[key][f].append((norm[f][k][0], norm[f][k + DUP_WINDOW - 1][0]))
    blocks = []
    for per_file in groups.values():
        merged = {f: _merge(spans) for f, spans in per_file.items()}
        for i in range(max(len(v) for v in merged.values())):
            blocks.append([(f, *spans[min(i, len(spans) - 1)]) for f, spans in sorted(merged.items())])
    return dup, {f: {n for n, _ in v} for f, v in norm.items()}, blocks


def _merge(spans):
    out = []
    for a, b in sorted(spans):
        if out and a <= out[-1][1] + 1:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return out


# --- coverage --------------------------------------------------------------------------------------------------
def run_coverage(repo, out_dir, test_cmd):
    xml = Path(out_dir) / "coverage.xml"
    rc = Path(out_dir) / ".coveragerc"
    rc.write_text("[run]\nbranch = False\nsource = .\nomit =\n" +
                  "".join(f"    {g}\n" for g in EXCLUDE + TEST_GLOBS + ["setup.py"]) +
                  "[report]\ninclude_namespace_packages = True\n", encoding="utf-8")
    if test_cmd:
        cmd = test_cmd.split()
    else:
        cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"]
    cmd += [f"--cov-config={rc}", "--cov=.", f"--cov-report=xml:{xml}", "--cov-report="]
    # leave no files in the repo
    r = sh(cmd, repo, env=dict(os.environ, COVERAGE_FILE=str(Path(out_dir) / ".coverage")))
    tail = "\n".join((r.stdout + r.stderr).strip().splitlines()[-15:])
    if not xml.exists():
        return {"ok": False, "tests_passed": False, "summary": tail, "lines": {}}
    lines = {}
    root = ET.parse(xml).getroot()
    srcs = [s.text for s in root.iter("source")] or [repo]
    for cls in root.iter("class"):
        fn = cls.get("filename")
        path = os.path.normpath(os.path.relpath(os.path.join(srcs[0], fn), repo)) if not os.path.isabs(fn) else \
            os.path.normpath(os.path.relpath(fn, repo))
        d = lines.setdefault(path, {})
        for ln in cls.iter("line"):
            d[int(ln.get("number"))] = int(ln.get("hits")) > 0
    return {"ok": True, "tests_passed": r.returncode == 0, "summary": tail, "lines": lines}


# --- evaluation and report -----------------------------------------------------------------------------------
def pct(a, b):
    return round(100.0 * a / b, 1) if b else None


def evaluate(args, repo):
    files = py_files(repo)
    if not files:
        return {"status": "PASS", "note": "No Python files", "conditions": [], "issues": []}
    if args.all:
        scope = {f: None for f in files}            # None = every line
        base = "(whole repo)"
    else:
        for ref in (args.commit, args.base):
            if ref:
                check_ref(repo, ref)
        base = args.commit or args.base or default_base(repo)
        scope = changed_lines(repo, base, args.commit)
    lint_files = sorted(f for f in scope if f in files)

    issues = []
    if lint_files:
        issues = run_flake8(repo, lint_files) + run_pylint(repo, lint_files)
    in_scope = lambda p, n: p in scope and (scope[p] is None or n in scope[p])   # noqa: E731
    new_issues = [i for i in issues if in_scope(i["path"], i["line"])]

    src = [f for f in files if not is_test(f)]
    dup, ncloc, blocks = duplication(repo, src)
    new_code = {f: (ncloc.get(f, set()) if scope[f] is None else ncloc.get(f, set()) & scope[f])
                for f in scope if f in ncloc}
    n_new = sum(len(v) for v in new_code.values())
    n_dup = sum(len(v & dup.get(f, set())) for f, v in new_code.items())
    dup_new = pct(n_dup, n_new) if n_new else 0.0
    dup_all = pct(sum(len(v) for v in dup.values()), sum(len(v) for v in ncloc.values()))

    cov = run_coverage(repo, args.out, args.test_cmd) if not args.no_coverage else None
    cov_new = cov_all = None
    uncovered = {}
    if cov and cov["ok"]:
        cov["lines"] = {f: v for f, v in cov["lines"].items() if f in files}      # not, say, a virtual environment
        exec_new = hit_new = 0
        for f, lines in cov["lines"].items():
            if f not in scope or is_test(f):
                continue
            want = lines if scope[f] is None else {n: h for n, h in lines.items() if n in scope[f]}
            exec_new += len(want)
            hit_new += sum(want.values())
            miss = sorted(n for n, h in want.items() if not h)
            if miss:
                uncovered[f] = miss
        cov_new = pct(hit_new, exec_new) if exec_new else None
        tot = sum(len(v) for f, v in cov["lines"].items() if not is_test(f))
        hit = sum(sum(v.values()) for f, v in cov["lines"].items() if not is_test(f))
        cov_all = pct(hit, tot)

    big_enough = n_new >= MIN_NEW_LINES or args.all
    conds = []

    def cond(name, ok, value, target, applied=True):
        conds.append({"name": name, "ok": ok or not applied, "value": value, "target": target, "applied": applied})

    cond(
        "New major issues (flake8 errors, pylint errors/warnings)",
        not [i for i in new_issues if i["severity"] == "major"],
        len([i for i in new_issues if i["severity"] == "major"]),
        "0",
    )
    cond("New minor issues (style, code smells)", not [i for i in new_issues if i["severity"] == "minor"],
         len([i for i in new_issues if i["severity"] == "minor"]), "0" if not args.allow_minor else "warn only",
         applied=not args.allow_minor)
    if cov is not None:
        cond("Tests pass", cov["tests_passed"], "yes" if cov["tests_passed"] else "NO", "yes")
        cond("Coverage on new code", cov_new is None or cov_new >= args.min_coverage,
             "-" if cov_new is None else f"{cov_new}%", f"≥ {args.min_coverage}%", applied=big_enough)
    cond("Duplication on new code", dup_new <= args.max_dup, f"{dup_new}%", f"≤ {args.max_dup}%", applied=big_enough)
    status = "PASS" if all(c["ok"] for c in conds) else "FAIL"
    return {
        "status": status,
        "base": base,
        "files": len(lint_files),
        "new_lines": n_new,
        "conditions": conds,
        "issues": sorted(new_issues, key=lambda i: (i["severity"] != "major", i["path"], i["line"])),
        "overall": {"coverage": cov_all, "duplication": dup_all, "issues_in_scope_files": len(issues)},
        "duplicate_blocks": [b for b in blocks if any(in_scope(f, a) or in_scope(f, z) for f, a, z in b)][:30],
        "uncovered": uncovered,
        "tests": cov["summary"] if cov else "",
        "small_change": not big_enough,
    }


def report_md(res):
    out = [f"# Quality gate: **{res['status']}**", ""]
    if res.get("note"):
        return "\n".join(out + [res["note"]])
    out += [f"Scope: `{res['base']}` · {res['files']} files · {res['new_lines']} new code lines"
            + (" (under 20 lines: coverage and duplication not applied)" if res["small_change"] else ""), "",
            "| Condition | Value | Target | Result |", "|---|---|---|---|"]
    for c in res["conditions"]:
        out.append(f"| {c['name']} | {c['value']} | {c['target']} | "
                   f"{'✅' if c['ok'] and c['applied'] else '➖ not applied' if not c['applied'] else '❌'} |")
    o = res["overall"]
    cov = "not measured" if o["coverage"] is None else f"{o['coverage']}%"
    out += ["", f"Whole repo: coverage {cov} · duplication {o['duplication']}%", ""]
    if res["issues"]:
        out += ["## Issues (new code)", ""]
        for i in res["issues"][:300]:
            out.append(f"- **{i['severity']}** `{i['path']}:{i['line']}` {i['code']}: {i['msg']}")
        if len(res["issues"]) > 300:
            out.append(f"- ... and {len(res['issues']) - 300} more (report.json)")
    if res["duplicate_blocks"]:
        out += ["", "## Duplicated blocks (≥10 code lines)", ""]
        for b in res["duplicate_blocks"][:15]:
            out.append("- " + " ↔ ".join(f"`{f}:{a}-{z}`" for f, a, z in b))
    if res["uncovered"]:
        out += ["", "## New lines not run by any test", ""]
        for f, ls in sorted(res["uncovered"].items(), key=lambda kv: -len(kv[1]))[:25]:
            out.append(f"- `{f}`: {len(ls)} lines ({_ranges(ls)})")
    if res["tests"]:
        out += ["", "## Test output (last lines)", "", "```", res["tests"], "```"]
    return "\n".join(out) + "\n"


def _ranges(nums):
    out, start, prev = [], None, None
    for n in nums + [None]:
        if start is None:
            start = prev = n
        elif n == prev + 1:
            prev = n
        else:
            out.append(str(start) if start == prev else f"{start}-{prev}")
            start = prev = n
    s = ", ".join(out[:12])
    return s + (" ..." if len(out) > 12 else "")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", default=".")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--base", help="changes since this ref (default: everything not yet pushed)")
    g.add_argument("--commit", help="only the code this commit introduced")
    g.add_argument("--all", action="store_true", help="treat the whole repository as new code")
    ap.add_argument("--min-coverage", type=float, default=80.0)
    ap.add_argument("--max-dup", type=float, default=3.0)
    ap.add_argument("--allow-minor", action="store_true", help="minor issues do not fail the gate (report only)")
    ap.add_argument("--no-coverage", action="store_true", help="do not run tests (quick pre-check)")
    ap.add_argument("--test-cmd", help="instead of pytest (e.g. 'python -m pytest -q tests/unit')")
    ap.add_argument("--out", help="report folder (default: a temporary folder outside the repo)")
    args = ap.parse_args()
    repo = sh(["git", "rev-parse", "--show-toplevel"], args.repo).stdout.strip()
    if not repo:
        print("Run this inside a git repository.", file=sys.stderr)
        return 2
    args.out = args.out or tempfile.mkdtemp(prefix="quality-gate-")
    Path(args.out).mkdir(parents=True, exist_ok=True)
    try:
        ensure_tools()
        res = evaluate(args, repo)
    except RuntimeError as e:
        print(f"TOOL ERROR: {e}", file=sys.stderr)
        return 2
    md = report_md(res)
    (Path(args.out) / "report.md").write_text(md, encoding="utf-8")
    (Path(args.out) / "report.json").write_text(json.dumps(res, ensure_ascii=False, indent=1), encoding="utf-8")
    head = md.split("\n## ", maxsplit=1)[0]
    print(head.rstrip())
    print(f"\nIssues: {sum(1 for i in res['issues'] if i['severity'] == 'major')} major, "
          f"{sum(1 for i in res['issues'] if i['severity'] == 'minor')} minor")
    print(f"Full report: {Path(args.out) / 'report.md'}")
    shutil.rmtree(Path(args.out) / "__pycache__", ignore_errors=True)
    return 0 if res["status"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
