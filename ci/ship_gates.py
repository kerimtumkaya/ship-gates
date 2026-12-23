#!/usr/bin/env python3
"""Ship gates as pull request checks.

    ship_gates.py code   --base <ref> [--test-cmd "python -m pytest -q tests"]
    ship_gates.py record --body <file> --head <sha>

`code` runs what a machine can decide on the lines a pull request adds: the quality gate, gitleaks, semgrep and,
when a dependency file changed, osv-scanner. `record` checks that the pull request description holds the results of
all three gates for the exact commit at its head, so an approval does not outlive the code it was given for.

Exit code: 0 PASS, 1 FAIL. A tool that is missing or crashes is a FAIL: a gate that did not run has not passed.
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

QUALITY_GATE = Path(__file__).resolve().parent.parent / "skills" / "quality-gate" / "scripts" / "quality_gate.py"
SEMGREP_CONFIGS = ("p/default", "p/secrets")
MANIFEST = re.compile(r"(^|/)(requirements[^/]*\.txt|pyproject\.toml|poetry\.lock|uv\.lock|Pipfile\.lock|"
                      r"package\.json|package-lock\.json|yarn\.lock|pnpm-lock\.yaml|go\.mod|Cargo\.lock)$")
GATES = {"quality-gate": {"PASS"}, "security-gate": {"PASS"}, "pr-review": {"ONAY", "APPROVE"}}
RECORD_LINE = re.compile(r"^[ \t]*[-*][ \t]+[*`]*([a-z-]+)[*`]*[ \t]*:[*` \t]*([A-Za-z0-9]+)(.*)", re.M)
OPEN_FINDINGS = re.compile(r"\b(maj[oö]r|min[oö]r)\b\W*(\d+)", re.I)
SHORTEST_SHA = 7
OSV_NO_PACKAGES = 128


def git(repo, *args):
    r = subprocess.run(["git", *args], cwd=repo, capture_output=True, text=True, check=False)
    if r.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)}\n{r.stderr.strip()}")
    return r.stdout


def run_tool(name, cmd, repo, nothing_to_scan=None):
    """(name, passed, note). The tool's own output goes straight to the log."""
    print(f"\n=== {name}", flush=True)
    if shutil.which(cmd[0]) is None:
        return name, False, "not installed, so it did not run"
    code = subprocess.run(cmd, cwd=repo, check=False).returncode
    if code == nothing_to_scan:
        return name, True, "nothing to scan"
    return name, code == 0, "no findings" if code == 0 else f"exit code {code}, see the log"


def quality_gate(repo, fork, test_cmd=None):
    """The gate prints a summary; when it fails, the log also gets the findings and the test output."""
    with tempfile.TemporaryDirectory() as out:
        cmd = [sys.executable, str(QUALITY_GATE), "--base", fork, "--out", out]
        if test_cmd:
            cmd += ["--test-cmd", test_cmd]
        result = run_tool("quality-gate", cmd, repo)
        details = Path(out) / "report.md"
        if not result[1] and details.exists():
            print("\n" + details.read_text(encoding="utf-8"), flush=True)
    return result


def code_checks(repo, base, test_cmd=None):
    fork = git(repo, "merge-base", "--end-of-options", base, "HEAD").strip()
    changed = [p for p in git(repo, "diff", "--name-only", "-z", fork, "HEAD").split("\0") if p]
    semgrep = ["semgrep", "scan", "--metrics=off", "--error", "--severity=ERROR", "--severity=WARNING",
               f"--baseline-commit={fork}", *(f"--config={c}" for c in SEMGREP_CONFIGS)]
    results = [
        quality_gate(repo, fork, test_cmd),
        run_tool("gitleaks", ["gitleaks", "git", f"--log-opts={fork}..HEAD", "--redact", "--no-banner", "-v"], repo),
        run_tool("semgrep", semgrep, repo),
    ]
    folders = sorted({str(Path(p).parent) for p in changed if MANIFEST.search(p) and (Path(repo) / p).is_file()})
    if folders:
        osv = ["osv-scanner", "scan", "source", *(f"./{f}" for f in folders)]
        results.append(run_tool("osv-scanner", osv, repo, nothing_to_scan=OSV_NO_PACKAGES))
    else:
        results.append(("osv-scanner", True, "not needed: no dependency file changed"))
    return results


def open_findings_check(lines):
    counts = [{k.lower().replace("ö", "o"): int(n) for k, n in OPEN_FINDINGS.findall(line)} for line in lines]
    if not counts or any(set(c) != {"major", "minor"} for c in counts):
        return "open findings", False, "the pr-review line needs 'major 0, minor 0'"
    return ("open findings", not any(sum(c.values()) for c in counts),
            "; ".join(f"major {c['major']}, minor {c['minor']}" for c in counts))


def record_checks(body, head):
    """Reads lines such as `- pr-review: ONAY, major 0, minor 0` and `- commit: 1a2b3c4`. The review reports how many
    findings are still open. When a gate has several lines, all of them have to pass."""
    text = re.sub(r"<!--.*?-->", "", body, flags=re.S)
    found, reviews = {}, []
    for name, value, rest in RECORD_LINE.findall(text):
        found.setdefault(name, []).append(value)
        if name == "pr-review":
            reviews.append(rest)
    results = []
    for gate, accepted in GATES.items():
        values = found.get(gate, [])
        note = ", ".join(values) if values else f"no '- {gate}: {min(accepted)}' line in the description"
        results.append((gate, bool(values) and all(v in accepted for v in values), note))
    results.append(open_findings_check(reviews))
    shas = found.get("commit", [])
    current = bool(shas) and all(len(s) >= SHORTEST_SHA and head.startswith(s.lower()) for s in shas)
    note = f"recorded for {', '.join(shas) or 'no commit'}, head is {head[:12]}"
    return results + [("commit", current, note)]


def report(title, results):
    ok = all(passed for _, passed, _ in results)
    lines = [f"## {title}: {'PASS' if ok else 'FAIL'}", "", "| Check | Result | Note |", "|---|---|---|"]
    lines += [f"| {name} | {'✅' if passed else '❌'} | {note} |" for name, passed, note in results]
    text = "\n".join(lines) + "\n"
    print("\n" + text)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as f:
            f.write(text)
    return 0 if ok else 1


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command", required=True)
    code = sub.add_parser("code", help="check the code a pull request adds")
    code.add_argument("--base", required=True, help="the branch the pull request goes into, e.g. origin/main")
    code.add_argument("--test-cmd", help="passed to the quality gate (default: pytest)")
    code.add_argument("--repo", default=".")
    record = sub.add_parser("record", help="check the gate results in the pull request description")
    record.add_argument("--body", required=True, type=Path, help="file holding the description")
    record.add_argument("--head", required=True, help="full commit id at the head of the pull request")
    args = ap.parse_args(argv)
    if args.command == "record":
        return report("Ship gates record", record_checks(args.body.read_text(encoding="utf-8"), args.head))
    try:
        return report("Ship gates code", code_checks(args.repo, args.base, args.test_cmd))
    except RuntimeError as e:
        print(f"TOOL ERROR: {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
