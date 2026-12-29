#!/usr/bin/env python3
"""Pre-checks for the mistakes that keep coming back, run before the quality gate.

    preflight.py                         # what the unpushed changes add (committed or not)
    preflight.py --base origin/main      # what is new since this ref
    preflight.py --all                   # everything in the repository
    preflight.py --all --only packages --only manifests   # dependencies only (for a scheduled run)

Checks:
  packages   dependencies with a known vulnerability, at the locked or the oldest allowed version
  manifests  dependencies the scanner cannot see: no list, no version, no lock file
  leaks      an HTTP error printed or logged although its URL holds a secret (a webhook address, a token)
  files      build output or secrets files tracked by git
  swallowed  a broad except that hides the error: no log, no re-raise, no reason written beside it
  exits      a check script that prints FAIL and still ends with exit code 0, so CI shows it green
  js         JavaScript and TypeScript: ESLint, duplication and Vitest coverage (see js_checks.py)

With a base, only what the change adds blocks; what was there before is listed as a note. The exception is a
dependency file the change touches: everything known about its packages blocks. A vulnerability without a fixed version
is always a note. A package of your own that no index knows is named in pyproject.toml:

    [tool.ship-gates]
    local-packages = ["my-engine"]

 Exit code: 0 PASS, 1 FAIL, 2 tool error (a check that could not run has not passed).
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import subprocess
import sys
import tarfile
import tempfile
import tokenize
import tomllib
from io import BytesIO, StringIO
from pathlib import Path

from findings import Finding, sh, tracked
from js_checks import check_js

PYTHON_LOCKS = {"uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock"}
JS_LOCKS = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml"}
LOCKS = PYTHON_LOCKS | JS_LOCKS | {"go.mod", "Cargo.lock"}
REQUIREMENTS = re.compile(r"^requirements[^/]*\.txt$")
PYTHON_LISTS = {"pyproject.toml", "setup.py", "setup.cfg", "Pipfile", "environment.yml"}
REQUIREMENT = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(.*)$")
LOWER_BOUND = re.compile(r"(?:===?|~=|>=?)\s*v?([0-9][0-9A-Za-z.!+-]*)")
LOW_SEVERITY = 4.0       # CVSS: under this a vulnerability is a note
JUNK = re.compile(r"(^|/)(__pycache__|node_modules|\.venv)/|\.py[co]$|(^|/)\.env(\.(local|production|development))?$")


# --- packages and manifests -----------------------------------------------------------------------------------
def requirement_lines(path):
    """The requirement strings of a requirements file or of pyproject.toml."""
    text = path.read_text(encoding="utf-8", errors="replace")
    if path.name != "pyproject.toml":
        return [line.split(" #")[0].strip() for line in text.replace("\\\n", " ").splitlines()
                if line.strip() and not line.strip().startswith(("#", "-"))]
    data = tomllib.loads(text)
    project = data.get("project", {})
    local = {n.lower() for n in data.get("tool", {}).get("ship-gates", {}).get("local-packages", [])}
    groups = [project.get("dependencies", []), *project.get("optional-dependencies", {}).values(),
              *data.get("dependency-groups", {}).values()]
    return [r for group in groups for r in group if isinstance(r, str) and package_name(r).lower() not in local]


def package_name(requirement):
    m = REQUIREMENT.match(requirement)
    return m.group(1) if m else ""


def oldest_allowed(requirement):
    """('lxml', '4.9') for 'lxml>=4.9,<6'; the version is None without a lower bound. None for a URL or a path."""
    m = REQUIREMENT.match(requirement.split(";")[0].split(" --")[0].strip())
    if not m or "://" in requirement or m.group(2).startswith(("@", "/")):
        return None
    bounds = LOWER_BOUND.findall(m.group(2))
    return m.group(1), bounds[0].rstrip(".") if bounds else None


def python_manifests(files):
    """Requirements files, and each pyproject.toml that has no lock file beside it."""
    folders_with_lock = {str(Path(f).parent) for f in files if Path(f).name in PYTHON_LOCKS}
    return [f for f in files if REQUIREMENTS.match(Path(f).name)
            or (Path(f).name == "pyproject.toml" and str(Path(f).parent) not in folders_with_lock)]


def third_party_imports(root, files):
    local = {part for f in files if f.endswith(".py") for part in Path(f).with_suffix("").parts}
    names = set()
    for f in files:
        if not f.endswith(".py"):
            continue
        for node in ast.walk(parse(root / f)):
            if isinstance(node, ast.Import):
                names.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                names.add(node.module.split(".")[0])
    return names - set(sys.stdlib_module_names) - local


def check_manifests(root, files):
    out = []
    for f in python_manifests(files):
        for name, version in filter(None, map(oldest_allowed, requirement_lines(root / f))):
            if version is None:
                out.append(Finding("manifests", f, name, f"{name} has no version, so it cannot be scanned: "
                                   f"write the oldest version you support ({name}>=...)"))
    has_list = any(REQUIREMENTS.match(Path(f).name) or Path(f).name in PYTHON_LISTS | PYTHON_LOCKS for f in files)
    if not has_list:
        missing = sorted(third_party_imports(root, files))
        if missing:
            out.append(Finding("manifests", ".", "no-list", "Python code without a dependency list (requirements.txt "
                               f"or pyproject.toml); it imports {', '.join(missing[:8])}"))
    locked = [Path(f).parent for f in files if Path(f).name in JS_LOCKS]
    for f in files:
        if Path(f).name != "package.json" or any(p == Path(f).parent or p in Path(f).parents for p in locked):
            continue
        data = json.loads((root / f).read_text(encoding="utf-8"))
        if data.get("dependencies") or data.get("devDependencies"):
            out.append(Finding("manifests", f, "no-lock", "package.json without a lock file: the installed versions "
                               "are unknown"))
    return out


def scan_targets(root, files, work):
    """{path given to osv-scanner: manifest}. osv-scanner skips ranges such as '>=2,<3' without a word and does not
    read pyproject.toml, so Python lists are rewritten with the oldest allowed version of each package."""
    targets = {str(root / f): f for f in files if Path(f).name in LOCKS}
    for i, f in enumerate(python_manifests(files)):
        pins = [f"{p[0]}=={p[1]}" for p in map(oldest_allowed, requirement_lines(root / f)) if p and p[1]]
        if pins:
            pinned = Path(work) / str(i) / "requirements.txt"
            pinned.parent.mkdir()
            pinned.write_text("\n".join(pins) + "\n", encoding="utf-8")
            targets[str(pinned)] = f
    return targets


def fixed_version(vulnerability, package):
    """The highest version named as a fix for this package, or None when there is no fix yet."""
    fixes = [event["fixed"] for affected in vulnerability.get("affected", [])
             if affected.get("package", {}).get("name", "").lower() == package.lower()
             for r in affected.get("ranges", []) if r.get("type") != "GIT"
             for event in r.get("events", []) if "fixed" in event]
    return max(fixes, key=version_key, default=None)


def version_key(version):
    return [int(n) for n in re.findall(r"\d+", version)]


def package_findings(manifest, entry):
    name, version = entry["package"]["name"], entry["package"]["version"]
    by_id = {v["id"]: v for v in entry.get("vulnerabilities", [])}
    out = []
    for group in entry.get("groups", []):
        fixes = [fixed_version(by_id[i], name) for i in group["ids"] if i in by_id]
        fix = max(filter(None, fixes), key=version_key, default=None)
        score = float(group.get("max_severity") or 0)              # 0: not rated, which is not the same as harmless
        advisory = next((a for a in group.get("aliases", []) if a.startswith("CVE-")), group["ids"][0])
        out.append(Finding("packages", manifest, f"{name}:{group['ids'][0]}", advisory, package=f"{name} {version}",
                           advisory=advisory, score=score, fix=fix,
                           blocks=bool(fix) and not 0 < score < LOW_SEVERITY))
    return out


def check_packages(root, files):
    with tempfile.TemporaryDirectory() as work:
        targets = scan_targets(root, files, work)
        if not targets:
            return []
        cmd = ["osv-scanner", "scan", "source", "--no-resolve", "--format=json", "--all-packages"]
        accepted = root / "osv-scanner.toml"
        if accepted.exists():
            cmd.append(f"--config={accepted}")
        for path in targets:
            kind = "requirements.txt" if path.endswith(".txt") else ""
            cmd += ["-L", f"{kind}:{path}"]
        r = sh(cmd, root)
        if r.returncode not in (0, 1):
            raise RuntimeError(f"osv-scanner failed (exit code {r.returncode}):\n{r.stderr.strip()[-1500:]}")
    out, seen = [], set()
    for source in json.loads(r.stdout)["results"]:
        manifest = targets[source["source"]["path"]]
        if source["packages"]:
            seen.add(manifest)
        for entry in source["packages"]:
            out += package_findings(manifest, entry)
    return out + [Finding("packages", m, "nothing-read", "the scanner read no package from this file, so a clean "
                          "result means nothing") for m in sorted(set(targets.values()) - seen)]


# --- secrets in error messages --------------------------------------------------------------------------------
SECRET = re.compile(r"webhook|hook|token|secret|passw|api_?key|(^|_)key$", re.I)
HTTP_MODULES = {"requests", "httpx", "session", "client", "http"}
HTTP_CALLS = {"get", "post", "put", "patch", "delete", "head", "request", "urlopen"}
HARMLESS = {"type", "isinstance"}


def parse(path):
    try:
        return ast.parse(path.read_text(encoding="utf-8", errors="replace"))
    except SyntaxError:                       # the quality gate reports these
        return ast.Module(body=[], type_ignores=[])


def names_in(node):
    return {n.id if isinstance(n, ast.Name) else n.attr if isinstance(n, ast.Attribute) else n.value
            for n in ast.walk(node) if isinstance(n, (ast.Name, ast.Attribute))
            or (isinstance(n, ast.Constant) and isinstance(n.value, str) and len(n.value) < 40)}


def is_http_call(node):
    if not isinstance(node, ast.Call):
        return False
    f = node.func
    if isinstance(f, ast.Name):
        return f.id == "urlopen"
    if not isinstance(f, ast.Attribute) or f.attr not in HTTP_CALLS:
        return False
    owner = f.value.attr if isinstance(f.value, ast.Attribute) else getattr(f.value, "id", "")
    return f.attr == "urlopen" or owner.lower().strip("_") in HTTP_MODULES


def url_holds_secret(call, assigned):
    """Whether the URL or the query of this call is built from something named like a secret."""
    parts = call.args[:2] + [k.value for k in call.keywords if k.arg in ("url", "params")]
    names = set().union(*(names_in(p) for p in parts)) if parts else set()
    for name in list(names):
        names |= assigned.get(name, set())
    return any(SECRET.search(n) for n in names)


def prints_error(handler):
    """The first line in the handler that turns the exception itself into text."""
    parents = {child: node for node in ast.walk(handler) for child in ast.iter_child_nodes(node)}
    for node in ast.walk(handler):
        if isinstance(node, ast.Call) and getattr(node.func, "attr", "") in ("exception", "format_exc", "print_exc"):
            return node.lineno
        if isinstance(node, ast.Name) and node.id == handler.name:
            parent = parents[node]
            harmless = isinstance(parent, ast.Call) and getattr(parent.func, "id", "") in HARMLESS
            if isinstance(parent, (ast.Call, ast.FormattedValue, ast.BinOp)) and not harmless:
                return node.lineno
    return None


def check_leaks(root, files):
    out = []
    for f in (f for f in files if f.endswith(".py")):
        tree = parse(root / f)
        assigned = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        assigned.setdefault(target.id, set()).update(names_in(node.value))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Try):
                continue
            calls = [c for part in node.body for c in ast.walk(part) if is_http_call(c)]
            if not any(url_holds_secret(c, assigned) for c in calls):
                continue
            for line in filter(None, map(prints_error, node.handlers)):
                source = (root / f).read_text(encoding="utf-8", errors="replace").splitlines()[line - 1].strip()
                out.append(Finding("leaks", f, source, "this error text can hold the request URL and the secret in "
                                   "it: write type(e).__name__ or the status code instead", line=line))
    return out


# --- errors that disappear ------------------------------------------------------------------------------------
BROAD = {"Exception", "BaseException"}
TOOL_COMMENT = re.compile(r"(?:\b(?:noqa|nosec|nosemgrep)\b|\b(?:type|pragma|pylint|fmt|ruff):)"
                          r".*?(?= - |[#(—]|$)", re.I)
EMPTY_CALLS = {"dict", "list", "set", "tuple", "DataFrame", "Series"}


def reasons(path):
    """Line numbers with a comment that says something. A comment that only silences a tool is not a reason;
    `# noqa: BLE001 - why` is one."""
    text = path.read_text(encoding="utf-8", errors="replace")
    return {t.start[0] for t in tokenize.generate_tokens(StringIO(text).readline)
            if t.type == tokenize.COMMENT and re.search(r"\w", TOOL_COMMENT.sub("", t.string))}


def is_broad(kind):
    """`except:`, `except Exception:`, or a tuple that holds one of these."""
    kinds = kind.elts if isinstance(kind, ast.Tuple) else [kind]
    return any(k is None or getattr(k, "id", getattr(k, "attr", "")) in BROAD for k in kinds)


def is_empty(value):
    """None, a constant or an empty container: to the caller it looks like a normal answer."""
    if isinstance(value, (ast.List, ast.Tuple, ast.Set)):
        return all(map(is_empty, value.elts))
    if isinstance(value, ast.Dict):
        return not value.keys
    if isinstance(value, ast.Call):
        return not value.args and not value.keywords and \
            getattr(value.func, "id", getattr(value.func, "attr", "")) in EMPTY_CALLS
    return value is None or isinstance(value, ast.Constant)


def is_silent(statement):
    if isinstance(statement, ast.Return):
        return is_empty(statement.value)
    return isinstance(statement, (ast.Pass, ast.Continue, ast.Break)) or \
        isinstance(statement, ast.Expr) and isinstance(statement.value, ast.Constant)


def swallows(node):
    """Whether this node drops every error: a broad handler that does nothing, or suppress(Exception)."""
    if isinstance(node, ast.ExceptHandler):
        return is_broad(node.type) and all(map(is_silent, node.body))
    if isinstance(node, ast.Call) and getattr(node.func, "id", getattr(node.func, "attr", "")) == "suppress":
        return any(map(is_broad, node.args))
    return False


def check_swallowed(root, files):
    out = []
    for f in (f for f in files if f.endswith(".py")):
        found = [node for node in ast.walk(parse(root / f)) if swallows(node)]
        explained = reasons(root / f) if found else set()
        out += [Finding("swallowed", f, ast.unparse(node), "this hides every error, so a failure looks like an empty "
                        "result: log it, show the result as unknown, or write the reason in a comment here",
                        line=node.lineno)
                for node in found if not explained & set(range(node.lineno, node.end_lineno + 1))]
    return out


# --- tracked files that do not belong in git ------------------------------------------------------------------
def check_files(root, files):
    ours = (root / ".git").exists()                    # the exported base is not a repository; all of it was tracked
    untracked = set(sh(["git", "ls-files", "-o", "-z"], root).stdout.split("\0")) if ours else set()
    folders = {}
    for f in (f for f in files if f not in untracked):
        m = JUNK.search(f)
        if m:
            folders.setdefault(f[:m.end()].rstrip("/") if m.group(2) else f, []).append(f)
    return [Finding("files", path, "tracked", f"tracked by git ({len(inside)} file{'s' * (len(inside) > 1)}): "
                    "git rm --cached it and add it to .gitignore") for path, inside in sorted(folders.items())]


# --- check scripts that cannot fail ---------------------------------------------------------------------------
PRINTS_FAIL = re.compile(r"\b(?:print|console\.\w+)\(.*\bFAIL(?:ED)?\b")
CAN_FAIL = re.compile(r"\bsys\.exit\b|\bSystemExit\b|\bprocess\.exit|\bassert\b|\braise\b|\bthrow\b|\bexit\(")


def check_exits(root, files):
    out = []
    for f in (f for f in files if f.endswith((".py", ".js", ".mjs", ".cjs", ".ts"))):
        text = (root / f).read_text(encoding="utf-8", errors="replace")
        lines = [n for n, line in enumerate(text.splitlines(), 1) if PRINTS_FAIL.search(line)]
        if lines and not CAN_FAIL.search(text):
            out.append(Finding("exits", f, "always-0", "prints FAIL but always ends with exit code 0, so CI shows it "
                               "green: exit with 1 when something failed", line=lines[0]))
    return out


# --- scope and report -----------------------------------------------------------------------------------------
CHECKS = {"packages": check_packages, "manifests": check_manifests, "leaks": check_leaks, "swallowed": check_swallowed,
          "files": check_files, "exits": check_exits}


def resolve(repo, ref):
    if ref.startswith("-"):
        raise RuntimeError(f"Not a valid git ref: {ref!r}")
    r = sh(["git", "merge-base", "--end-of-options", ref, "HEAD"], repo)
    if r.returncode != 0:
        raise RuntimeError(f"Not a valid git ref: {ref!r}\n{r.stderr.strip()}")
    return r.stdout.strip()


def default_base(repo):
    upstream = sh(["git", "rev-parse", "--abbrev-ref", "--symbolic-full-name", "@{u}"], repo)
    return resolve(repo, upstream.stdout.strip() if upstream.returncode == 0 else "HEAD")


def export(repo, commit, target):
    """The files of a commit, without touching the working tree."""
    r = subprocess.run(["git", "archive", "--format=tar", commit], cwd=repo, capture_output=True, check=False)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.decode(errors="replace").strip())
    with tarfile.open(fileobj=BytesIO(r.stdout)) as tar:
        files = [m for m in tar.getmembers() if m.isfile()]            # no links: they may point outside
        tar.extractall(target, members=files, filter="data")
        return sorted(m.name for m in files)


def new_since(findings, before):
    """Findings already in the base stop blocking, unless their value (such as complexity) or their number grew."""
    known = {}
    for f in sorted(before, key=lambda f: f.value):
        known.setdefault(f.identity, []).append(f.value)
    for f in sorted(findings, key=lambda f: -f.value):
        values = known.get(f.identity)
        if values and f.value <= values.pop():
            f.blocks, f.old = False, True


def touched_files(repo, base):
    return set(sh(["git", "diff", "--name-only", "-z", base], repo).stdout.split("\0"))


def run_checks(repo, base, only=None):
    """All findings. `only` is a list of check names; without it every check runs."""
    files = tracked(repo)
    only = only or [*CHECKS, "js"]
    wanted = [check for name, check in CHECKS.items() if name in only]
    findings = [f for check in wanted for f in check(repo, files)]
    if base and findings:
        with tempfile.TemporaryDirectory() as old:
            names = export(repo, base, old)
            before = [f for check in wanted for f in check(Path(old), names)]
        touched = touched_files(repo, base)
        new_since([f for f in findings if f.check != "packages" or f.path not in touched], before)
    if "js" in only:
        found, before = check_js(repo, files, base, export)
        new_since(found, before)
        findings += found
    return findings


def by_package(findings):
    """One line per package instead of one per vulnerability: the worst score and the version that fixes them all."""
    groups, out = {}, []
    for f in findings:
        if f.check != "packages" or not f.package:
            out.append(str(f))
            continue
        groups.setdefault((f.path, f.package), []).append(f)
    for (path, package), found in groups.items():
        worst = max(found, key=lambda f: f.score)
        fixes = [f.fix for f in found if f.fix]
        advice = f"update to {max(fixes, key=version_key)}" if fixes else "no fix yet"
        out.append(f"- **packages** `{path}` {package}: {len(found)} known, worst {worst.advisory} "
                   f"(CVSS {worst.score or 'not rated'}); {advice}{' (already there)' if worst.old else ''}")
    return out


def report(findings, scope):
    blocking = by_package([f for f in findings if f.blocks])
    notes = by_package([f for f in findings if not f.blocks])
    out = [f"# Preflight: **{'FAIL' if blocking else 'PASS'}**", "", f"Scope: {scope}", ""]
    if blocking:
        out += [f"## To fix ({len(blocking)})", "", *blocking, ""]
    if notes:
        out += [f"## Notes, not blocking ({len(notes)})", "", *notes[:60]]
        out += [f"- ... and {len(notes) - 60} more"] if len(notes) > 60 else []
    return "\n".join(out).rstrip() + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", default=".")
    scope = ap.add_mutually_exclusive_group()
    scope.add_argument("--base", help="what is new since this ref (default: everything not yet pushed)")
    scope.add_argument("--all", action="store_true", help="every finding in the repository blocks")
    ap.add_argument("--only", action="append", choices=[*CHECKS, "js"], help="run this check only (repeatable)")
    args = ap.parse_args(argv)
    top = sh(["git", "rev-parse", "--show-toplevel"], args.repo)
    if top.returncode != 0:
        print("Run this inside a git repository.", file=sys.stderr)
        return 2
    repo = Path(top.stdout.strip())
    try:
        base = None if args.all else resolve(repo, args.base) if args.base else default_base(repo)
        findings = run_checks(repo, base, args.only)
    except (RuntimeError, OSError, ValueError) as e:
        print(f"TOOL ERROR: {e}", file=sys.stderr)
        return 2
    print(report(findings, f"new since `{base[:12]}`" if base else "whole repository"))
    return 1 if any(f.blocks for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
