"""JavaScript and TypeScript, which the quality gate's Python tools do not measure.

ESLint (bug rules and complexity <= 15) with a configuration of its own, duplication with the quality gate's own
measure, and Vitest coverage of new lines in packages that use Vitest. Needs node and npm.
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import sys
import tempfile
from pathlib import Path

from findings import Finding, sh

SKILLS = Path(__file__).resolve().parents[2]
ESLINT = Path(__file__).resolve().parent.parent / "assets" / "eslint"
CACHE = Path.home() / ".cache" / "ship-gates"
EXTENSIONS = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx", ".astro")
PATTERNS = [f"*{e}" for e in EXTENSIONS]
GLOB_SIGNS = re.compile(r"[\[\](){}!*+@|]")       # as in src/pages/[slug].ts; "?" matches any one character
TEST_FILE = re.compile(r"(^|/)(tests?|__tests__|e2e)/|\.(test|spec)\.")
NOT_MEASURED = re.compile(r"\.astro$|\.d\.[cm]?ts$|(^|/)[^/]*\.config\.[^/]+$")          # by the coverage check
BUNDLED_LINE = 1000                  # a line this long is build output, not something a person wrote
MAX_DUPLICATION, MIN_COVERAGE, MIN_NEW_LINES = 3.0, 80.0, 20
COMPLEXITY = re.compile(r"^(.*?) has a complexity of (\d+)")


def quality_gate():
    folder = SKILLS / "quality-gate" / "scripts"
    if not (folder / "quality_gate.py").exists():
        raise RuntimeError(f"The quality-gate skill has to be next to preflight ({folder} is missing)")
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))
    import quality_gate as module
    return module


def source_files(root, files):
    def written_by_hand(f):
        text = (root / f).read_text(encoding="utf-8", errors="replace")
        return all(len(line) < BUNDLED_LINE for line in text.splitlines())
    return [f for f in files if f.endswith(EXTENSIONS) and "node_modules/" not in f and written_by_hand(f)]


# --- ESLint ---------------------------------------------------------------------------------------------------
def eslint_folder():
    """ESLint and its parsers, installed once per lock file outside the repository."""
    lock = (ESLINT / "package-lock.json").read_bytes()
    folder = CACHE / f"eslint-{hashlib.sha256(lock).hexdigest()[:12]}"
    if not (folder / "node_modules" / ".bin" / "eslint").exists():
        shutil.copytree(ESLINT, folder, dirs_exist_ok=True)
        r = sh(["npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"], folder)
        if r.returncode != 0:
            raise RuntimeError(f"npm ci failed for ESLint:\n{r.stderr.strip()[-800:]}")
    shutil.copy(ESLINT / "eslint.config.mjs", folder)
    return folder


def lint(root, files):
    if not files:
        return []
    folder = eslint_folder()
    out = []
    for i in range(0, len(files), 200):
        r = sh([str(folder / "node_modules" / ".bin" / "eslint"), "--config", str(folder / "eslint.config.mjs"),
                "--no-warn-ignored", "--format=json", "--", *files[i:i + 200]], root)
        if r.returncode not in (0, 1):
            raise RuntimeError(f"ESLint failed:\n{(r.stderr or r.stdout).strip()[-800:]}")
        for result in json.loads(r.stdout):
            path = str(Path(result["filePath"]).relative_to(Path(root).resolve()))
            source = (Path(root) / path).read_text(encoding="utf-8", errors="replace").splitlines()
            out += [lint_finding(path, m, source) for m in result["messages"]]
    return out


def lint_finding(path, message, source):
    line, text = message.get("line") or 0, message["message"]
    m = COMPLEXITY.match(text)
    if m:
        return Finding("js", path, f"complexity:{m.group(1)}", f"{m.group(1)} has a complexity of {m.group(2)}, the "
                       "limit is 15: split it", line=line, value=int(m.group(2)))
    code = source[line - 1].strip() if 0 < line <= len(source) else ""
    return Finding("js", path, f"{message['ruleId']}:{code}", f"{text} ({message['ruleId']})", line=line)


# --- duplication and coverage ---------------------------------------------------------------------------------
def percent(part, whole):
    return round(100.0 * part / whole, 1) if whole else 0.0


def duplication(root, files, new):
    """The share of new code lines that also stand somewhere else, measured like the Python quality gate."""
    copied, code, blocks = quality_gate().duplication(root, files)
    lines = {f: code[f] & new[f] if new is not None else code[f] for f in files if new is None or f in new}
    total = sum(map(len, lines.values()))
    share = percent(sum(len(v & copied.get(f, set())) for f, v in lines.items()), total)
    if share <= MAX_DUPLICATION or (new is not None and total < MIN_NEW_LINES):
        return []
    touched = [b for b in blocks if any(lines.get(f, set()) & set(range(a, z + 1)) for f, a, z in b)]
    where = "; ".join(" = ".join(f"{f}:{a}-{z}" for f, a, z in b) for b in touched[:5])
    return [Finding("js", ".", "duplication", f"{share}% of the code is duplicated, the limit is {MAX_DUPLICATION}%: "
                    f"{where}")]


def package_of(root, path):
    return next((p for p in Path(path).parents if (root / p / "package.json").exists()), None)


def vitest_report(folder, sources, out):
    """Runs the package's tests and measures these source files.
    Returns (tests passed, last output lines, {absolute path: {line: run by a test}})."""
    if not (folder / "node_modules").exists():
        r = sh(["npm", "ci", "--no-audit", "--no-fund"], folder)
        if r.returncode != 0:
            raise RuntimeError(f"npm ci failed in {folder.name}:\n{r.stderr.strip()[-800:]}")
    version = json.loads((folder / "node_modules" / "vitest" / "package.json").read_text(encoding="utf-8"))["version"]
    if not (folder / "node_modules" / "@vitest" / "coverage-v8").exists():
        r = sh(["npm", "install", "--no-save", "--no-audit", "--no-fund", f"@vitest/coverage-v8@{version}"], folder)
        if r.returncode != 0:
            raise RuntimeError(f"Could not install @vitest/coverage-v8:\n{r.stderr.strip()[-800:]}")
    measured = [f"--coverage.include={GLOB_SIGNS.sub('?', f)}" for f in sources]
    r = sh([str(folder / "node_modules" / ".bin" / "vitest"), "run", "--coverage.enabled", "--coverage.provider=v8",
            "--coverage.reporter=json", "--coverage.reportOnFailure", f"--coverage.reportsDirectory={out}", *measured],
           folder)
    data = Path(out) / "coverage-final.json"
    if not data.exists():
        raise RuntimeError(f"Vitest wrote no coverage in {folder.name}:\n{(r.stdout + r.stderr).strip()[-1500:]}")
    lines = {}
    for path, entry in json.loads(data.read_text(encoding="utf-8")).items():
        hit = lines.setdefault(path, {})
        for key, place in entry["statementMap"].items():
            n = place["start"]["line"]
            hit[n] = hit.get(n, False) or entry["s"][key] > 0
    return r.returncode == 0, "\n".join((r.stdout + r.stderr).strip().splitlines()[-25:]), lines


def coverage(root, files, new):
    packages, out = {}, []
    for f in files:
        if (new is None or f in new) and not TEST_FILE.search(f) and not NOT_MEASURED.search(f):
            packages.setdefault(package_of(root, f), []).append(f)
    loose = packages.pop(None, [])
    if loose:
        out.append(Finding("js", ".", "no-package", "coverage is not measured for JavaScript outside a package: "
                           f"{', '.join(loose[:6])}", blocks=False))
    for package, sources in sorted(packages.items()):
        data = json.loads((root / package / "package.json").read_text(encoding="utf-8"))
        name = str(package / "package.json")
        if "vitest" not in {**data.get("dependencies", {}), **data.get("devDependencies", {})}:
            out.append(Finding("js", name, "no-coverage", "coverage is not measured here: the package does not use "
                               "Vitest", blocks=False))
            continue
        with tempfile.TemporaryDirectory() as tmp:
            names = [str(Path(f).relative_to(package)) for f in sources]
            passed, tail, lines = vitest_report(root / package, names, tmp)
        if not passed:
            out.append(Finding("js", name, "tests", f"the tests fail:\n```\n{tail}\n```"))
        out += low_coverage(root, name, lines, new)
    return out


def low_coverage(root, name, lines, new):
    wanted = {}
    for path, hits in lines.items():
        f = str(Path(path).resolve().relative_to(Path(root).resolve()))
        wanted[f] = {n: h for n, h in hits.items() if new is None or n in new.get(f, set())}
    total = sum(map(len, wanted.values()))
    share = percent(sum(sum(h.values()) for h in wanted.values()), total)
    if not total or share >= MIN_COVERAGE or (new is not None and total < MIN_NEW_LINES):
        return []
    missing = sorted(((sum(not h for h in hits.values()), f) for f, hits in wanted.items()), reverse=True)
    where = ", ".join(f"{f} ({n} lines)" for n, f in missing[:6] if n)
    return [Finding("js", name, "coverage", f"the tests cover {share}% of the code, the target is {MIN_COVERAGE}%; "
                    f"not covered: {where}")]


def check_js(repo, files, base, export):
    """Everything for JavaScript and TypeScript. `export(repo, commit, folder)` writes out the files of a commit."""
    sources = source_files(repo, files)
    new = quality_gate().changed_lines(repo, base, patterns=PATTERNS) if base else None
    touched = [f for f in sources if new is None or f in new]
    if not touched:
        return [], []
    before = []
    findings = lint(repo, touched)
    if base and findings:
        with tempfile.TemporaryDirectory() as old:
            names = set(export(repo, base, old))
            before = lint(Path(old), [f for f in touched if f in names])
    code = [f for f in sources if not TEST_FILE.search(f)]
    return findings + duplication(repo, code, new) + coverage(repo, sources, new), before
