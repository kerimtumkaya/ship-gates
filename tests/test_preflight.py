"""preflight.py and js_checks.py. osv-scanner, npm and Vitest are stand-ins; ESLint is the real one."""
import json
import os
import re
import shutil
import subprocess
import sys

import pytest

from conftest import SKILLS, block, load

SCRIPTS = SKILLS / "preflight" / "scripts"
OSV = '''#!{python}
import json, pathlib, sys
known = json.loads(pathlib.Path({known!r}).read_text())
results = []
for arg in sys.argv:
    if not arg.startswith((":", "requirements.txt:")):
        continue
    path = arg.split(":", 1)[1]
    packages = []
    for line in pathlib.Path(path).read_text().splitlines():
        name, _, version = line.partition("==")
        if version:
            hit = known.get(name, {{}})
            packages.append({{"package": {{"name": name, "version": version}}, **hit}})
    results.append({{"source": {{"path": path}}, "packages": packages}})
print(json.dumps({{"results": results}}))
sys.exit({code})
'''


def known(name, score, fixed=None):
    events = [{"introduced": "0"}] + ([{"fixed": v} for v in fixed] if fixed else [])
    return {name: {"groups": [{"ids": ["GHSA-1"], "aliases": ["GHSA-1", "CVE-2030-1"], "max_severity": score}],
                   "vulnerabilities": [{"id": "GHSA-1", "affected": [
                       {"package": {"name": name}, "ranges": [{"type": "ECOSYSTEM", "events": events}]}]}]}}


@pytest.fixture(scope="module")
def modules():
    sys.path.insert(0, str(SCRIPTS))
    return load("preflight", SCRIPTS / "preflight.py"), sys.modules["js_checks"]


@pytest.fixture
def pf(modules):
    return modules[0]


@pytest.fixture
def js(modules):
    return modules[1]


@pytest.fixture
def osv(tmp_path, monkeypatch):
    """A stand-in scanner that knows the vulnerabilities it is given and reads only pinned versions."""
    folder = tmp_path / "bin"
    folder.mkdir()
    monkeypatch.setenv("PATH", f"{folder}{os.pathsep}{os.environ['PATH']}")

    def setup(vulnerable=None, code=0):
        (folder / "known.json").write_text(json.dumps(vulnerable or {}))
        tool = folder / "osv-scanner"
        tool.write_text(OSV.format(python=sys.executable, known=str(folder / "known.json"), code=code))
        tool.chmod(0o755)
    setup()
    return setup


def run(pf, repo, *args):
    return pf.main(["--repo", str(repo.path), *args])


def found(pf, repo, check):
    return pf.run_checks(repo.path, None, [check])


# --- packages and manifests -----------------------------------------------------------------------------------
@pytest.mark.parametrize("requirement, expected", [
    ("lxml>=4.9,<6", ("lxml", "4.9")), ("a[x]==1.2; python_version>'3'", ("a", "1.2")), ("b~=2.0", ("b", "2.0")),
    ("c", ("c", None)), ("d<3", ("d", None)), ("e @ https://example.com/e.whl", None), ("./local", None),
])
def test_oldest_allowed_version(pf, requirement, expected):
    assert pf.oldest_allowed(requirement) == expected


def test_ranges_and_pyproject_are_scanned_at_the_oldest_version(pf, repo, osv, capsys):
    osv(known("lxml", "7.5", ["6.1.0", "5.9"]))
    repo.write("requirements.txt", "# list\n-r other.txt\nlxml>=4.9,<6\n")
    repo.write("app/pyproject.toml", '[project]\ndependencies = ["lxml>=5"]\n'
                                     '[dependency-groups]\ndev = ["pytest>=9"]\n')
    repo.commit()
    assert run(pf, repo, "--all", "--only", "packages") == 1
    out = capsys.readouterr().out
    assert "`requirements.txt` lxml 4.9: 1 known, worst CVE-2030-1 (CVSS 7.5); update to 6.1.0" in out
    assert "`app/pyproject.toml` lxml 5" in out


def test_low_severity_and_missing_fix_are_notes(pf, repo, osv, capsys):
    osv({**known("low", "2.0", ["9"]), **known("unfixed", "9.8")})
    repo.write("requirements.txt", "low==1\nunfixed==1\n")
    assert run(pf, repo, "--all", "--only", "packages") == 0
    out = capsys.readouterr().out
    assert "no fix yet" in out and "Notes, not blocking (2)" in out


def test_a_list_the_scanner_cannot_read_is_not_clean(pf, repo, osv):
    osv()
    repo.write("uv.lock", "nothing the scanner understands\n")
    assert [f.key for f in found(pf, repo, "packages")] == ["nothing-read"]


def test_scanner_crash_and_missing_scanner_are_tool_errors(pf, repo, osv, monkeypatch, capsys):
    repo.write("requirements.txt", "a==1\n")
    repo.write("osv-scanner.toml", "")
    osv(code=127)
    assert run(pf, repo, "--all", "--only", "packages") == 2
    git_only = repo.path.parent / "git-only"
    git_only.mkdir()
    (git_only / "git").symlink_to(shutil.which("git"))
    monkeypatch.setenv("PATH", str(git_only))
    assert run(pf, repo, "--all", "--only", "packages") == 2
    assert "osv-scanner is not installed" in capsys.readouterr().err


def test_known_vulnerability_blocks_again_only_when_its_file_is_touched(pf, repo, osv):
    osv(known("lxml", "7.5", ["6"]))
    repo.write("requirements.txt", "lxml==4\n")
    repo.commit()
    repo.write("notes.md", "text\n")
    assert run(pf, repo, "--base", "HEAD") == 0
    repo.write("requirements.txt", "lxml==4\nother==1\n")
    assert run(pf, repo, "--base", "HEAD") == 1


def test_manifest_gaps(pf, repo):
    repo.write("main.py", "import os\nimport requests.adapters\nfrom helper import x\nfrom . import y\n")
    repo.write("helper.py", "x = 1\n")
    repo.write("web/package.json", '{"dependencies": {"a": "^1"}}')
    repo.write("tool/package.json", '{"name": "no-dependencies"}')
    texts = {f.path: f.text for f in found(pf, repo, "manifests")}
    assert set(texts) == {".", "web/package.json"} and texts["."].endswith("it imports requests")
    repo.write("web/package-lock.json", "{}")
    repo.write("pyproject.toml", '[project]\ndependencies = ["requests", "my-engine"]\n'
                                 '[tool.ship-gates]\nlocal-packages = ["my-engine"]\n')
    assert [f.key for f in found(pf, repo, "manifests")] == ["requests"]


# --- leaks and files ------------------------------------------------------------------------------------------
LEAK = '''import requests


def send(text):
    url = settings.WEBHOOK_URL
    try:
        requests.post(url, json=text, timeout=5)
    except requests.RequestException as e:
        {handler}
'''


@pytest.mark.parametrize("handler, leaks", [
    ('print(f"failed: {e}")', 1), ("log.exception('failed')", 1), ("raise Failed('x' + str(e))", 1),
    ("print(type(e).__name__)", 0), ("print(e.response.status_code)", 0), ("raise", 0),
])
def test_error_text_of_a_request_to_a_secret_url(pf, repo, handler, leaks):
    repo.write("notify.py", LEAK.format(handler=handler))
    assert len(found(pf, repo, "leaks")) == leaks


@pytest.mark.parametrize("call, leaks", [
    ("urlopen(url)", 1), ("self.session.get('https://x.y', params={'access_token': t})", 1),
    ("requests.get('https://x.y')", 0), ("cache.get(url)", 0), ("factory()(url)", 0),
])
def test_only_http_calls_with_a_secret_count(pf, repo, call, leaks):
    repo.write("notify.py", LEAK.format(handler="print(e)").replace("requests.post(url, json=text, timeout=5)", call))
    repo.write("broken.py", "def (:\n")
    assert len(found(pf, repo, "leaks")) == leaks


def test_tracked_build_output_and_secret_files(pf, repo):
    repo.write("pkg/__pycache__/a.pyc", "")
    repo.write("pkg/__pycache__/b.pyc", "")
    repo.write(".env", "")
    repo.write(".env.example", "")
    repo.git("add", "-A")
    repo.write("cache/__pycache__/untracked.pyc", "")
    assert [f.path for f in found(pf, repo, "files")] == [".env", "pkg/__pycache__"]


@pytest.mark.parametrize("name, text, count", [
    ("a.py", "print('FAIL' if bad else 'ok')\n", 1), ("a.mjs", "console.log(`FAILED ${name}`)\n", 1),
    ("a.py", "import sys\nprint('FAIL')\nsys.exit(1)\n", 0), ("a.mjs", "console.error('FAIL'); process.exit(1)\n", 0),
    ("a.py", "print('done')\n", 0), ("a.md", "print('FAIL')\n", 0),
])
def test_scripts_that_print_fail_have_to_fail(pf, repo, name, text, count):
    repo.write(name, text)
    assert len(found(pf, repo, "exits")) == count


# --- scope ----------------------------------------------------------------------------------------------------
HANDLER = "def f(rows):\n    for r in rows:\n        try:\n            r.send()\n        {}\n"


@pytest.mark.parametrize("handler, count", [
    ("except Exception:\n            continue", 1),
    ("except:\n            pass", 1),
    ("except (KeyError, Exception) as e:\n            return None", 1),
    ("except builtins.BaseException:\n            return [], {}, set()", 1),
    ("except Exception:\n            return pd.DataFrame()", 1),
    ("except Exception:  # noqa: BLE001\n            pass", 1),
    ("except Exception:  # pylint: disable=broad-exception-caught\n            pass", 1),
    ("except Exception:  # noqa: BLE001 - a lost metric does not matter\n            pass", 0),
    ("except Exception:\n            # the next run sends it again\n            continue", 0),
    ("except Exception:\n            return fallback(r)", 0),
    ("except Exception:\n            return list(rows)", 0),
    ("except Exception:\n            return {'state': 'unknown'}", 0),
    ("except Exception as e:\n            log(type(e).__name__)\n            continue", 0),
    ("except Exception:\n            raise", 0),
    ("except KeyError:\n            continue", 0),
])
def test_an_error_must_not_disappear(pf, repo, handler, count):
    repo.write("a.py", HANDLER.replace("{}", handler, 1))
    assert len(found(pf, repo, "swallowed")) == count


@pytest.mark.parametrize("line, count", [
    ("with suppress(Exception):", 1),
    ("with contextlib.suppress(Exception):  # the file may be gone already", 0),
    ("with suppress(FileNotFoundError):", 0),
])
def test_suppress_hides_errors_too(pf, repo, line, count):
    repo.write("a.py", f"{line}\n    work()\n")
    assert len(found(pf, repo, "swallowed")) == count


def test_an_old_silent_handler_is_a_note_and_a_second_one_blocks(pf, repo):
    text = HANDLER.replace("{}", "except Exception:\n            continue", 1)
    repo.write("a.py", text)
    base = repo.commit()
    repo.write("a.py", "import os\n\n\n" + text)
    assert [f.blocks for f in pf.run_checks(repo.path, base, ["swallowed"])] == [False]
    repo.write("a.py", text + text.replace("def f", "def g"))
    assert sorted(f.blocks for f in pf.run_checks(repo.path, base, ["swallowed"])) == [False, True]


def test_only_new_findings_block_and_a_growing_value_blocks_again(pf, repo, capsys):
    repo.write(".env", "")
    (repo.path / "link").symlink_to("/etc/hostname")
    repo.commit()
    assert run(pf, repo) == 0
    assert "(already there)" in capsys.readouterr().out
    repo.write("b.pyc", "")
    repo.git("add", "-A")
    assert run(pf, repo, "--base", "HEAD") == 1
    make = pf.Finding
    now = [make("js", "a.ts", "complexity:f", "", value=20), make("js", "a.ts", "complexity:g", "", value=16)]
    pf.new_since(now, [make("js", "a.ts", "complexity:f", "", value=18),
                       make("js", "a.ts", "complexity:g", "", value=17)])
    assert [f.blocks for f in now] == [True, False]
    twice = [make("js", "a.ts", "same", ""), make("js", "a.ts", "same", "")]
    pf.new_since(twice, [make("js", "a.ts", "same", "")])
    assert sum(f.blocks for f in twice) == 1


def test_default_base_is_the_upstream(pf, repo):
    repo.write("a.txt", "a")
    pushed = repo.commit("first")
    repo.git("branch", "origin-main")
    repo.git("branch", "-u", "origin-main")
    repo.write("a.txt", "b")
    repo.commit()
    assert pf.default_base(repo.path) == pushed


def test_bad_base_wrong_folder_and_long_reports(pf, repo, tmp_path, capsys):
    repo.write("a.txt", "a")
    repo.commit()
    assert run(pf, repo, "--base", "nope") == 2
    assert run(pf, repo, "--base=-x") == 2
    assert pf.main(["--repo", str(tmp_path)]) == 2
    assert "inside a git repository" in capsys.readouterr().err
    with pytest.raises(RuntimeError):
        pf.export(repo.path, "nope", tmp_path)
    assert "... and 5 more" in pf.report([pf.Finding("files", str(i), "", "", blocks=False) for i in range(65)], "x")


# --- JavaScript and TypeScript --------------------------------------------------------------------------------
def branches(name, count):
    return f"export function {name}(a: number) {{\n" + "".join(
        f"  if (a === {i}) return {i};\n" for i in range(count)) + "  return -1;\n}\n"


def test_eslint_blocks_new_bugs_and_growing_complexity(pf, repo, capsys):
    repo.write("src/a.ts", branches("old", 20) + "export const same = 1;\n")
    repo.write("bundle.js", "x".ljust(2000, "x"))
    repo.commit()
    assert run(pf, repo, "--only", "js") == 0
    assert "Notes" not in capsys.readouterr().out                 # nothing changed, so nothing was measured
    repo.write("src/a.ts", branches("old", 20) + "export const same = 2;\n")
    assert run(pf, repo, "--only", "js") == 0
    assert "complexity of 21, the limit is 15: split it (already there)" in capsys.readouterr().out
    repo.write("src/a.ts", branches("old", 21))
    repo.write("src/b.astro", "---\nconst a = { b: 1, b: 2 };\n---\n<p>{a.b}</p>\n")
    assert run(pf, repo, "--only", "js") == 1
    out = capsys.readouterr().out
    assert "complexity of 22" in out and "Duplicate key 'b'. (no-dupe-keys)" in out


def test_an_empty_catch_needs_a_reason(pf, repo, capsys):
    repo.write("README.md", "x\n")
    repo.commit()
    repo.write("a.ts", "export function f() {\n  try {\n    JSON.parse(\"\");\n  } catch {}\n}\n")
    assert run(pf, repo, "--only", "js") == 1
    assert "no-empty" in capsys.readouterr().out
    repo.write("a.ts", "export function f() {\n  try {\n    JSON.parse(\"\");\n  } catch {\n"
                       "    // a broken cache entry is written again\n  }\n}\n")
    assert run(pf, repo, "--only", "js") == 0


def test_eslint_failure_is_a_tool_error(js, tmp_path, monkeypatch):
    monkeypatch.setattr(js, "CACHE", tmp_path / "cache")
    monkeypatch.setattr(js, "sh", lambda cmd, cwd: subprocess.CompletedProcess(cmd, 1, '', 'x'))
    with pytest.raises(RuntimeError, match="npm ci failed"):
        js.eslint_folder()
    monkeypatch.setattr(js, "eslint_folder", lambda: tmp_path)
    monkeypatch.setattr(js, "sh", lambda cmd, cwd: subprocess.CompletedProcess(cmd, 2, '', 'x'))
    with pytest.raises(RuntimeError, match="ESLint failed"):
        js.lint(tmp_path, ["a.js"])


def test_duplicated_new_lines(js, repo):
    body = re.sub(r"#.*", "", block("f"))
    repo.write("a.js", body)
    repo.write("b.js", body)
    files = ["a.js", "b.js"]
    assert "100.0% of the code is duplicated" in js.duplication(repo.path, files, None)[0].text
    assert not js.duplication(repo.path, files, {"b.js": {1, 2}})       # too few new lines to judge
    assert not js.duplication(repo.path, ["a.js"], None)


FAKE_NPM = '''#!/bin/sh
echo "$@" >> npm.log
[ "$1" = ci ] || {{ mkdir -p node_modules/@vitest/coverage-v8; exit {install}; }}
mkdir -p node_modules/vitest node_modules/.bin
echo '{{"version": "3.0.0"}}' > node_modules/vitest/package.json
cat > node_modules/.bin/vitest <<'EOF'
#!/bin/sh
echo "$@" >> npm.log
for a in "$@"; do case "$a" in --coverage.reportsDirectory=*) out="${{a#*=}}";; esac; done
[ -f no-coverage ] || cp coverage.json "$out/coverage-final.json"
echo "tests ran"
exit {tests}
EOF
chmod +x node_modules/.bin/vitest
exit {ci}
'''


@pytest.fixture
def vitest(repo, tmp_path, monkeypatch):
    """A package with 40 source lines, of which the stand-in Vitest reports the first `covered` as run."""
    folder = tmp_path / "npm-bin"
    folder.mkdir()
    monkeypatch.setenv("PATH", f"{folder}{os.pathsep}{os.environ['PATH']}")

    def setup(covered, **codes):
        npm = folder / "npm"
        npm.write_text(FAKE_NPM.format(**{"ci": 0, "install": 0, "tests": 0, **codes}))
        npm.chmod(0o755)
        shutil.rmtree(repo.path / "web" / "node_modules", ignore_errors=True)
        repo.write("web/package.json", '{"devDependencies": {"vitest": "^3"}}')
        source = repo.write("web/src/a.ts", "".join(f"export const v{i} = {i};\n" for i in range(40)))
        repo.write("web/coverage.json", json.dumps({str(source): {
            "statementMap": {str(i): {"start": {"line": i + 1}} for i in range(40)},
            "s": {str(i): int(i < covered) for i in range(40)}}}))
        return repo.path, ["web/src/a.ts", "web/src/a.test.ts"]
    return setup


def test_vitest_coverage(js, vitest):
    root, files = vitest(covered=20)
    text = js.coverage(root, files, None)[0].text
    assert "cover 50.0% of the code" in text and "web/src/a.ts (20 lines)" in text
    assert "@vitest/coverage-v8@3.0.0" in (root / "web" / "npm.log").read_text()
    assert not js.coverage(root, files, {"web/src/a.ts": set(range(1, 21))})
    assert not js.coverage(root, files, {"web/src/a.ts": {39, 40}})      # too few new lines to judge
    assert js.coverage(root, files, {"web/src/a.ts": set(range(11, 41))})


def test_measured_files_are_named_and_the_rest_is_noted(js, vitest, repo):
    root, files = vitest(covered=40)
    note, = js.coverage(root, [*files, "web/pages/[slug].ts", "web/vitest.config.ts", "loose.js"], None)
    assert "outside a package: loose.js" in note.text and not note.blocks
    log = (repo.path / "web" / "npm.log").read_text()
    assert "--coverage.include=src/a.ts --coverage.include=pages/?slug?.ts\n" in log


def test_failing_vitest_run_and_package_without_vitest(js, vitest):
    root, files = vitest(covered=40, tests=1)
    assert "the tests fail" in js.coverage(root, files, None)[0].text
    (root / "web" / "package.json").write_text("{}")
    note = js.coverage(root, files, None)[0]
    assert "not measured" in note.text and not note.blocks


@pytest.mark.parametrize("codes, message", [({"ci": 1}, "npm ci failed"), ({"install": 1}, "Could not install")])
def test_vitest_that_cannot_be_installed_is_a_tool_error(js, vitest, codes, message):
    root, files = vitest(covered=40, **codes)
    with pytest.raises(RuntimeError, match=message):
        js.coverage(root, files, None)


def test_vitest_without_a_report_is_a_tool_error(js, vitest):
    root, files = vitest(covered=40)
    (root / "web" / "no-coverage").write_text("")
    with pytest.raises(RuntimeError, match="wrote no coverage"):
        js.coverage(root, files, None)


def test_quality_gate_has_to_be_next_to_it(js, tmp_path, monkeypatch):
    monkeypatch.setattr(js, "SKILLS", tmp_path)
    with pytest.raises(RuntimeError, match="next to preflight"):
        js.quality_gate()
