---
name: quality-gate
description: Mandatory pre-commit quality gate (SonarQube-style). Measures flake8, pylint, duplication and test coverage on new Python code and gets the findings fixed. Use before every commit that changes code.
---

# Quality gate (before every commit, mandatory)

Every coding task runs this gate before committing, and nothing is committed until it says **PASS**. After the
commit, `security-gate` and `pr-review` take over; the push only happens after their approval.

```
write code → quality-gate (fix until PASS) → commit → security-gate → pr-review (fix until APPROVED) → push
```

## What is measured (the SonarQube "Sonar way" equivalent)

Conditions apply to **new code**: lines added or changed since the base. Problems in older code do not fail the
gate unless those lines are touched (SonarQube's "Clean as you code" approach).

| Condition | Target | Notes |
|---|---|---|
| Major issues | 0 | flake8 errors (syntax, undefined or redefined names), pylint errors and bug-prone warnings |
| Minor issues | 0 | Style (line length, whitespace), code smells (unused variables, protected access, naming), complexity |
| Tests | all pass | pytest |
| Coverage on new code | ≥ 80% | Share of new lines executed by tests |
| Duplication on new code | ≤ 3% | Identical blocks of 10+ code lines (tests excluded) |
| Complexity | ≤ 15 per function | flake8 C901 (counted as a minor issue) |

If there are fewer than 20 new lines, the coverage and duplication conditions are not applied (as in SonarQube);
the issue conditions still are.

If the repository has its own `.flake8` / `setup.cfg [flake8]` or `.pylintrc` / `pyproject.toml [tool.pylint]`,
those are used; otherwise the defaults in this skill's `assets/` folder (line length 120, complexity 15, no
mandatory docstrings). Relaxed rules apply to tests automatically (fixture names, monkeypatch, testing internals
and similar normal test patterns are not flagged).

## How to run

The script lives in this skill's folder: `scripts/quality_gate.py`. From the repository root:

```bash
python <skill_folder>/scripts/quality_gate.py               # everything not yet pushed (default)
python <skill_folder>/scripts/quality_gate.py --base main   # changes since main
python <skill_folder>/scripts/quality_gate.py --commit HEAD # only the code one commit introduced
python <skill_folder>/scripts/quality_gate.py --all         # the whole repository (baseline on first setup)
python <skill_folder>/scripts/quality_gate.py --no-coverage # quick pre-check (does not run tests)
```

It installs missing tools (flake8, pylint, pytest-cov) itself. Exit code 0 = PASS, 1 = FAIL, 2 = tool error.
A summary is printed; the full report (`report.md`, `report.json`: file:line issues, duplicated blocks, lines no
test runs) is written to a temporary folder outside the repository, whose path is the last line of the output.

## Fix loop

1. See the issues quickly with `--no-coverage`, then run the full gate with coverage.
2. Fix issues at the root:
   - **Style (E501, E128, E30x...):** reformat only the flagged lines. `black -l 120 -S --line-ranges=a-b file.py`
     fixes those lines without reformatting the whole file. Do not run a formatter over the whole repository and
     change unrelated lines (review noise).
   - **Complexity (C901):** split the function into meaningful parts (tab, section, action table) without changing
     behaviour.
   - **Coverage:** write tests for the new lines no test runs (the report lists them). For UI code (e.g. Streamlit),
     smoke tests that open each page are cheap and effective.
   - **Duplication:** move shared code into a helper.
3. Run the tests and the gate again. Repeat until **PASS**.

## Do not

- Lower thresholds, disable rules or loosen repository settings to pass the gate. That only happens with the
  user's explicit approval and a stated reason.
- Use `# noqa` / `# pylint: disable=...` except for a genuine false positive or an externally imposed name (e.g. the
  `do_GET` method of `http.server`), on the same line with a short reason. No blanket suppression.
- Pass the coverage or test condition by deleting tests, skipping them or weakening assertions.
- Use `--allow-minor` unless the user explicitly asks; by default minor issues must be fixed too.

## Out of scope

- The script is for Python repositories. In other languages (JS/TS, Go...) apply the same conditions with the
  repository's own tools (eslint, tsc, go vet, jest --coverage...) and report them in the same table; do not skip
  the step because there is no script.
- If the tools cannot be installed (no network, for example), do not treat the gate as passed; tell the user why
  and which step is missing.

## Reporting back

Show the user the condition table (value / target / result) and "PASS" if no issues remain. If you fixed things,
summarise the kinds of fixes in a sentence or two (e.g. "long lines wrapped, `act` split into an action table,
smoke tests added for the dashboard"). Then commit and continue with `security-gate` and `pr-review`.
