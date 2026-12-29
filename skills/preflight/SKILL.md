---
name: preflight
description: Pre-checks before the gates, for mistakes that keep coming back (vulnerable or unversioned packages, secrets in error messages, swallowed errors, junk tracked by git, JS/TS quality). Use on every code change before quality-gate, and weekly on the whole repository.
---

# Preflight (before quality-gate)

These checks cover mistakes that came back in repository after repository and that the other gates cannot see. Do not
move on to `quality-gate` until it says **PASS**.

```
write code → preflight → quality-gate → commit → security-gate → pr-review → push
```

## What it looks at

| Check | Looks for | Why the gates are not enough |
|---|---|---|
| `packages` | Packages with a known vulnerability, at the locked or the **oldest allowed** version | osv-scanner silently skips lines such as `>=2,<3`, does not read `pyproject.toml`, and still says "clean" |
| `manifests` | No dependency list, a package without a version, a `package.json` without a lock file | A package the scanner cannot see is not clean |
| `leaks` | A line that prints the error of a request whose URL holds a webhook or a token (Python) | The error text holds the URL and the URL holds the secret; the usual rule sets miss it |
| `swallowed` | An `except` or a `suppress(Exception)` that drops every error and returns an empty answer (Python); an empty `catch` in JavaScript | The failure looks like "no results", and the tests still pass |
| `files` | `__pycache__`, `node_modules`, `.venv` or `.env` tracked by git | - |
| `exits` | A check script that prints FAIL and still ends with exit code 0 | CI shows such a script green |
| `js` | JavaScript, TypeScript, Astro: ESLint errors, complexity ≤ 15, duplication ≤ 3% and Vitest coverage ≥ 80% on new code | The `quality-gate` script measures Python only |

Only what the change adds blocks; older findings are listed as notes. Two details:

- When the change touches a dependency file, every known vulnerability in that file blocks.
- A vulnerability without a fix, or with a score under 4, does not block and stays a note.

Duplication and coverage are not applied to fewer than 20 new lines. Bundled JavaScript (lines over 1000 characters)
is skipped.

## How to run

The script lives in this skill's folder: `scripts/preflight.py`. It needs `osv-scanner`, and `node` and `npm` when
the repository has JavaScript; the `quality-gate` skill has to be next to it.

```bash
python <skill_folder>/scripts/preflight.py                    # everything not yet pushed (default)
python <skill_folder>/scripts/preflight.py --base origin/main # changes since main
python <skill_folder>/scripts/preflight.py --all              # whole repository
python <skill_folder>/scripts/preflight.py --all --only packages --only manifests   # weekly dependency scan
```

Exit code 0 = PASS, 1 = FAIL, 2 = tool error. A tool error is not a pass: tell the user what went wrong.

The `js` check runs the tests of packages that use Vitest, and runs `npm ci` when `node_modules` is missing.

## Fixing

- **Vulnerable package:** raise the lower bound (`lxml>=6.1`) or the lock file to the version in the report and run
  the tests. Read the release notes when it crosses a major version.
- **Package without a version:** write the oldest version the tests pass with. For a package of your own that is not
  on an index, add `[tool.ship-gates] local-packages = ["name"]` to `pyproject.toml`.
- **Secret in an error:** write `type(e).__name__` or the status code instead of `{e}`. Re-raise with
  `raise ... from None`, or the original error still shows in the traceback.
- **Swallowed error:** first ask what the person using this sees when it fails. If that is "nothing found", they are
  misinformed. Log the error and show the result as unknown, or catch only the error you expect. When dropping it is
  deliberate, write why on the `except` line or under it (`# noqa: BLE001 - why`); a bare silencing mark is no reason.
- **Junk in git:** `git rm --cached`, then `.gitignore`. If a `.env` was tracked, its secrets have to be replaced:
  deleting the file leaves them in the history. Say so to the user.
- **Complexity:** split the function into meaningful parts without changing what it does.

## Do not

- Lower a threshold, silence rules in bulk with `eslint-disable`, or add an exception to `osv-scanner.toml` without
  a reason.
- Hide the "already there" notes: tell the user how many there are and which is the worst.

## Out of scope

- `leaks` reads Python only and recognises names that look like a secret (webhook, token, key...). No finding does
  not prove there is no leak; `security-gate` still reads the code.
- `swallowed` finds only a block that does nothing. Code that logs and forgets, assigns a default or writes
  `.catch(() => [])` is left to `pr-review`.
- Coverage is not measured for a JavaScript package that does not use Vitest; the report notes it, so tell the user.
