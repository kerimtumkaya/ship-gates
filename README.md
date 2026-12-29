# ship-gates

[![ci](https://github.com/kerimtumkaya/ship-gates/actions/workflows/ci.yml/badge.svg)](https://github.com/kerimtumkaya/ship-gates/actions/workflows/ci.yml)

Four [Claude](https://claude.com) skills that make an AI coding agent hold its own work to the bar of a strict
team: after a **preflight** check, every change passes a **quality gate**, a **security gate** and a **pull-request
review** before it is pushed.

```
write code → preflight → quality-gate → commit → security-gate → pr-review → push
                 │            │                        │              │
          fix until PASS  fix until PASS        fix until PASS   fix until APPROVED
```

I use them on my own repositories, where Claude writes most of the code and pushes straight to `main`. Without a
reviewer in the loop, these gates are the reviewer.

## The gates

| Skill | When | What it does | Blocks on |
|---|---|---|---|
| [`preflight`](skills/preflight/SKILL.md) | before the quality gate, and weekly on the whole repository | mistakes that keep coming back: vulnerable, unversioned or unlisted packages, secrets in error messages, swallowed errors, junk tracked by git; ESLint, duplication and Vitest coverage for JavaScript and TypeScript | anything the change adds |
| [`quality-gate`](skills/quality-gate/SKILL.md) | before each commit | SonarQube-style checks on **new code**: flake8, pylint, duplication, test coverage, complexity | any major or minor issue, failing tests, coverage < 80%, duplication > 3% |
| [`security-gate`](skills/security-gate/SKILL.md) | after each commit | reads the commit like an attacker: secrets, auth/IDOR, injection, XSS, SSRF, webhooks, LLM prompt injection, CI/CD; runs gitleaks, semgrep, osv-scanner | any critical or high finding (medium is fixed by default) |
| [`pr-review`](skills/pr-review/SKILL.md) | after each commit, before push | reviews the unpushed range like a pull request and returns APPROVED or CHANGES REQUESTED with major/minor findings | any major **or minor** finding |

Each gate loops: findings are fixed, the gate runs again, and only a clean result lets the work move on.

## Why

An agent that writes, commits and pushes on its own is fast, and it also quietly accumulates long lines, untested
branches, leaked tokens and "temporary" shortcuts. The gates turn the usual team safeguards into instructions the
agent follows on every change:

- **Clean as you code.** Like SonarQube's quality gate, conditions apply to the lines a change adds or touches, so
  an old codebase does not block new work, and every change leaves the code a bit better.
- **Evidence over opinion.** The quality gate is a script with fixed thresholds; the security gate needs a source →
  sink chain (and a local proof where possible) before something counts as a finding; the review classifies every
  finding as major or minor and cites `file:line`.
- **No self-approval by default.** The review reads the diff from scratch, treats the agent's own code with extra
  suspicion, and re-checks the whole range after every fix.

## What it caught on its first real run

On a ~13k-line Python app (a Streamlit dashboard plus agent teams), the first whole-repository run found 952 lint
issues and 66% coverage. After the gates: 0 issues, 87% coverage, functions under complexity 15, and two real bugs
that had nothing to do with style:

- **A file-descriptor leak.** `sqlite3`'s `with connection:` commits but never closes the connection; open
  handles piled up until the process hit "too many open files". Found because the new UI tests failed when run
  under coverage.
- **A regression introduced by the cleanup itself.** A rename made a variable shadow another one and the book cover
  title stopped being centred. The PR review caught it (verdict: CHANGES REQUESTED), a test now pins it, and the
  third review round approved.

## Install

Download the `.skill` archives from the [latest release](https://github.com/kerimtumkaya/ship-gates/releases/latest),
or build them yourself:

```bash
sh tools/package.sh        # → dist/<name>.skill, one per skill
```

- **Claude apps:** upload each `.skill` file in your skills settings.
- **Claude Code:** copy the folders from `skills/` into `~/.claude/skills/` (or your project's `.claude/skills/`).

Keep `preflight`, `quality-gate` and `pr-review` side by side: the other two use the gate script next to them.

To make the gates part of every coding task in a repository, add a short rule to its `CLAUDE.md`, for example:

```markdown
## Gates
Before every commit run the preflight and quality-gate skills until PASS. After every commit run security-gate and pr-review;
push only after security-gate PASS and pr-review APPROVED.
```

`security-gate setup <repo>` also installs a `pre-push` hook that refuses commits which did not pass it.

## Using the scripts directly

```bash
python skills/preflight/scripts/preflight.py                   # pre-checks on everything not yet pushed
python skills/quality-gate/scripts/quality_gate.py             # everything not yet pushed
python skills/quality-gate/scripts/quality_gate.py --all       # whole repository (baseline)
python skills/quality-gate/scripts/quality_gate.py --commit HEAD
python skills/pr-review/scripts/review_context.py              # review context for unpushed commits
```

Sample output:

```
# Quality gate: **FAIL**

Scope: `a077712…` · 56 files · 2403 new code lines

| Condition | Value | Target | Result |
|---|---|---|---|
| New major issues (flake8 errors, pylint errors/warnings) | 0 | 0 | ✅ |
| New minor issues (style, code smells) | 0 | 0 | ✅ |
| Tests pass | yes | yes | ✅ |
| Coverage on new code | 75.4% | ≥ 80.0% | ❌ |
| Duplication on new code | 0.0% | ≤ 3.0% | ✅ |
```

The quality gate's script covers Python and preflight covers JavaScript and TypeScript. For other languages the skill
tells the agent to apply the same conditions with the repository's own tools (go vet, cargo clippy…). The security gate and the
review are language-agnostic.

## Pull request checks

The skills tell the agent what to do; `ci/ship_gates.py` lets GitHub show when it did not happen. It has two parts:

- **`code`** repeats what a machine can decide on the lines a pull request adds: preflight (which runs
  osv-scanner and ESLint), the quality gate (with tests and coverage), gitleaks and semgrep. A tool that is missing or crashes
  counts as a failure.
- **`record`** looks for the results of all three gates, and zero open review findings, under the `Ship-gates` heading
  of the pull request description. The commit has to be the one at the head of the pull request, so a new push makes an old
  approval invalid. The record is a statement by the agent, not a proof: the check catches a skipped review, not a
  dishonest one.

```markdown
## Ship-gates
- quality-gate: PASS
- security-gate: PASS
- pr-review: APPROVE, major 0, minor 0
- commit: 1a2b3c4d
```

```yaml
# .github/workflows/ship-gates.yml
name: ship-gates
on:
  pull_request:
permissions:
  contents: read
jobs:
  code:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@v6
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: actions/setup-python@v6
        with:
          python-version: "3.12"
      - run: pip install -r requirements.txt pytest
      - name: Ship gates
        env:
          BASE: origin/${{ github.base_ref }}
        run: |
          git clone -q https://github.com/kerimtumkaya/ship-gates "$RUNNER_TEMP/ship-gates"
          git -C "$RUNNER_TEMP/ship-gates" checkout -q <commit>
          sh "$RUNNER_TEMP/ship-gates/ci/install.sh" "$RUNNER_TEMP/bin"
          export PATH="$RUNNER_TEMP/bin:$PATH"
          python "$RUNNER_TEMP/ship-gates/ci/ship_gates.py" code --base "$BASE"
```

Pin `<commit>` to a full commit id. The record check belongs in a workflow of its own that also runs on `edited`:
it reads the description with `gh api`, saves it to a file and calls `ship_gates.py record --body <file> --head <sha>`.
Let that workflow post the result as a commit status (see `.github/workflows/ship-gates-record.yml`): an incomplete
record is still red, but the run does not fail and GitHub sends no "run failed" mail each time a pull request opens.

New vulnerabilities are found in packages nobody touched, so run the dependency checks on a schedule too:
`preflight.py --all --only packages --only manifests`.

## Repository layout

```
skills/
  preflight/      SKILL.md · scripts/ (preflight.py, js_checks.py, findings.py) · assets/eslint/ (pinned ESLint)
  quality-gate/   SKILL.md · scripts/quality_gate.py · assets/ (default flake8 and pylint settings)
  security-gate/  SKILL.md
  pr-review/      SKILL.md · scripts/review_context.py
ci/               ship_gates.py (pull request checks) · install.sh and tools.txt (pinned tools)
tests/            the scripts tested against throwaway git repositories
tools/package.sh  builds dist/*.skill
```

CI runs the quality gate on this repository itself and builds the skill archives.

## Limits

These are gates for an agent's day-to-day changes, not a replacement for a penetration test, a human security
review before launching a product that handles money or personal data, or a real SonarQube instance with history
and dashboards.

## Credits

The silent-failure check and the second reader started from two ideas in [ECC](https://github.com/affaan-m/ecc) (MIT);
the wording and the code here are our own.

## License

BSD 2-Clause. See [LICENSE](LICENSE).
