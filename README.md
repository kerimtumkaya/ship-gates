# ship-gates

[![ci](https://github.com/kerimtumkaya/ship-gates/actions/workflows/ci.yml/badge.svg)](https://github.com/kerimtumkaya/ship-gates/actions/workflows/ci.yml)

Three [Claude](https://claude.com) skills that make an AI coding agent hold its own work to the bar of a strict
team: every change passes a **quality gate**, a **security gate** and a **pull-request review** before it is pushed.

```
write code → quality-gate → commit → security-gate → pr-review → push
                 │                        │               │
          fix until PASS          fix until PASS    fix until APPROVED
```

I use them on my own repositories, where Claude writes most of the code and pushes straight to `main`. Without a
reviewer in the loop, these gates are the reviewer.

## The gates

| Skill | When | What it does | Blocks on |
|---|---|---|---|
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

Download the three `.skill` archives from the [latest release](https://github.com/kerimtumkaya/ship-gates/releases/latest),
or build them yourself:

```bash
sh tools/package.sh        # → dist/quality-gate.skill, dist/security-gate.skill, dist/pr-review.skill
```

- **Claude apps:** upload each `.skill` file in your skills settings.
- **Claude Code:** copy the folders from `skills/` into `~/.claude/skills/` (or your project's `.claude/skills/`).

Keep `quality-gate` and `pr-review` side by side: `pr-review` finds the gate script next to it and runs it on the
range under review.

To make the gates part of every coding task in a repository, add a short rule to its `CLAUDE.md`, for example:

```markdown
## Gates
Before every commit run the quality-gate skill until PASS. After every commit run security-gate and pr-review;
push only after security-gate PASS and pr-review APPROVED.
```

`security-gate setup <repo>` also installs a `pre-push` hook that refuses commits which did not pass it.

## Using the scripts directly

```bash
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

The quality gate's script covers Python. For other languages the skill tells the agent to apply the same
conditions with the repository's own tools (eslint, tsc, go vet, jest --coverage…). The security gate and the
review are language-agnostic.

## Repository layout

```
skills/
  quality-gate/   SKILL.md · scripts/quality_gate.py · assets/ (default flake8 and pylint settings)
  security-gate/  SKILL.md
  pr-review/      SKILL.md · scripts/review_context.py
tests/            the scripts tested against throwaway git repositories
tools/package.sh  builds dist/*.skill
```

CI runs the quality gate on this repository itself and builds the skill archives.

## Limits

These are gates for an agent's day-to-day changes, not a replacement for a penetration test, a human security
review before launching a product that handles money or personal data, or a real SonarQube instance with history
and dashboards.

## License

BSD 2-Clause. See [LICENSE](LICENSE).
