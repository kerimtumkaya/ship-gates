---
name: pr-review
description: Reviews a commit as if it were a pull/merge request; returns APPROVED or CHANGES REQUESTED with major and minor findings, and never approves until all are resolved. Use after every code commit, before pushing.
---

# PR review (after the commit, before the push, mandatory)

Code that passed the quality gate (`quality-gate`) and was committed is reviewed like a pull/merge request before
it is pushed. The verdict is **APPROVED** or **CHANGES REQUESTED**. **No approval until every major and minor
finding is resolved**; the push only happens after APPROVED.

```
write code → preflight → quality-gate → commit → security-gate → pr-review ⟲ (fix → quality-gate → commit) → APPROVED → push
```

## 1. Set the scope and collect context

The default range is the commits not yet pushed. From the repository root:

```bash
python <skill_folder>/scripts/review_context.py                 # unpushed commits
python <skill_folder>/scripts/review_context.py --commit HEAD    # only the last commit
python <skill_folder>/scripts/review_context.py --range main..HEAD
```

The script writes `context.md` (commits, changed files, automatic flags, quality gate result) and `diff.patch`
(the full diff). If the `quality-gate` skill sits next to this one, the script runs the gate against the start of
the range itself; otherwise run the gate separately. Automatic flags ("MAJOR?", "minor?", "note") are hints, not
verdicts: verify each one in the diff.

## 2. Review: read the whole diff, from scratch

Even if you wrote the code, read it from `diff.patch` and the current files, not from memory; treat your own work
with extra suspicion. Look at the callers of every changed function too (`git grep`). Checklist:

1. **Correctness:** logic, edge cases (empty, None, zero, very large), error paths, race conditions, irreversible
   operations (deleting, sending, paying). **Hidden failure:** what does the person using this see when an outside call
   fails? Look for a default value that hides the error, `.catch(() => [])`, log-and-forget, a request without a
   timeout, and work that is not rolled back halfway. "Unknown" and "none" have to look different.
2. **Security:** secrets (keys, passwords, `.env`, credential files) in the commit; untrusted input escaped
   (HTML/iframe, SQL parameters, shell commands, file paths); unauthorised access; secrets leaking into logs.
   Deeper attacker-minded checks belong to `security-gate`.
3. **Data and compatibility:** schema changes work with existing data; all callers of renamed or removed public
   functions were updated; settings and file formats stay backwards compatible.
4. **Tests:** new behaviour has tests; assertions actually test something (no empty `assert True`, no overly broad
   `except`; the expected value is not copied from the code's own calculation; a mock does not return what the real
   service never would); the gate is green.
5. **Quality gate:** anything other than PASS is a major finding on its own. A change that loosens a threshold, a lint
   setting or a CI step needs a written reason.
6. **Scope:** the commit does what it says; no unrelated changes, needless reformatting or leftovers (commented-out
   code, debug output).
7. **Readability and maintenance:** names, unnecessary complexity, duplication, misleading comments.
8. **Docs:** if user-facing behaviour, settings or commands changed, the README/guides were updated.
9. **Commit message:** clear about what and why; subject ≤ 72 characters.

### A second reader: high-risk changes only

When the change touches **payment, sign-in or permissions, the database structure, or a money or trading
calculation**, the author cannot approve it alone. After your own review, start **one** subagent that did not write
the code and has a clean context:

- Give it only the repository path, the range, the purpose of the change and the checklist in this section. Leave out
  your findings, your reasoning and any "looks fine". It reads and reports; it does not change files.
- Its major and minor findings weigh the same as yours. Close one as wrong only by showing it in the code or by
  running it, and write that under the verdict.
- After the fixes, let the same agent check its own findings against the fix. If you still disagree after two rounds,
  ask the user.
- If no subagent can be started, the second reading did not happen: say so in the verdict and leave the approval to
  the user.

Do not start a subagent for other changes; it costs more than it finds.

## 3. Classify

- **Major (blocking):** bugs or wrong behaviour, code that makes a failure look like "all fine", a security hole or
  leaked secret, risk of data loss, broken callers or backwards incompatibility, a FAIL from the quality gate or no gate run at all, new logic without any tests, a
  commit that does not do what it says.
- **Minor:** naming, missing or misleading comments/docs, small readability fixes, weak test assertions, the commit
  message, small unrelated changes.

Policy: **minor findings block approval too.** Do not turn taste into findings you cannot justify; list those as
"suggestions" (they do not block approval).

## 4. Report the verdict (in this format)

```
## Review: <range> · Verdict: APPROVED | CHANGES REQUESTED

### Major (n)
1. `file.py:line` Problem. Why it matters. Suggested fix.

### Minor (n)
1. `file.py:line` Problem. Suggested fix.

### Suggestions (do not block approval)
- ...

### Checked
Quality gate: PASS/FAIL (summary) · tests · security · compatibility · docs · commit message
Second reader: not needed | done (n findings, all closed) | could not run (why)
```

Write "none" under any empty heading. APPROVED only when major = 0 and minor = 0.

## 5. If changes are requested

1. Fix the findings (suggestions are optional).
2. `quality-gate` → PASS.
3. Add the fix as a new commit (amending an unpushed commit is also fine; never rewrite pushed history).
4. Run the review again over the **whole range** (not just the fix commit) and confirm one by one that the earlier
   findings are closed.

Repeat until APPROVED. If the same finding survives two rounds, or the fix needs a design decision, ask the user.

## 6. After approval

Write the result into the pull request description (without a pull request: into the commit message). A CI check can
read these lines; it fails when one is missing, a finding is open or the commit is not the head of the pull request:

```markdown
## Ship-gates
- quality-gate: PASS
- security-gate: PASS
- pr-review: APPROVE, major 0, minor 0
- commit: <id of the last reviewed commit, at least 7 characters>
```

Write PASS only for a gate that really ran. If a gate or a tool could not run, say so on its line and tell the user.
After every new commit on the pull request, run the gates again and update the record.

Push (following the repository's convention: straight to the main branch or to a PR branch). Tell the user briefly:
the verdict, how many rounds it took, a summary of the closed findings, the pushed commits.

## Do not

- Approve your own code without reading it because "you already know it".
- Downgrade a finding to make it smaller; if unsure, count it as major and explain why.
- Approve by skipping the gate or the tests.
- Push a commit that was not approved (unless the user explicitly asks; if they do, say so).
